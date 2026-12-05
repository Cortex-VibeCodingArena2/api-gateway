import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import { test, type TestContext } from 'node:test';
import { setImmediate } from 'node:timers/promises';
import { serve } from '@hono/node-server';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import { createApp } from '../src/app.js';
import { canonicalEvent } from '../src/canonical.js';
import { GoogleApi, googleEndpoints, type GoogleEndpoints } from '../src/connectors/google/api.js';
import { calendarToDraft } from '../src/connectors/google/calendar.js';
import { GoogleConnector } from '../src/connectors/google/connector.js';
import { driveToDraft, fetchDrive } from '../src/connectors/google/drive.js';
import { gmailToDraft } from '../src/connectors/google/gmail.js';
import { createConnectors } from '../src/connectors/registry.js';
import { decryptSecret, encryptSecret } from '../src/crypto.js';
import { gatewayEnv } from '../src/env.js';
import { googleRoutes } from '../src/routes/integrations-google.js';
import { MemoryStore } from '../src/store/memory.js';
import { htmlToText } from '../src/util.js';

const issuer = 'http://localhost:8080';
const frontend = 'http://localhost:5173';
const audience = 'cortex-api';
const key = randomBytes(32);

type Handler = Parameters<typeof serve>[0]['fetch'];

async function listen(t: TestContext, fetch: Handler) {
  const server = serve({ fetch, hostname: '127.0.0.1', port: 0 });
  t.after(() => new Promise<void>((resolve) => server.close(() => resolve())));
  await new Promise<void>((resolve, reject) => server.once('listening', resolve).once('error', reject));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

const b64 = (s: string) => Buffer.from(s).toString('base64url');

/** Fake Google: OAuth (with PKCE check), userinfo, Gmail, Drive, Calendar, revoke. */
function fakeGoogle(hooks: {
  onGmailList?: () => Promise<void> | void;
  onRevoke?: () => Promise<void> | void;
  rejectAccessToken?: (token: string) => boolean;
  rejectRefresh?: boolean;
  includeCalendarScope?: boolean;
} = {}) {
  const seen = { challenge: '', revoked: [] as string[], refreshes: 0 };
  const handler: Handler = async (request) => {
    const u = new URL(request.url);
    const json = (body: unknown, status = 200) => Response.json(body, { status });
    if (u.pathname === '/token') {
      const form = new URLSearchParams(await request.text());
      if (form.get('grant_type') === 'authorization_code') {
        const verifier = form.get('code_verifier') ?? '';
        const challenge = createHash('sha256').update(verifier).digest('base64url');
        if (form.get('code') !== 'good-code' || challenge !== seen.challenge) return json({ error: 'invalid_grant' }, 400);
        const scopes = ['openid', 'email', 'https://www.googleapis.com/auth/gmail.readonly', 'https://www.googleapis.com/auth/drive.readonly'];
        if (hooks.includeCalendarScope) scopes.push('https://www.googleapis.com/auth/calendar.readonly');
        return json({ access_token: 'access-1', expires_in: 3600, refresh_token: 'refresh-secret', scope: scopes.join(' ') });
      }
      seen.refreshes++;
      if (hooks.rejectRefresh) return json({ error: 'invalid_grant' }, 400);
      return form.get('refresh_token') === 'refresh-secret'
        ? json({ access_token: 'access-2', expires_in: 3600 })
        : json({ error: 'invalid_grant' }, 400);
    }
    if (u.pathname === '/revoke') {
      await hooks.onRevoke?.();
      seen.revoked.push(new URLSearchParams(await request.text()).get('token') ?? '');
      return new Response(null);
    }
    const authHeader = request.headers.get('authorization') ?? '';
    const bearer = authHeader.replace(/^Bearer /, '');
    if (!/^access-[12]$/.test(bearer) || hooks.rejectAccessToken?.(bearer)) return json({ error: {} }, 401);
    if (u.pathname === '/userinfo') return json({ sub: 'g-123', email: 'Alice@Example.com', email_verified: true });
    if (u.pathname === '/gmail/users/me/messages') {
      await hooks.onGmailList?.();
      return json({ messages: [{ id: 'm1' }, { id: 'm-deleted' }] });
    }
    if (u.pathname === '/gmail/users/me/messages/m-deleted') return json({ error: { status: 'NOT_FOUND' } }, 404);
    if (u.pathname === '/gmail/users/me/messages/m1') {
      return json({
        id: 'm1', threadId: 't1', labelIds: ['INBOX'], internalDate: String(Date.UTC(2026, 11, 4)),
        payload: {
          mimeType: 'multipart/alternative',
          headers: [
            { name: 'From', value: 'Bob Martin <bob@example.com>' },
            { name: 'To', value: 'alice@example.com, "Carol, C" <carol@example.com>' },
            { name: 'Subject', value: 'Budget Q1' },
          ],
          parts: [
            { mimeType: 'text/html', body: { data: b64('<p>HTML</p>') } },
            { mimeType: 'text/plain', body: { data: b64('Le budget est validé.') } },
          ],
        },
      });
    }
    if (u.pathname === '/drive/files') {
      return json({
        files: [{
          id: 'd1', name: 'Roadmap', mimeType: 'application/vnd.google-apps.document', modifiedTime: '2026-12-03T10:00:00Z',
          webViewLink: 'https://docs.google.com/document/d/d1', owners: [{ displayName: 'Sarah', emailAddress: 'sarah@example.com' }],
          permissions: [{ type: 'domain', role: 'reader', domain: 'example.com' }, { type: 'user', role: 'writer', emailAddress: 'bob@example.com' }],
        }],
      });
    }
    if (u.pathname === '/drive/files/d1/export') return new Response('x'.repeat(9_000), { headers: { 'content-type': 'text/plain' } });
    if (u.pathname === '/calendar/calendars/primary/events') {
      return json({
        items: [
          {
            id: 'c1', status: 'confirmed', summary: 'Revue Q1', visibility: 'private',
            start: { date: '2026-12-05' }, end: { date: '2026-12-06' },
            organizer: { displayName: 'Alice', email: 'alice@example.com' },
            attendees: [{ email: 'bob@example.com', responseStatus: 'accepted' }],
          },
          { id: 'c2', status: 'cancelled', summary: 'Annulé' },
        ],
      });
    }
    return json({ error: { status: 'NOT_FOUND' } }, 404);
  };
  return { seen, handler };
}

async function setup(t: TestContext, mode: 'live' | 'mock', hooks: Parameters<typeof fakeGoogle>[0] = {}) {
  const signing = await generateKeyPair('EdDSA');
  const jwk = { ...await exportJWK(signing.publicKey), alg: 'EdDSA', kid: 'k' };
  const authUrl = await listen(t, () => Response.json({ keys: [jwk] }));
  const google = fakeGoogle(hooks);
  const googleUrl = await listen(t, google.handler);
  const endpoints: GoogleEndpoints = {
    ...googleEndpoints,
    authorize: 'https://accounts.google.com/o/oauth2/v2/auth',
    token: `${googleUrl}/token`, revoke: `${googleUrl}/revoke`, userinfo: `${googleUrl}/userinfo`,
    gmail: `${googleUrl}/gmail`, drive: `${googleUrl}/drive`, calendar: `${googleUrl}/calendar`,
  };
  const env = gatewayEnv.parse({
    AUTH_SERVICE_URL: authUrl, BETTER_AUTH_URL: issuer, FRONTEND_URL: frontend, STORE: 'memory', GOOGLE_MODE: mode,
    ...(mode === 'live' ? {
      GOOGLE_CLIENT_ID: 'client', GOOGLE_CLIENT_SECRET: 'secret',
      GOOGLE_REDIRECT_URI: 'http://localhost:8080/api/integrations/google/callback',
      TOKEN_ENCRYPTION_KEY: key.toString('base64'),
    } : {}),
  });
  const store = new MemoryStore();
  const now = () => new Date();
  const url = await listen(t, createApp(env, () => false, { store, connectors: createConnectors(env, now, endpoints), now }).fetch);
  const token = (sub: string) => new SignJWT({}).setProtectedHeader({ alg: 'EdDSA', kid: 'k' })
    .setIssuer(issuer).setAudience(audience).setIssuedAt().setExpirationTime('5m').setSubject(sub).sign(signing.privateKey);
  const call = async (path: string, sub: string | null, init: RequestInit = {}) => fetch(url + path, {
    ...init, redirect: 'manual',
    headers: { ...(sub ? { authorization: `Bearer ${await token(sub)}` } : {}), 'content-type': 'application/json', ...init.headers },
  });
  return { call, store, google };
}

test('encryption is authenticated and bound to its owner', () => {
  const sealed = encryptSecret(key, 'refresh-secret', 'alice:google');
  assert.equal(decryptSecret(key, sealed, 'alice:google'), 'refresh-secret');
  assert.ok(!sealed.includes('refresh-secret'));
  assert.throws(() => decryptSecret(key, sealed, 'mallory:google'));
  assert.throws(() => decryptSecret(randomBytes(32), sealed, 'alice:google'));
});

test('live mode requires Google credentials and an encryption key', () => {
  const result = gatewayEnv.safeParse({ AUTH_SERVICE_URL: 'http://auth:3001', BETTER_AUTH_URL: issuer, FRONTEND_URL: frontend, STORE: 'memory', GOOGLE_MODE: 'live' });
  assert.equal(result.success, false);
});

test('every route except probes and the OAuth callback requires a valid JWT', async (t) => {
  const { call } = await setup(t, 'mock');
  assert.equal((await call('/healthz', null)).status, 200);
  assert.equal((await call('/readyz', null)).status, 200);
  for (const [path, method] of [['/api/integrations/connectors', 'GET'], ['/api/integrations/events', 'GET'],
    ['/api/integrations/google/status', 'GET'], ['/api/integrations/google/connect', 'POST'],
    ['/api/integrations/google/sync', 'POST'], ['/api/integrations/google/disconnect', 'POST']] as const) {
    const response = await call(path, null, { method, headers: { 'x-user-id': 'alice' } });
    assert.equal(response.status, 401, path);
  }
});

test('live OAuth flow: PKCE, browser binding, encrypted refresh token, sync to canonical events', async (t) => {
  const { call, store, google } = await setup(t, 'live');
  const connect = await call('/api/integrations/google/connect', 'alice', { method: 'POST', body: JSON.stringify({ sources: ['gmail', 'drive', 'calendar'] }) });
  assert.equal(connect.status, 200);
  const { url } = await connect.json() as { url: string };
  const authorize = new URL(url);
  assert.equal(authorize.searchParams.get('code_challenge_method'), 'S256');
  assert.equal(authorize.searchParams.get('access_type'), 'offline');
  assert.match(authorize.searchParams.get('scope') ?? '', /gmail\.readonly.*drive\.readonly.*calendar\.readonly/);
  const state = authorize.searchParams.get('state')!;
  google.seen.challenge = authorize.searchParams.get('code_challenge')!;
  const cookie = connect.headers.getSetCookie()[0]!;
  assert.match(cookie, /HttpOnly/);
  assert.match(cookie, /Path=\/api\/integrations\/google\/callback/);
  const browserCookie = cookie.split(';')[0]!;

  // A different browser (no cookie) cannot complete Alice's flow, and the state is burnt.
  const stolen = await call(`/api/integrations/google/callback?state=${state}&code=good-code`, null);
  assert.equal(stolen.status, 302);
  assert.match(stolen.headers.get('location')!, /status=error&reason=browser_mismatch/);
  assert.equal(await store.getConnection('alice', 'google'), null);

  // Fresh flow from the right browser succeeds.
  const again = await call('/api/integrations/google/connect', 'alice', { method: 'POST' });
  const url2 = new URL((await again.json() as { url: string }).url);
  google.seen.challenge = url2.searchParams.get('code_challenge')!;
  const cookie2 = again.headers.getSetCookie()[0]!.split(';')[0]!;
  const callback = await call(`/api/integrations/google/callback?state=${url2.searchParams.get('state')}&code=good-code`, null, { headers: { cookie: cookie2 } });
  assert.equal(callback.headers.get('location'), `${frontend}/integrations?provider=google&status=connected`);
  const replay = await call(`/api/integrations/google/callback?state=${url2.searchParams.get('state')}&code=good-code`, null, { headers: { cookie: cookie2 } });
  assert.match(replay.headers.get('location')!, /reason=invalid_state/);
  assert.ok(browserCookie);

  const connection = (await store.getConnection('alice', 'google'))!;
  assert.equal(connection.email, 'alice@example.com');
  assert.ok(connection.refreshTokenEnc && !connection.refreshTokenEnc.includes('refresh-secret'));

  const status = await (await call('/api/integrations/google/status', 'alice')).json() as { connected: boolean; sources: string[] };
  assert.deepEqual(status.sources, ['gmail', 'drive']);

  const sync = await call('/api/integrations/google/sync', 'alice', { method: 'POST', body: '{}' });
  assert.equal(sync.status, 200);
  const result = await sync.json() as { synced: number; counts: Record<string, number>; errors: Record<string, string> };
  assert.equal(result.synced, 2);
  assert.deepEqual(result.counts, { gmail: 1, drive: 1 });
  assert.deepEqual(result.errors, { calendar: 'scope_not_granted' });

  const { events } = await (await call('/api/integrations/events', 'alice')).json() as { events: unknown[] };
  assert.equal(events.length, 2);
  for (const e of events) canonicalEvent.parse(e);
  const mail = canonicalEvent.parse(events.find((e) => (e as { source_tool: string }).source_tool === 'gmail'));
  assert.equal(mail.content, 'Le budget est validé.');
  assert.equal(mail.author.email, 'bob@example.com');
  assert.equal(mail.permissions.visibility, 'private');
  assert.deepEqual(mail.permissions.read_users, ['alice']);
  assert.deepEqual(mail.permissions.read_emails, ['alice@example.com', 'bob@example.com', 'carol@example.com']);
  const doc = canonicalEvent.parse(events.find((e) => (e as { source_tool: string }).source_tool === 'google_drive'));
  assert.equal(doc.permissions.visibility, 'domain');
  assert.equal(doc.content.length, 8_000);
  assert.equal(doc.metadata.truncated, true);

  // Re-sync is idempotent and another user sees nothing.
  await call('/api/integrations/google/sync', 'alice', { method: 'POST', body: '{}' });
  assert.equal(((await (await call('/api/integrations/events', 'alice')).json()) as { count: number }).count, 2);
  assert.equal(((await (await call('/api/integrations/events', 'bob')).json()) as { count: number }).count, 0);

  const disconnect = await (await call('/api/integrations/google/disconnect', 'alice', { method: 'POST' })).json();
  assert.deepEqual(disconnect, { connected: false, revoked: true, deletedEvents: 2 });
  assert.deepEqual(google.seen.revoked, ['refresh-secret']);
  assert.equal(await store.getConnection('alice', 'google'), null);
});

test('mock mode connects without Google and seeds the demo dataset', async (t) => {
  const { call } = await setup(t, 'mock');
  const connect = await (await call('/api/integrations/google/connect', 'demo', { method: 'POST' })).json() as { mode: string; connected: boolean };
  assert.deepEqual([connect.mode, connect.connected], ['mock', true]);
  const sync = await (await call('/api/integrations/google/sync', 'demo', { method: 'POST', body: JSON.stringify({ sources: ['drive', 'calendar'] }) })).json() as { counts: Record<string, number> };
  assert.deepEqual(sync.counts, { drive: 5, calendar: 3 });
  const { events } = await (await call('/api/integrations/events?source=google_drive&limit=10', 'demo')).json() as { events: unknown[] };
  assert.equal(events.length, 5);
  for (const e of events) canonicalEvent.parse(e);
});

test('rejects malformed requests', async (t) => {
  const { call } = await setup(t, 'mock');
  assert.equal((await call('/api/integrations/google/connect', 'a', { method: 'POST', body: '{"sources":["slack"]}' })).status, 400);
  assert.equal((await call('/api/integrations/google/connect', 'a', { method: 'POST', body: '{bad' })).status, 400);
  assert.equal((await call('/api/integrations/google/sync', 'a', { method: 'POST', body: '{}' })).status, 409);
  await call('/api/integrations/google/connect', 'a', { method: 'POST' });
  assert.equal((await call('/api/integrations/google/sync', 'a', { method: 'POST', body: '{"sinceDays":365}' })).status, 400);
  assert.equal((await call('/api/integrations/events?limit=5000', 'a')).status, 400);
  assert.equal((await call('/api/integrations/google/sync', 'a', { method: 'POST', body: 'x'.repeat(20_000) })).status, 413);
});

test('htmlToText, gmailToDraft and calendarToDraft handle edge cases safely', () => {
  assert.equal(htmlToText('<p>Hello &amp; &#65; &#x27; &#99999999; &#xFFFFFF;</p>').trim(), "Hello & A ' &#99999999; &#xFFFFFF;");

  const htmlFallback = gmailToDraft({
    id: 'm2',
    threadId: 't2',
    internalDate: 'not-a-number',
    payload: {
      parts: [
        { mimeType: 'text/plain', body: { data: b64('   \n  ') } },
        { mimeType: 'text/html', body: { data: b64('<div>Contenu <b>HTML</b></div>') } },
      ],
    },
  }, new Date('2026-12-05T12:00:00.000Z'));
  assert.equal(htmlFallback.content.trim(), 'Contenu HTML');
  assert.equal(htmlFallback.timestamp, '2026-12-05T12:00:00.000Z');

  const allDay = calendarToDraft({
    id: 'e1',
    summary: 'Congé',
    visibility: 'confidential',
    start: { date: '2026-12-10' },
    end: { date: '2026-12-11' },
    organizer: { email: 'Alice@Example.com' },
  });
  assert.equal(allDay.visibility, 'private');
  assert.equal(allDay.metadata.all_day, true);
  assert.deepEqual(allDay.readEmails, ['Alice@Example.com']);
});

test('live sync refreshes invalidated cached access tokens, handles calendar, and reports 409 on revoked grants', async (t) => {
  let rejectAccess1 = false;
  const { call, google } = await setup(t, 'live', {
    includeCalendarScope: true,
    rejectAccessToken: (token) => rejectAccess1 && token === 'access-1',
  });

  const res = await call('/api/integrations/google/connect', 'alice', { method: 'POST' });
  const url2 = new URL((await res.json() as { url: string }).url);
  google.seen.challenge = url2.searchParams.get('code_challenge')!;
  const cookie = res.headers.getSetCookie()[0]!.split(';')[0]!;
  await call(`/api/integrations/google/callback?state=${url2.searchParams.get('state')}&code=good-code`, null, { headers: { cookie } });

  // Cached access-1 is rejected (401) -> connector evicts cache, refreshes to access-2, and succeeds including calendar.
  rejectAccess1 = true;
  const sync1 = await call('/api/integrations/google/sync', 'alice', { method: 'POST', body: JSON.stringify({ sources: ['calendar'] }) });
  assert.equal(sync1.status, 200);
  const body1 = await sync1.json() as { synced: number; counts: Record<string, number> };
  assert.deepEqual(body1.counts, { calendar: 1 });
  assert.equal(google.seen.refreshes, 1);

  // If access token is rejected and refresh fails with invalid_grant -> 409 reauthorization_required.
  let rejectAllBobTokens = false;
  const { call: callRevoked, google: googleRevoked } = await setup(t, 'live', {
    rejectAccessToken: () => rejectAllBobTokens,
    rejectRefresh: true,
  });
  const c2 = await callRevoked('/api/integrations/google/connect', 'bob', { method: 'POST' });
  const u2 = new URL((await c2.json() as { url: string }).url);
  googleRevoked.seen.challenge = u2.searchParams.get('code_challenge')!;
  const ck2 = c2.headers.getSetCookie()[0]!.split(';')[0]!;
  const cb2 = await callRevoked(`/api/integrations/google/callback?state=${u2.searchParams.get('state')}&code=good-code`, null, { headers: { cookie: ck2 } });
  assert.match(cb2.headers.get('location')!, /status=connected/);
  rejectAllBobTokens = true;
  const failedSync = await callRevoked('/api/integrations/google/sync', 'bob', { method: 'POST', body: '{}' });
  assert.equal(failedSync.status, 409);
  assert.deepEqual(await failedSync.json(), { error: 'reauthorization_required' });
});

test('disconnect aborts and waits for in-flight sync so no events remain after GDPR erasure', async (t) => {
  let enteredSync!: () => void;
  const inSync = new Promise<void>((resolve) => { enteredSync = resolve; });
  let releaseSync!: () => void;
  const gate = new Promise<void>((resolve) => { releaseSync = resolve; });

  const { call, store, google } = await setup(t, 'live', {
    onGmailList: async () => {
      enteredSync();
      await gate;
    },
  });

  const c = await call('/api/integrations/google/connect', 'alice', { method: 'POST' });
  const u = new URL((await c.json() as { url: string }).url);
  google.seen.challenge = u.searchParams.get('code_challenge')!;
  const ck = c.headers.getSetCookie()[0]!.split(';')[0]!;
  await call(`/api/integrations/google/callback?state=${u.searchParams.get('state')}&code=good-code`, null, { headers: { cookie: ck } });

  const syncPromise = call('/api/integrations/google/sync', 'alice', { method: 'POST', body: JSON.stringify({ sources: ['gmail'] }) });
  await inSync;

  // Concurrent sync is rejected with 409 sync_in_progress.
  const dup = await call('/api/integrations/google/sync', 'alice', { method: 'POST', body: '{}' });
  assert.equal(dup.status, 409);
  assert.deepEqual(await dup.json(), { error: 'sync_in_progress' });

  // Disconnect runs while sync is mid-flight; releaseSync is NOT called yet, AbortController cancels fetch immediately.
  const disconnectPromise = call('/api/integrations/google/disconnect', 'alice', { method: 'POST' });
  const [syncRes, discRes] = await Promise.all([syncPromise, disconnectPromise]);
  releaseSync();
  assert.equal(syncRes.status, 409);
  assert.equal(discRes.status, 200);
  assert.equal(await store.getConnection('alice', 'google'), null);
  assert.deepEqual(await store.listEvents('alice', { limit: 10 }), []);
});

test('sync starting during in-flight disconnect is rejected with 409 not_connected', async (t) => {
  let enteredRevoke!: () => void;
  const inRevoke = new Promise<void>((resolve) => { enteredRevoke = resolve; });
  let releaseRevoke!: () => void;
  const gate = new Promise<void>((resolve) => { releaseRevoke = resolve; });

  const { call, store, google } = await setup(t, 'live', {
    onRevoke: async () => {
      enteredRevoke();
      await gate;
    },
  });

  const c = await call('/api/integrations/google/connect', 'alice', { method: 'POST' });
  const u = new URL((await c.json() as { url: string }).url);
  google.seen.challenge = u.searchParams.get('code_challenge')!;
  const ck = c.headers.getSetCookie()[0]!.split(';')[0]!;
  await call(`/api/integrations/google/callback?state=${u.searchParams.get('state')}&code=good-code`, null, { headers: { cookie: ck } });

  const disconnectPromise = call('/api/integrations/google/disconnect', 'alice', { method: 'POST' });
  await inRevoke;

  const blockedSync = await call('/api/integrations/google/sync', 'alice', { method: 'POST', body: '{}' });
  assert.equal(blockedSync.status, 409);
  assert.deepEqual(await blockedSync.json(), { error: 'not_connected' });

  releaseRevoke();
  const discRes = await disconnectPromise;
  assert.equal(discRes.status, 200);
  assert.equal(await store.getConnection('alice', 'google'), null);
  assert.deepEqual(await store.listEvents('alice', { limit: 10 }), []);
});

test('queued disconnects keep sync blocked and serialize connection writes', async (t) => {
  const store = new MemoryStore();
  const now = () => new Date();
  const google = new GoogleConnector({ mode: 'mock', now });
  const app = googleRoutes({ store, google, frontendUrl: frontend, secureCookies: false, now, requireAuth: async (c, next) => {
    c.set('userId', 'alice');
    await next();
  } });
  const post = async (path: string) => app.request(path, { method: 'POST' });
  assert.equal((await post('/connect')).status, 200);

  const gate = () => {
    let resolve!: () => void;
    const promise = new Promise<void>((done) => { resolve = done; });
    return { promise, resolve };
  };
  const first = gate();
  const second = gate();
  const enteredFirst = gate();
  const enteredSecond = gate();
  const deleteEvents = store.deleteEvents.bind(store);
  let deletions = 0;
  t.mock.method(store, 'deleteEvents', async (...args: Parameters<typeof deleteEvents>) => {
    if (++deletions === 1) {
      enteredFirst.resolve();
      await first.promise;
    } else {
      enteredSecond.resolve();
      await second.promise;
    }
    return deleteEvents(...args);
  });

  const pending = [post('/disconnect')];
  try {
    await enteredFirst.promise;
    pending.push(post('/disconnect'), post('/disconnect'));
    await setImmediate();
    first.resolve();
    await enteredSecond.promise;
    await setImmediate();
    assert.equal(deletions, 2, 'the third disconnect must wait for the second');

    let reconnected = false;
    pending.push(post('/connect').then((response) => { reconnected = true; return response; }));
    const sync = await post('/sync');
    assert.equal(sync.status, 409);
    assert.deepEqual(await sync.json(), { error: 'not_connected' });
    assert.equal(reconnected, false);
  } finally {
    first.resolve();
    second.resolve();
    await Promise.all(pending);
  }
  assert.deepEqual((await Promise.all(pending)).map(({ status }) => status), [200, 200, 200, 200]);
  assert.equal(deletions, 3);
  assert.ok(await store.getConnection('alice', 'google'));
});

test('drive ignores prototype-key mimeTypes in both classification and export selection', async (t) => {
  const draft = driveToDraft({
    id: 'proto-1',
    name: 'Odd File',
    mimeType: 'toString',
    modifiedTime: '2026-12-05T10:00:00Z',
  }, null);
  assert.equal(draft.contentType, 'file');

  let exportCalled = false;
  const driveUrl = await listen(t, (req) => {
    const pathname = new URL(req.url).pathname;
    if (pathname.endsWith('/export')) exportCalled = true;
    if (pathname === '/files') {
      return Response.json({
        files: [{ id: 'proto-1', name: 'Odd File', mimeType: 'toString', modifiedTime: '2026-12-05T10:00:00Z' }],
      });
    }
    return new Response(null, { status: 404 });
  });
  const api = new GoogleApi({ ...googleEndpoints, drive: driveUrl }, { clientId: 'c', clientSecret: 's', redirectUri: 'http://localhost:8080/cb' });
  const drafts = await fetchDrive(api, 'tok', 7, 10, new Date('2026-12-05T10:00:00Z'));
  assert.equal(drafts.length, 1);
  assert.equal(drafts[0]?.contentType, 'file');
  assert.equal(exportCalled, false);
});
