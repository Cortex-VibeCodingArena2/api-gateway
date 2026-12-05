import assert from 'node:assert/strict';
import type { AddressInfo } from 'node:net';
import { test, type TestContext } from 'node:test';
import { serve } from '@hono/node-server';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import { createApp } from '../src/app.js';
import { gatewayEnv } from '../src/env.js';

const issuer = 'http://localhost:8080';
const frontend = 'http://localhost:5173';
const audience = 'cortex-api';

type Handler = Parameters<typeof serve>[0]['fetch'];

async function listen(t: TestContext, fetchHandler: Handler) {
  const server = serve({ fetch: fetchHandler, hostname: '127.0.0.1', port: 0 });
  t.after(() => new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))));
  await new Promise<void>((resolve, reject) => server.once('listening', resolve).once('error', reject));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

async function setup(t: TestContext, integrationHandler?: Handler) {
  const signing = await generateKeyPair('EdDSA');
  const jwk = { ...await exportJWK(signing.publicKey), alg: 'EdDSA', kid: 'k' };
  const authUrl = await listen(t, () => Response.json({ keys: [jwk] }));
  const integrationUrl = integrationHandler ? await listen(t, integrationHandler) : undefined;
  const env = gatewayEnv.parse({
    AUTH_SERVICE_URL: authUrl,
    ...(integrationUrl ? { INTEGRATION_SERVICE_URL: integrationUrl } : {}),
    BETTER_AUTH_URL: issuer,
    FRONTEND_URL: frontend,
  });
  const url = await listen(t, createApp(env).fetch);
  const token = (sub: string) => new SignJWT({}).setProtectedHeader({ alg: 'EdDSA', kid: 'k' })
    .setIssuer(issuer).setAudience(audience).setIssuedAt().setExpirationTime('5m').setSubject(sub).sign(signing.privateKey);
  const call = async (path: string, sub: string | null, init: RequestInit = {}) => fetch(url + path, {
    ...init,
    redirect: 'manual',
    headers: {
      ...(sub ? { authorization: `Bearer ${await token(sub)}` } : {}),
      'content-type': 'application/json',
      ...init.headers,
    },
  });
  return { call, token };
}

test('gatewayEnv validates INTEGRATION_SERVICE_URL as an optional internal origin', () => {
  const parsed = gatewayEnv.parse({
    AUTH_SERVICE_URL: 'http://auth-service:3001',
    INTEGRATION_SERVICE_URL: 'http://integration-service:3002',
    BETTER_AUTH_URL: issuer,
    FRONTEND_URL: frontend,
  });
  assert.equal(parsed.INTEGRATION_SERVICE_URL?.origin, 'http://integration-service:3002');

  assert.throws(() => gatewayEnv.parse({
    AUTH_SERVICE_URL: 'http://auth-service:3001',
    INTEGRATION_SERVICE_URL: 'http://integration-service:3002/extra',
    BETTER_AUTH_URL: issuer,
    FRONTEND_URL: frontend,
  }));
  assert.throws(() => gatewayEnv.parse({
    AUTH_SERVICE_URL: 'http://auth-service:3001',
    INTEGRATION_SERVICE_URL: 'http://user:pass@integration-service:3002',
    BETTER_AUTH_URL: issuer,
    FRONTEND_URL: frontend,
  }));
});

test('integration routes require JWT except google callback and reject untrusted paths/oversized bodies before proxying', async (t) => {
  let upstreamCalls = 0;
  const { call } = await setup(t, () => {
    upstreamCalls++;
    return Response.json({ ok: true });
  });

  for (const [path, method] of [
    ['/api/integrations/connectors', 'GET'],
    ['/api/integrations/events', 'GET'],
    ['/api/integrations/google/status', 'GET'],
    ['/api/integrations/google/connect', 'POST'],
    ['/api/integrations/google/sync', 'POST'],
    ['/api/integrations/google/disconnect', 'POST'],
    ['/api/integrations/relevance/pending', 'GET'],
    ['/api/integrations/relevance/pending/item-1', 'POST'],
  ] as const) {
    const response = await call(path, null, { method, headers: { 'x-user-id': 'alice' } });
    assert.equal(response.status, 401, path);
    assert.equal(response.headers.get('www-authenticate'), 'Bearer');
  }

  assert.equal((await call('/api/integrations/%2Fsecret', 'alice')).status, 404);
  assert.equal((await call('/api/integrations/google/sync', 'alice', { method: 'POST', body: 'x'.repeat(20_000) })).status, 413);
  assert.equal(upstreamCalls, 0);
});

test('integration proxy forwards JWT, strips x-user-* and auth cookies, and preserves callback cookies and redirects', async (t) => {
  const seen: Array<{ path: string; search: string; method: string; body: string; headers: Headers }> = [];
  const { call } = await setup(t, async (request) => {
    const u = new URL(request.url);
    seen.push({ path: u.pathname, search: u.search, method: request.method, body: await request.text(), headers: request.headers });
    if (u.pathname === '/api/integrations/google/connect') {
      return Response.json({ mode: 'live', connected: false, url: 'https://accounts.google.com/auth' }, {
        headers: { 'set-cookie': 'cortex_google_oauth=nonce123; Path=/api/integrations/google/callback; HttpOnly; SameSite=Lax' },
      });
    }
    if (u.pathname === '/api/integrations/google/callback') {
      return new Response(null, {
        status: 302,
        headers: {
          location: `${frontend}/integrations?provider=google&status=connected`,
          'set-cookie': 'cortex_google_oauth=; Path=/api/integrations/google/callback; Max-Age=0',
        },
      });
    }
    return Response.json({ count: 1, events: [] });
  });

  const connect = await call('/api/integrations/google/connect', 'alice', {
    method: 'POST',
    body: JSON.stringify({ sources: ['gmail'] }),
    headers: { cookie: 'better-auth.session_token=secret', 'x-user-id': 'mallory' },
  });
  assert.equal(connect.status, 200);
  assert.equal(connect.headers.get('cache-control'), 'no-store');
  assert.match(connect.headers.getSetCookie()[0] ?? '', /^cortex_google_oauth=nonce123;/);

  const events = await call('/api/integrations/events?connector=google&limit=10', 'alice', {
    headers: { cookie: 'better-auth.session_token=secret', 'x-user-role': 'admin' },
  });
  assert.equal(events.status, 200);

  const callback = await call('/api/integrations/google/callback?state=abc&code=123', null, {
    headers: { cookie: 'cortex_google_oauth=nonce123' },
  });
  assert.equal(callback.status, 302);
  assert.equal(callback.headers.get('location'), `${frontend}/integrations?provider=google&status=connected`);
  assert.match(callback.headers.getSetCookie()[0] ?? '', /^cortex_google_oauth=;/);

  assert.equal(seen.length, 3);
  assert.equal(seen[0]!.path, '/api/integrations/google/connect');
  assert.equal(seen[0]!.body, '{"sources":["gmail"]}');
  assert.match(seen[0]!.headers.get('authorization') ?? '', /^Bearer /);
  assert.equal(seen[0]!.headers.get('cookie'), null);
  assert.equal(seen[0]!.headers.get('x-user-id'), null);
  assert.equal(seen[0]!.headers.get('x-forwarded-host'), 'localhost:8080');
  assert.equal(seen[0]!.headers.get('x-forwarded-proto'), 'http');
  assert.equal(seen[0]!.headers.get('x-forwarded-for'), '127.0.0.1');

  assert.equal(seen[1]!.search, '?connector=google&limit=10');
  assert.equal(seen[1]!.headers.get('cookie'), null);
  assert.equal(seen[1]!.headers.get('x-user-role'), null);

  assert.equal(seen[2]!.path, '/api/integrations/google/callback');
  assert.equal(seen[2]!.search, '?state=abc&code=123');
  assert.equal(seen[2]!.headers.get('cookie'), 'cortex_google_oauth=nonce123');
});

test('integration proxy forwards relevance pending GET and POST routes with JWT, strips forged x-user-* headers, and preserves body', async (t) => {
  const seen: Array<{ method: string; path: string; search: string; body: string; headers: Headers }> = [];
  const { call, token } = await setup(t, async (request) => {
    const u = new URL(request.url);
    seen.push({ method: request.method, path: u.pathname, search: u.search, body: await request.text(), headers: request.headers });
    return Response.json({ ok: true, path: u.pathname });
  });

  const unauthList = await call('/api/integrations/relevance/pending', null, {
    headers: { 'x-user-id': 'mallory', 'x-user-role': 'direction' },
  });
  assert.equal(unauthList.status, 401);
  assert.equal(unauthList.headers.get('www-authenticate'), 'Bearer');

  const unauthAction = await call('/api/integrations/relevance/pending/rel_42-ab', null, {
    method: 'POST',
    body: JSON.stringify({ action: 'keep' }),
    headers: { 'x-user-id': 'mallory', 'x-user-role': 'direction' },
  });
  assert.equal(unauthAction.status, 401);
  assert.equal(unauthAction.headers.get('www-authenticate'), 'Bearer');
  assert.equal(seen.length, 0);

  const jwt = await token('alice');

  const list = await call('/api/integrations/relevance/pending', null, {
    headers: {
      authorization: `Bearer ${jwt}`,
      cookie: 'better-auth.session_token=secret',
      'x-user-id': 'mallory',
      'x-user-role': 'admin',
      'x-user-email': 'hacker@evil.example',
    },
  });
  assert.equal(list.status, 200);
  assert.equal(list.headers.get('cache-control'), 'no-store');
  assert.deepEqual(await list.json(), { ok: true, path: '/api/integrations/relevance/pending' });

  const payload = JSON.stringify({ action: 'keep' });
  const decide = await call('/api/integrations/relevance/pending/rel_42-ab', null, {
    method: 'POST',
    body: payload,
    headers: {
      authorization: `Bearer ${jwt}`,
      cookie: 'better-auth.session_token=secret',
      'x-user-id': 'mallory',
      'x-user-role': 'admin',
      'x-user-email': 'hacker@evil.example',
    },
  });
  assert.equal(decide.status, 200);
  assert.equal(decide.headers.get('cache-control'), 'no-store');
  assert.deepEqual(await decide.json(), { ok: true, path: '/api/integrations/relevance/pending/rel_42-ab' });

  assert.equal(seen.length, 2);
  assert.equal(seen[0]!.method, 'GET');
  assert.equal(seen[0]!.path, '/api/integrations/relevance/pending');
  assert.equal(seen[0]!.headers.get('authorization'), `Bearer ${jwt}`);
  assert.equal(seen[0]!.headers.get('cookie'), null);
  assert.equal(seen[0]!.headers.get('x-user-id'), null);
  assert.equal(seen[0]!.headers.get('x-user-role'), null);
  assert.equal(seen[0]!.headers.get('x-user-email'), null);
  assert.equal(seen[0]!.headers.get('x-forwarded-host'), 'localhost:8080');
  assert.equal(seen[0]!.headers.get('x-forwarded-proto'), 'http');
  assert.equal(seen[0]!.headers.get('x-forwarded-for'), '127.0.0.1');

  assert.equal(seen[1]!.method, 'POST');
  assert.equal(seen[1]!.path, '/api/integrations/relevance/pending/rel_42-ab');
  assert.equal(seen[1]!.body, payload);
  assert.equal(seen[1]!.headers.get('content-type'), 'application/json');
  assert.equal(seen[1]!.headers.get('authorization'), `Bearer ${jwt}`);
  assert.equal(seen[1]!.headers.get('cookie'), null);
  assert.equal(seen[1]!.headers.get('x-user-id'), null);
  assert.equal(seen[1]!.headers.get('x-user-role'), null);
  assert.equal(seen[1]!.headers.get('x-user-email'), null);
  assert.equal(seen[1]!.headers.get('x-forwarded-host'), 'localhost:8080');
  assert.equal(seen[1]!.headers.get('x-forwarded-proto'), 'http');
  assert.equal(seen[1]!.headers.get('x-forwarded-for'), '127.0.0.1');
});

test('returns 503 when INTEGRATION_SERVICE_URL is unset and 502 when upstream is unreachable', async (t) => {
  const { call: callUnconfigured } = await setup(t);
  assert.equal((await callUnconfigured('/api/integrations/google/status', null)).status, 401);
  const unconfigured = await callUnconfigured('/api/integrations/google/status', 'alice');
  assert.equal(unconfigured.status, 503);
  assert.deepEqual(await unconfigured.json(), { error: 'integration_service_unavailable' });

  const authUrl = await listen(t, async () => {
    const kp = await generateKeyPair('EdDSA');
    return Response.json({ keys: [{ ...await exportJWK(kp.publicKey), alg: 'EdDSA', kid: 'k' }] });
  });
  const env = gatewayEnv.parse({
    AUTH_SERVICE_URL: authUrl,
    INTEGRATION_SERVICE_URL: 'http://127.0.0.1:1',
    BETTER_AUTH_URL: issuer,
    FRONTEND_URL: frontend,
  });
  const url = await listen(t, createApp(env).fetch);
  const cb = await fetch(`${url}/api/integrations/google/callback?state=s&code=c`, { redirect: 'manual' });
  assert.equal(cb.status, 502);
  assert.deepEqual(await cb.json(), { error: 'integration_service_unavailable' });
});
