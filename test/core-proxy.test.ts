import assert from 'node:assert/strict';
import { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { test, type TestContext } from 'node:test';
import { serve } from '@hono/node-server';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import { createApp } from '../src/app.js';
import { gatewayEnv } from '../src/env.js';
import { createCoreProxy } from '../src/routes/core-proxy.js';

const issuer = 'http://localhost:8080';
const frontend = 'http://localhost:5173';
const audience = 'cortex-api';

type Handler = Parameters<typeof serve>[0]['fetch'];

async function listen(t: TestContext, fetchHandler: Handler) {
  const server = serve({ fetch: fetchHandler, hostname: '127.0.0.1', port: 0 });
  t.after(() => {
    const closing = new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
    if (server instanceof Server) server.closeAllConnections();
    return closing;
  });
  await new Promise<void>((resolve, reject) => server.once('listening', resolve).once('error', reject));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

test('core routes require JWT, inject verified x-user-id/role/email, strip forged headers, and block /internal/*', async (t) => {
  const signing = await generateKeyPair('EdDSA');
  const jwk = { ...await exportJWK(signing.publicKey), alg: 'EdDSA', kid: 'k' };
  const authUrl = await listen(t, () => Response.json({ keys: [jwk] }));
  const seen: Array<{ path: string; method: string; headers: Headers; body: string }> = [];
  const coreUrl = await listen(t, async (request) => {
    seen.push({ path: new URL(request.url).pathname, method: request.method, headers: request.headers, body: await request.text() });
    return new Response('event: done\ndata: {"ok":true}\n\n', {
      status: 200,
      headers: { 'content-type': 'text/event-stream' },
    });
  });

  const env = gatewayEnv.parse({
    AUTH_SERVICE_URL: authUrl,
    CORE_SERVICE_URL: coreUrl,
    INTEGRATION_SERVICE_URL: coreUrl,
    BETTER_AUTH_URL: issuer,
    FRONTEND_URL: frontend,
  });
  const gwUrl = await listen(t, createApp(env).fetch);

  const jwt = await new SignJWT({ email: 'Claire@Cortex-Demo.fr', role: 'Finance' })
    .setProtectedHeader({ alg: 'EdDSA', kid: 'k' })
    .setIssuer(issuer).setAudience(audience).setIssuedAt().setExpirationTime('5m').setSubject('claire')
    .sign(signing.privateKey);

  assert.equal((await fetch(`${gwUrl}/chat`, { method: 'POST', body: '{}' })).status, 401);
  assert.equal((await fetch(`${gwUrl}/internal/ingest`, { method: 'POST', headers: { authorization: `Bearer ${jwt}` } })).status, 404);

  const chatRes = await fetch(`${gwUrl}/chat`, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${jwt}`,
      'content-type': 'application/json',
      origin: frontend,
      'x-user-id': 'alexandre',
      'x-user-role': 'direction',
      'x-user-email': 'hacker@evil.example',
    },
    body: JSON.stringify({ message: 'Trésorerie ?' }),
  });
  assert.equal(chatRes.status, 200);
  assert.equal(chatRes.headers.get('content-type'), 'text/event-stream');
  assert.equal(chatRes.headers.get('access-control-allow-origin'), frontend);
  assert.match(await chatRes.text(), /"ok":true/);

  const insightsRes = await fetch(`${gwUrl}/insights/bus-factor`, {
    headers: { authorization: `Bearer ${jwt}` },
  });
  assert.equal(insightsRes.status, 200);

  const alertsRes = await fetch(`${gwUrl}/alerts`, {
    headers: { authorization: `Bearer ${jwt}` },
  });
  assert.equal(alertsRes.status, 200);

  const procRes = await fetch(`${gwUrl}/processes/draft`, {
    method: 'POST',
    headers: { authorization: `Bearer ${jwt}`, 'content-type': 'application/json' },
    body: JSON.stringify({ topic: 'Achats' }),
  });
  assert.equal(procRes.status, 200);

  const preferences = '/api/integrations/relevance/preferences';
  const changes = [
    { path: '/processes/proc-123', method: 'PUT', body: JSON.stringify({ title: 'Achats' }) },
    { path: `/alerts/${encodeURIComponent('alert-drift-doc:version.1')}`, method: 'PATCH', body: '{"status":"resolved"}' },
    { path: preferences, method: 'PUT', body: ' '.repeat(17 * 1024) + '{}' },
  ];
  const headers = { authorization: `Bearer ${jwt}`, 'content-type': 'application/json' };
  for (const { path, method, body } of changes) {
    const response = await fetch(gwUrl + path, { method, headers, body });
    assert.equal(response.status, 200);
    await response.body?.cancel();
  }
  assert.equal((await fetch(gwUrl + preferences, { method: 'PUT', body: '{}' })).status, 401);
  assert.equal((await fetch(gwUrl + preferences, { method: 'PUT', headers, body: ' '.repeat(129 * 1024) })).status, 413);
  assert.equal((await fetch(`${gwUrl}/api/integrations/google/sync`, { method: 'POST', headers, body: ' '.repeat(17 * 1024) })).status, 413);
  assert.deepEqual(seen.slice(4).map(({ path, method, body }) => ({ path, method, body })), changes);
  assert.equal(seen[0]!.path, '/chat');
  assert.equal(seen[0]!.headers.get('x-user-id'), 'claire');
  assert.equal(seen[0]!.headers.get('x-user-role'), 'finance');
  assert.equal(seen[0]!.headers.get('x-user-email'), 'claire@cortex-demo.fr');
  assert.equal(seen[1]!.path, '/insights/bus-factor');
  assert.equal(seen[1]!.headers.get('x-user-role'), 'finance');
  assert.equal(seen[2]!.path, '/alerts');
  assert.equal(seen[3]!.path, '/processes/draft');
});

test('GET /org proxies with verified identity headers, requires JWT, and rejects non-GET methods', async (t) => {
  const signing = await generateKeyPair('EdDSA');
  const jwk = { ...await exportJWK(signing.publicKey), alg: 'EdDSA', kid: 'k' };
  const authUrl = await listen(t, () => Response.json({ keys: [jwk] }));
  const seen: Array<{ method: string; path: string; headers: Headers }> = [];
  const coreUrl = await listen(t, async (request) => {
    seen.push({ method: request.method, path: new URL(request.url).pathname, headers: request.headers });
    return Response.json({ nodes: [] });
  });

  const env = gatewayEnv.parse({
    AUTH_SERVICE_URL: authUrl,
    CORE_SERVICE_URL: coreUrl,
    BETTER_AUTH_URL: issuer,
    FRONTEND_URL: frontend,
  });
  const gwUrl = await listen(t, createApp(env).fetch);

  const jwt = await new SignJWT({ email: 'Claire@Cortex-Demo.fr', role: 'Finance' })
    .setProtectedHeader({ alg: 'EdDSA', kid: 'k' })
    .setIssuer(issuer).setAudience(audience).setIssuedAt().setExpirationTime('5m').setSubject('claire')
    .sign(signing.privateKey);

  const unauth = await fetch(`${gwUrl}/org`);
  assert.equal(unauth.status, 401);
  assert.equal(unauth.headers.get('www-authenticate'), 'Bearer');

  const ok = await fetch(`${gwUrl}/org`, {
    headers: {
      authorization: `Bearer ${jwt}`,
      origin: frontend,
      'x-user-id': 'alexandre',
      'x-user-role': 'direction',
      'x-user-email': 'hacker@evil.example',
    },
  });
  assert.equal(ok.status, 200);
  assert.equal(ok.headers.get('cache-control'), 'no-store');
  assert.equal(ok.headers.get('access-control-allow-origin'), frontend);
  assert.deepEqual(await ok.json(), { nodes: [] });

  for (const method of ['POST', 'PUT', 'PATCH', 'DELETE'] as const) {
    const rejected = await fetch(`${gwUrl}/org`, {
      method,
      headers: { authorization: `Bearer ${jwt}`, 'content-type': 'application/json' },
      body: method === 'DELETE' ? undefined : '{}',
    });
    assert.equal(rejected.status, 404, method);
  }
  assert.equal((await fetch(`${gwUrl}/org/extra`, { headers: { authorization: `Bearer ${jwt}` } })).status, 404);

  assert.equal(seen.length, 1);
  assert.equal(seen[0]!.method, 'GET');
  assert.equal(seen[0]!.path, '/org');
  assert.equal(seen[0]!.headers.get('x-user-id'), 'claire');
  assert.equal(seen[0]!.headers.get('x-user-role'), 'finance');
  assert.equal(seen[0]!.headers.get('x-user-email'), 'claire@cortex-demo.fr');
  assert.equal(seen[0]!.headers.get('authorization'), null);
});

test('proxy forwards request bodies intact for PATCH /alerts/:id, PUT /processes/:id, and DELETE with optional body', async (t) => {
  const signing = await generateKeyPair('EdDSA');
  const jwk = { ...await exportJWK(signing.publicKey), alg: 'EdDSA', kid: 'k' };
  const authUrl = await listen(t, () => Response.json({ keys: [jwk] }));
  const seen: Array<{ method: string; path: string; headers: Headers; body: string }> = [];
  const coreUrl = await listen(t, async (request) => {
    seen.push({
      method: request.method,
      path: new URL(request.url).pathname,
      headers: request.headers,
      body: await request.text(),
    });
    return Response.json({ ok: true });
  });

  const env = gatewayEnv.parse({
    AUTH_SERVICE_URL: authUrl,
    CORE_SERVICE_URL: coreUrl,
    BETTER_AUTH_URL: issuer,
    FRONTEND_URL: frontend,
  });
  const gwUrl = await listen(t, createApp(env).fetch);

  const jwt = await new SignJWT({ email: 'Claire@Cortex-Demo.fr', role: 'Finance' })
    .setProtectedHeader({ alg: 'EdDSA', kid: 'k' })
    .setIssuer(issuer).setAudience(audience).setIssuedAt().setExpirationTime('5m').setSubject('claire')
    .sign(signing.privateKey);

  const patchPayload = JSON.stringify({ read: true });
  const patchRes = await fetch(`${gwUrl}/alerts/alert-42`, {
    method: 'PATCH',
    headers: { authorization: `Bearer ${jwt}`, 'content-type': 'application/json' },
    body: patchPayload,
  });
  assert.equal(patchRes.status, 200);

  const putPayload = JSON.stringify({ title: 'Achats', steps: ['Demande', 'Validation'] });
  const putRes = await fetch(`${gwUrl}/processes/proc-7`, {
    method: 'PUT',
    headers: { authorization: `Bearer ${jwt}`, 'content-type': 'application/json' },
    body: putPayload,
  });
  assert.equal(putRes.status, 200);

  const deletePayload = JSON.stringify({ reason: 'obsolete' });
  const deleteWithBodyRes = await fetch(`${gwUrl}/processes/proc-7`, {
    method: 'DELETE',
    headers: { authorization: `Bearer ${jwt}`, 'content-type': 'application/json' },
    body: deletePayload,
  });
  assert.equal(deleteWithBodyRes.status, 200);

  const deleteNoBodyRes = await fetch(`${gwUrl}/processes/proc-8`, {
    method: 'DELETE',
    headers: { authorization: `Bearer ${jwt}` },
  });
  assert.equal(deleteNoBodyRes.status, 200);

  assert.equal(seen.length, 4);

  assert.equal(seen[0]!.method, 'PATCH');
  assert.equal(seen[0]!.path, '/alerts/alert-42');
  assert.equal(seen[0]!.body, patchPayload);
  assert.equal(seen[0]!.headers.get('content-type'), 'application/json');
  assert.equal(seen[0]!.headers.get('x-user-id'), 'claire');

  assert.equal(seen[1]!.method, 'PUT');
  assert.equal(seen[1]!.path, '/processes/proc-7');
  assert.equal(seen[1]!.body, putPayload);
  assert.equal(seen[1]!.headers.get('content-type'), 'application/json');
  assert.equal(seen[1]!.headers.get('x-user-id'), 'claire');

  assert.equal(seen[2]!.method, 'DELETE');
  assert.equal(seen[2]!.path, '/processes/proc-7');
  assert.equal(seen[2]!.body, deletePayload);
  assert.equal(seen[2]!.headers.get('content-type'), 'application/json');

  assert.equal(seen[3]!.method, 'DELETE');
  assert.equal(seen[3]!.path, '/processes/proc-8');
  assert.equal(seen[3]!.body, '');
  assert.equal(seen[3]!.headers.get('content-length'), null);
});

test('core routes return 503 when CORE_SERVICE_URL is unset', async (t) => {
  const signing = await generateKeyPair('EdDSA');
  const jwk = { ...await exportJWK(signing.publicKey), alg: 'EdDSA', kid: 'k' };
  const authUrl = await listen(t, () => Response.json({ keys: [jwk] }));
  const env = gatewayEnv.parse({ AUTH_SERVICE_URL: authUrl, BETTER_AUTH_URL: issuer, FRONTEND_URL: frontend });
  const gwUrl = await listen(t, createApp(env).fetch);
  const jwt = await new SignJWT({}).setProtectedHeader({ alg: 'EdDSA', kid: 'k' })
    .setIssuer(issuer).setAudience(audience).setIssuedAt().setExpirationTime('5m').setSubject('thomas')
    .sign(signing.privateKey);
  const res = await fetch(`${gwUrl}/chat`, { method: 'POST', headers: { authorization: `Bearer ${jwt}` }, body: '{}' });
  assert.equal(res.status, 503);
  assert.deepEqual(await res.json(), { error: 'core_service_unavailable' });

  const orgRes = await fetch(`${gwUrl}/org`, { headers: { authorization: `Bearer ${jwt}` } });
  assert.equal(orgRes.status, 503);
  assert.deepEqual(await orgRes.json(), { error: 'core_service_unavailable' });
});

test('POST /challenge returns 404 and never calls upstream', async (t) => {
  const signing = await generateKeyPair('EdDSA');
  const jwk = { ...await exportJWK(signing.publicKey), alg: 'EdDSA', kid: 'k' };
  const authUrl = await listen(t, () => Response.json({ keys: [jwk] }));
  let upstreamCalls = 0;
  const coreUrl = await listen(t, () => {
    upstreamCalls++;
    return Response.json({ ok: true });
  });

  const env = gatewayEnv.parse({
    AUTH_SERVICE_URL: authUrl,
    CORE_SERVICE_URL: coreUrl,
    BETTER_AUTH_URL: issuer,
    FRONTEND_URL: frontend,
  });
  const gwUrl = await listen(t, createApp(env).fetch);

  const jwt = await new SignJWT({ email: 'Claire@Cortex-Demo.fr', role: 'Finance' })
    .setProtectedHeader({ alg: 'EdDSA', kid: 'k' })
    .setIssuer(issuer).setAudience(audience).setIssuedAt().setExpirationTime('5m').setSubject('claire')
    .sign(signing.privateKey);

  const authed = await fetch(`${gwUrl}/challenge`, {
    method: 'POST',
    headers: { authorization: `Bearer ${jwt}`, 'content-type': 'application/json' },
    body: JSON.stringify({ prompt: 'test' }),
  });
  assert.equal(authed.status, 404);

  const unauthed = await fetch(`${gwUrl}/challenge`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ prompt: 'test' }),
  });
  assert.equal(unauthed.status, 404);

  const directProxy = createCoreProxy(new URL(coreUrl), new URL(issuer));
  const direct = await directProxy(
    new Request(`${issuer}/challenge`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ prompt: 'test' }),
    }),
    '127.0.0.1',
  );
  assert.equal(direct.status, 404);
  assert.deepEqual(await direct.json(), { error: 'not_found' });

  assert.equal(upstreamCalls, 0);
});

test('le dépôt de document pour un processus accepte 5 Mo en multipart, les autres routes core restent à 256 Ko', async (t) => {
  const signing = await generateKeyPair('EdDSA');
  const jwk = { ...await exportJWK(signing.publicKey), alg: 'EdDSA', kid: 'k' };
  const authUrl = await listen(t, () => Response.json({ keys: [jwk] }));
  const seen: Array<{ path: string; contentType: string | null; size: number }> = [];
  const coreUrl = await listen(t, async (request) => {
    const body = await request.arrayBuffer();
    seen.push({ path: new URL(request.url).pathname, contentType: request.headers.get('content-type'), size: body.byteLength });
    return Response.json({ ok: true }, { status: 201 });
  });

  const env = gatewayEnv.parse({
    AUTH_SERVICE_URL: authUrl,
    CORE_SERVICE_URL: coreUrl,
    BETTER_AUTH_URL: issuer,
    FRONTEND_URL: frontend,
  });
  const gwUrl = await listen(t, createApp(env).fetch);
  const jwt = await new SignJWT({ email: 'alexandre@cortex-demo.fr', role: 'direction' })
    .setProtectedHeader({ alg: 'EdDSA', kid: 'k' })
    .setIssuer(issuer).setAudience(audience).setIssuedAt().setExpirationTime('5m').setSubject('alexandre')
    .sign(signing.privateKey);

  const upload = (bytes: number) => {
    const form = new FormData();
    form.append('file', new Blob([new Uint8Array(bytes).fill(65)], { type: 'application/pdf' }), 'procedure.pdf');
    form.append('topic', 'Achats');
    return fetch(`${gwUrl}/processes/draft/upload`, { method: 'POST', headers: { authorization: `Bearer ${jwt}` }, body: form });
  };

  // Sans jeton, refus avant toute lecture du corps.
  assert.equal((await fetch(`${gwUrl}/processes/draft/upload`, { method: 'POST', body: new FormData() })).status, 401);

  const accepted = await upload(4 * 1024 * 1024);
  assert.equal(accepted.status, 201);
  assert.equal(seen.length, 1);
  assert.equal(seen[0]!.path, '/processes/draft/upload');
  assert.match(seen[0]!.contentType ?? '', /^multipart\/form-data; boundary=/);
  assert.ok(seen[0]!.size > 4 * 1024 * 1024);

  const tooLarge = await upload(6 * 1024 * 1024);
  assert.equal(tooLarge.status, 413);
  assert.deepEqual(await tooLarge.json(), { error: 'request_too_large' });

  const bigJson = await fetch(`${gwUrl}/processes/draft`, {
    method: 'POST',
    headers: { authorization: `Bearer ${jwt}`, 'content-type': 'application/json' },
    body: JSON.stringify({ reportText: 'x'.repeat(300 * 1024) }),
  });
  assert.equal(bigJson.status, 413);
  assert.equal(seen.length, 1);
});
