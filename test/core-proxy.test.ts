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
});
