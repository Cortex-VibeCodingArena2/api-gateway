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

async function listen(t: TestContext, fetch: Handler) {
  const server = serve({ fetch, hostname: '127.0.0.1', port: 0 });
  t.after(() => new Promise<void>((resolve, reject) => server.close((err) => err ? reject(err) : resolve())));
  await new Promise<void>((resolve, reject) => server.once('listening', resolve).once('error', reject));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

async function gateway(t: TestContext, upstream: Handler) {
  const auth = await listen(t, upstream);
  const env = gatewayEnv.parse({ AUTH_SERVICE_URL: auth, BETTER_AUTH_URL: issuer, FRONTEND_URL: frontend });
  return listen(t, createApp(env).fetch);
}

test('auth proxy preserves method, query, cookies and redirects without trusting forwarded headers', async (t) => {
  const cookies = ['session=local; Expires=Wed, 21 Oct 2037 07:28:00 GMT', 'state=local; HttpOnly'];
  const location = 'https://accounts.google.com/example';
  let received: Request | undefined;
  let body: string | undefined;
  const url = await gateway(t, async (request) => {
    received = request;
    body = await request.text();
    const headers = new Headers({ location });
    for (const cookie of cookies) headers.append('set-cookie', cookie);
    return new Response(null, { status: 302, headers });
  });
  const result = await fetch(url + '/api/auth/sign-in/social?return=%2Fa', {
    method: 'POST', redirect: 'manual', body: '{"provider":"google"}',
    headers: {
      'content-type': 'application/json', origin: frontend, cookie: 'browser=local',
      'x-forwarded-for': '203.0.113.1', 'x-forwarded-host': 'untrusted.example',
      'x-forwarded-proto': 'https', 'x-user-id': 'untrusted', 'x-user-custom': 'untrusted',
    },
  });
  assert.equal(result.status, 302);
  assert.equal(result.headers.get('location'), location);
  assert.deepEqual(result.headers.getSetCookie(), cookies);
  assert.equal(result.headers.get('cache-control'), 'no-store');
  assert.equal(result.headers.get('access-control-allow-origin'), frontend);
  assert.equal(result.headers.get('access-control-allow-credentials'), 'true');
  assert.ok(received);
  assert.equal(received.method, 'POST');
  assert.equal(new URL(received.url).search, '?return=%2Fa');
  assert.equal(body, '{"provider":"google"}');
  assert.equal(received.headers.get('cookie'), 'browser=local');
  assert.equal(received.headers.get('origin'), frontend);
  assert.match(received.headers.get('host') ?? '', /^127\.0\.0\.1:\d+$/);
  assert.equal(received.headers.get('x-forwarded-host'), 'localhost:8080');
  assert.equal(received.headers.get('x-forwarded-proto'), 'http');
  assert.equal(received.headers.get('x-forwarded-for'), '127.0.0.1');
  assert.equal(received.headers.get('x-user-id'), null);
  assert.equal(received.headers.get('x-user-custom'), null);
});

test('gateway rejects untrusted origins, oversized requests and non-canonical auth paths before proxying', async (t) => {
  let calls = 0;
  const url = await gateway(t, () => { calls++; return new Response(null); });
  const untrusted = await fetch(url + '/api/auth/sign-in/social', { method: 'POST', headers: { origin: 'https://untrusted.example' } });
  assert.equal(untrusted.status, 403);
  assert.equal(untrusted.headers.get('access-control-allow-origin'), null);
  const large = await fetch(url + '/api/auth/sign-in/social', { method: 'POST', body: 'x'.repeat(65_537) });
  assert.equal(large.status, 413);
  const streamedBody = { duplex: 'half', body: new ReadableStream({ start(c) { c.enqueue(new Uint8Array(65_537)); c.close(); } }) };
  const streamed = await fetch(url + '/api/auth/sign-in/social', { method: 'POST', ...streamedBody });
  assert.equal(streamed.status, 413);
  assert.equal((await fetch(url + '/api/auth/%2Freadyz')).status, 404);
  assert.equal(calls, 0);
});

test('gateway verifies JWT claims and signature, using only identity from the cached JWKS', async (t) => {
  const signing = await generateKeyPair('EdDSA');
  const wrongKey = await generateKeyPair('EdDSA');
  const key = { ...await exportJWK(signing.publicKey), alg: 'EdDSA', kid: 'local' };
  let fetches = 0;
  const url = await gateway(t, () => { fetches++; return Response.json({ keys: [key] }); });
  function token(values: { iss?: string; aud?: string; exp?: string | number; sub?: string; wrong?: boolean } = {}) {
    return new SignJWT({}).setProtectedHeader({ alg: 'EdDSA', kid: 'local' })
      .setIssuer(values.iss ?? issuer).setAudience(values.aud ?? audience)
      .setIssuedAt().setExpirationTime(values.exp ?? '5m').setSubject(values.sub ?? 'verified-user')
      .sign(values.wrong ? wrongKey.privateKey : signing.privateKey);
  }
  const me = (jwt?: string) => fetch(url + '/api/me', { headers: {
    'x-user-id': 'untrusted', ...(jwt ? { authorization: `Bearer ${jwt}` } : {}),
  } });
  assert.equal((await me()).status, 401);
  const valid = await me(await token());
  assert.equal(valid.status, 200);
  assert.deepEqual(await valid.json(), { id: 'verified-user' });
  for (const claim of [{ iss: frontend }, { aud: 'wrong-api' }, { exp: 1 }, { sub: 'not valid' }, { wrong: true }]) {
    assert.equal((await me(await token(claim))).status, 401);
  }
  assert.equal(fetches, 1);
});

test('gateway limits auth requests per connection peer and reports dependency readiness', async (t) => {
  const url = await gateway(t, (request) => new Response(null, { status: new URL(request.url).pathname === '/readyz' ? 503 : 200 }));
  assert.equal((await fetch(url + '/healthz')).status, 200);
  assert.equal((await fetch(url + '/readyz')).status, 503);
  for (let n = 0; n < 120; n++) {
    const response = await fetch(url + '/api/auth/ok', { headers: { 'x-forwarded-for': `untrusted-${n}` } });
    assert.equal(response.status, 200);
  }
  const limited = await fetch(url + '/api/auth/ok');
  assert.equal(limited.status, 429);
  assert.ok(Number(limited.headers.get('retry-after')) > 0);
});
