import assert from 'node:assert/strict';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { test, type TestContext } from 'node:test';
import { serve } from '@hono/node-server';
import { generateKeyPair, SignJWT } from 'jose';
import { createApp } from '../src/app.js';
import { gatewayEnv } from '../src/env.js';

const issuer = 'http://localhost:8080';
const frontend = 'http://localhost:5173';

async function listen(t: TestContext, fetchHandler: Parameters<typeof serve>[0]['fetch']) {
  const server = serve({ fetch: fetchHandler, hostname: '127.0.0.1', port: 0 });
  t.after(() => new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))));
  await new Promise<void>((resolve, reject) => server.once('listening', resolve).once('error', reject));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

test('gatewayEnv applies defaults and validates origins and AUTH_SERVICE_URL', () => {
  const parsed = gatewayEnv.parse({
    AUTH_SERVICE_URL: 'http://auth-service:3001',
    BETTER_AUTH_URL: 'https://api.example.com/',
    FRONTEND_URL: 'http://localhost:5173',
  });
  assert.equal(parsed.PORT, 8080);
  assert.equal(parsed.JWT_AUDIENCE, 'cortex-api');
  assert.equal(parsed.AUTH_SERVICE_URL.origin, 'http://auth-service:3001');
  assert.equal(parsed.BETTER_AUTH_URL, 'https://api.example.com');
  assert.equal(parsed.FRONTEND_URL, 'http://localhost:5173');

  assert.throws(() => gatewayEnv.parse({
    AUTH_SERVICE_URL: 'http://auth-service:3001/extra-path',
    BETTER_AUTH_URL: 'https://api.example.com',
    FRONTEND_URL: 'https://app.example.com',
  }));
  assert.throws(() => gatewayEnv.parse({
    AUTH_SERVICE_URL: 'http://user:pass@auth-service:3001',
    BETTER_AUTH_URL: 'https://api.example.com',
    FRONTEND_URL: 'https://app.example.com',
  }));
  assert.throws(() => gatewayEnv.parse({
    AUTH_SERVICE_URL: 'http://auth-service:3001',
    BETTER_AUTH_URL: 'http://public-non-loopback.example.com',
    FRONTEND_URL: 'https://app.example.com',
  }));
});

test('gateway enforces security headers, CORS preflight, and draining/readyz states', async (t) => {
  let draining = false;
  const authUrl = await listen(t, () => new Response(JSON.stringify({ status: 'ready' }), { status: 200 }));
  const env = gatewayEnv.parse({
    AUTH_SERVICE_URL: authUrl,
    BETTER_AUTH_URL: 'https://api.example.com',
    FRONTEND_URL: frontend,
  });
  const url = await listen(t, createApp(env, () => draining).fetch);

  const readyOk = await fetch(`${url}/readyz`);
  assert.equal(readyOk.status, 200);
  assert.equal(readyOk.headers.get('content-security-policy'), "default-src 'none'; frame-ancestors 'none'");
  assert.equal(readyOk.headers.get('referrer-policy'), 'no-referrer');
  assert.ok(readyOk.headers.get('strict-transport-security'));

  draining = true;
  assert.equal((await fetch(`${url}/readyz`)).status, 503);

  const preflightAllowed = await fetch(`${url}/api/me`, {
    method: 'OPTIONS',
    headers: { origin: frontend, 'access-control-request-method': 'GET' },
  });
  assert.equal(preflightAllowed.headers.get('access-control-allow-origin'), frontend);
  assert.equal(preflightAllowed.headers.get('access-control-allow-credentials'), 'true');

  const preflightBlocked = await fetch(`${url}/api/me`, {
    method: 'OPTIONS',
    headers: { origin: 'https://evil.example', 'access-control-request-method': 'GET' },
  });
  assert.equal(preflightBlocked.headers.get('access-control-allow-origin'), null);
});

test('auth proxy strips hop-by-hop headers, filters response headers, and returns 502 when upstream is unreachable', async (t) => {
  let seenHeaders: Headers | undefined;
  const authUrl = await listen(t, (req) => {
    seenHeaders = req.headers;
    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: {
        'content-type': 'application/json',
        'x-internal-secret': 'leak-me-not',
        'retry-after': '12',
      },
    });
  });
  const env = gatewayEnv.parse({ AUTH_SERVICE_URL: authUrl, BETTER_AUTH_URL: issuer, FRONTEND_URL: frontend });
  const url = await listen(t, createApp(env).fetch);

  const res = await new Promise<{ status: number; headers: http.IncomingHttpHeaders; body: string }>((resolve, reject) => {
    const target = new URL(`${url}/api/auth/session`);
    const req = http.request(
      {
        hostname: target.hostname,
        port: target.port,
        path: target.pathname,
        method: 'GET',
        headers: {
          connection: 'cookie, x-custom',
          cookie: 'should-strip=1',
          'user-agent': 'cortex-test',
        },
      },
      (response) => {
        const chunks: Buffer[] = [];
        response.on('data', (chunk) => chunks.push(chunk));
        response.on('end', () => resolve({
          status: response.statusCode ?? 0,
          headers: response.headers,
          body: Buffer.concat(chunks).toString('utf-8'),
        }));
      },
    );
    req.on('error', reject);
    req.end();
  });
  assert.equal(res.status, 200);
  assert.equal(res.headers['retry-after'], '12');
  assert.equal(res.headers['x-internal-secret'], undefined);
  assert.ok(seenHeaders);
  assert.equal(seenHeaders.get('cookie'), null);
  assert.equal(seenHeaders.get('user-agent'), 'cortex-test');

  const deadEnv = gatewayEnv.parse({ AUTH_SERVICE_URL: 'http://127.0.0.1:1', BETTER_AUTH_URL: issuer, FRONTEND_URL: frontend });
  const deadUrl = await listen(t, createApp(deadEnv).fetch);
  const unavailable = await fetch(`${deadUrl}/api/auth/session`);
  assert.equal(unavailable.status, 502);
  assert.deepEqual(await unavailable.json(), { error: 'auth_service_unavailable' });
});

test('requireAuth returns 401 with WWW-Authenticate on malformed/oversized JWTs and 503 when JWKS is down', async (t) => {
  const envDown = gatewayEnv.parse({ AUTH_SERVICE_URL: 'http://127.0.0.1:1', BETTER_AUTH_URL: issuer, FRONTEND_URL: frontend });
  const urlDown = await listen(t, createApp(envDown).fetch);

  const noHeader = await fetch(`${urlDown}/api/me`);
  assert.equal(noHeader.status, 401);
  assert.equal(noHeader.headers.get('www-authenticate'), 'Bearer');

  const oversized = await fetch(`${urlDown}/api/me`, {
    headers: { authorization: `Bearer a.${'b'.repeat(9000)}.c` },
  });
  assert.equal(oversized.status, 401);

  const { privateKey } = await generateKeyPair('EdDSA');
  const jwt = await new SignJWT({})
    .setProtectedHeader({ alg: 'EdDSA', kid: 'k1' })
    .setIssuer(issuer)
    .setAudience('cortex-api')
    .setIssuedAt()
    .setExpirationTime('5m')
    .setSubject('user-1')
    .sign(privateKey);

  const jwksUnavailable = await fetch(`${urlDown}/api/me`, {
    headers: { authorization: `Bearer ${jwt}` },
  });
  assert.equal(jwksUnavailable.status, 503);
  assert.deepEqual(await jwksUnavailable.json(), { error: 'auth_service_unavailable' });
});

test('gateway resolves client IP from x-forwarded-for only for TRUSTED_PROXIES and allows disabling auth rate limit', async (t) => {
  const seenXff: Array<string | null> = [];
  const authUrl = await listen(t, (req) => {
    seenXff.push(req.headers.get('x-forwarded-for'));
    return new Response('ok', { status: 200 });
  });

  const envTrusted = gatewayEnv.parse({
    AUTH_SERVICE_URL: authUrl,
    BETTER_AUTH_URL: issuer,
    FRONTEND_URL: frontend,
    TRUSTED_PROXIES: '127.0.0.0/8',
    AUTH_RATE_LIMIT_ENABLED: 'false',
  });
  const url = await listen(t, createApp(envTrusted).fetch);

  // Rightmost non-trusted IP in XFF wins (blocks client spoofing left-side entries).
  const res1 = await fetch(`${url}/api/auth/ok`, {
    headers: { 'x-forwarded-for': '198.51.100.10, 203.0.113.5, 127.0.0.2' },
  });
  assert.equal(res1.status, 200);
  assert.equal(seenXff[0], '203.0.113.5');

  // With AUTH_RATE_LIMIT_ENABLED=false, >120 requests are not blocked by local memory limiter.
  for (let i = 0; i < 125; i++) {
    const r = await fetch(`${url}/api/auth/ok`, { headers: { 'x-forwarded-for': '203.0.113.99' } });
    assert.equal(r.status, 200);
  }

  assert.throws(() => gatewayEnv.parse({
    AUTH_SERVICE_URL: authUrl,
    BETTER_AUTH_URL: issuer,
    FRONTEND_URL: frontend,
    TRUSTED_PROXIES: 'not-an-ip',
  }));
});
