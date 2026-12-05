import { Hono } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import { cors } from 'hono/cors';
import { secureHeaders } from 'hono/secure-headers';
import type { GatewayEnv } from './env.js';
import type { IdentityEnv } from './middleware/auth-jwt.js';
import { requireAuth } from './middleware/auth-jwt.js';
import { authRateLimit, peerAddress } from './middleware/auth-rate-limit.js';
import { createAuthProxy } from './routes/auth-proxy.js';

export function createApp(env: GatewayEnv, isDraining = () => false) {
  const app = new Hono<IdentityEnv>();
  const serviceOrigin = env.AUTH_SERVICE_URL;
  const proxy = createAuthProxy(serviceOrigin, new URL(env.BETTER_AUTH_URL));

  app.use(secureHeaders({
    contentSecurityPolicy: { defaultSrc: ["'none'"], frameAncestors: ["'none'"] },
    strictTransportSecurity: env.BETTER_AUTH_URL.startsWith('https:'),
    // OAuth navigations may leave the API origin.
    referrerPolicy: 'no-referrer',
  }));
  app.use('/api/*', async (c, next) => {
    await next();
    c.header('Cache-Control', 'no-store');
  });
  const trustedOrigins = [env.BETTER_AUTH_URL, env.FRONTEND_URL];
  app.use('/api/*', cors({
    origin: trustedOrigins,
    credentials: true,
    allowMethods: ['GET', 'POST', 'OPTIONS'],
    allowHeaders: ['Authorization', 'Content-Type'],
  }));

  app.get('/healthz', (c) => c.json({ status: 'ok' }));
  app.get('/readyz', async (c) => {
    if (!isDraining()) {
      try {
        const upstream = await fetch(new URL('/readyz', serviceOrigin), {
          redirect: 'manual', signal: AbortSignal.timeout(4_000),
        });
        await upstream.body?.cancel();
        if (upstream.status === 200) return c.json({ status: 'ready' });
      } catch {
        // If auth is unreachable, keep liveness green but withdraw readiness.
      }
    }
    return c.json({ status: 'not ready' }, 503);
  });

  app.use('/api/auth/*', authRateLimit(), async (c, next) => {
    const origin = c.req.header('origin');
    if (c.req.method === 'POST' && origin !== undefined && !trustedOrigins.includes(origin)) {
      return c.json({ error: 'untrusted_origin' }, 403);
    }
    return next();
  }, bodyLimit({
    maxSize: 64 * 1024,
    onError: (c) => c.json({ error: 'request_too_large' }, 413),
  }));
  app.on(['GET', 'POST'], '/api/auth/*', (c) => proxy(c.req.raw, peerAddress(c)));
  app.get('/api/me', requireAuth(serviceOrigin, env.BETTER_AUTH_URL, env.JWT_AUDIENCE), (c) =>
    c.json({ id: c.get('identityHeaders').get('x-user-id') }),
  );
  app.onError((_error, c) => {
    console.error('Gateway request failed');
    return c.json({ error: 'internal_error' }, 500);
  });
  return app;
}
