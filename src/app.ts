import { Hono } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import { cors } from 'hono/cors';
import { secureHeaders } from 'hono/secure-headers';
import { z } from 'zod';
import { type Connectors, createConnectors } from './connectors/registry.js';
import type { GatewayEnv } from './env.js';
import type { IdentityEnv } from './middleware/auth-jwt.js';
import { requireAuth } from './middleware/auth-jwt.js';
import { authRateLimit, peerAddress } from './middleware/auth-rate-limit.js';
import { createAuthProxy } from './routes/auth-proxy.js';
import { googleRoutes, status } from './routes/integrations-google.js';
import { MemoryStore } from './store/memory.js';
import type { Store } from './store/types.js';

const eventQuery = z.object({
  connector: z.string().regex(/^[a-z0-9_-]{1,32}$/).optional(),
  source: z.string().regex(/^[a-z0-9_-]{1,32}$/).optional(),
  limit: z.coerce.number().int().min(1).max(200).default(50),
});

export interface AppDeps {
  store?: Store;
  connectors?: Connectors;
  now?: () => Date;
}

export function createApp(env: GatewayEnv, isDraining = () => false, deps: AppDeps = {}) {
  const app = new Hono<IdentityEnv>();
  const serviceOrigin = env.AUTH_SERVICE_URL;
  const proxy = createAuthProxy(serviceOrigin, new URL(env.BETTER_AUTH_URL));
  const now = deps.now ?? (() => new Date());
  const store = deps.store ?? new MemoryStore();
  const connectors = deps.connectors ?? createConnectors(env, now);
  const auth = requireAuth(serviceOrigin, env.BETTER_AUTH_URL, env.JWT_AUDIENCE);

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
        await store.ping();
        if (upstream.status === 200) return c.json({ status: 'ready' });
      } catch {
        // If auth or storage is unreachable, keep liveness green but withdraw readiness.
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
  app.get('/api/me', auth, (c) =>
    c.json({ id: c.get('identityHeaders').get('x-user-id') }),
  );

  app.use('/api/integrations/*', bodyLimit({
    maxSize: 16 * 1024,
    onError: (c) => c.json({ error: 'request_too_large' }, 413),
  }));
  app.get('/api/integrations/connectors', auth, async (c) => {
    const google = connectors.google;
    const connection = await store.getConnection(c.get('userId'), 'google');
    return c.json({ connectors: [{ ...google.info(), status: status(connection, google) }] });
  });
  app.get('/api/integrations/events', auth, async (c) => {
    const query = eventQuery.safeParse(c.req.query());
    if (!query.success) return c.json({ error: 'invalid_request' }, 400);
    const events = await store.listEvents(c.get('userId'), {
      connector: query.data.connector,
      sourceTool: query.data.source,
      limit: query.data.limit,
    });
    return c.json({ count: events.length, events });
  });
  app.route('/api/integrations/google', googleRoutes({
    store,
    google: connectors.google,
    frontendUrl: env.FRONTEND_URL,
    secureCookies: (env.GOOGLE_REDIRECT_URI ?? env.BETTER_AUTH_URL).startsWith('https:'),
    requireAuth: auth,
    now,
  }));

  app.onError((_error, c) => {
    console.error('Gateway request failed');
    return c.json({ error: 'internal_error' }, 500);
  });
  return app;
}
