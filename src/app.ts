import { type Context, Hono } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import { cors } from 'hono/cors';
import { secureHeaders } from 'hono/secure-headers';
import type { GatewayEnv } from './env.js';
import type { IdentityEnv } from './middleware/auth-jwt.js';
import { requireAuth } from './middleware/auth-jwt.js';
import { authRateLimit, createPeerResolver } from './middleware/auth-rate-limit.js';
import { createAuthProxy } from './routes/auth-proxy.js';
import { createCoreProxy } from './routes/core-proxy.js';
import { createIntegrationProxy } from './routes/integration-proxy.js';

export function createApp(env: GatewayEnv, isDraining = () => false) {
  const app = new Hono<IdentityEnv>();
  const serviceOrigin = env.AUTH_SERVICE_URL;
  const publicOrigin = new URL(env.BETTER_AUTH_URL);
  const authProxy = createAuthProxy(serviceOrigin, publicOrigin);
  const integrationProxy = env.INTEGRATION_SERVICE_URL
    ? createIntegrationProxy(env.INTEGRATION_SERVICE_URL, publicOrigin)
    : null;
  const coreProxy = env.CORE_SERVICE_URL
    ? createCoreProxy(env.CORE_SERVICE_URL, publicOrigin)
    : null;
  const auth = requireAuth(serviceOrigin, env.BETTER_AUTH_URL, env.JWT_AUDIENCE);
  const resolvePeer = createPeerResolver(env.TRUSTED_PROXIES);

  app.use(secureHeaders({
    contentSecurityPolicy: { defaultSrc: ["'none'"], frameAncestors: ["'none'"] },
    strictTransportSecurity: env.BETTER_AUTH_URL.startsWith('https:'),
    // OAuth navigations may leave the API origin.
    referrerPolicy: 'no-referrer',
  }));
  const trustedOrigins = [env.BETTER_AUTH_URL, env.FRONTEND_URL];
  const apiCors = cors({
    origin: trustedOrigins,
    credentials: true,
    allowMethods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    allowHeaders: ['Authorization', 'Content-Type'],
  });
  for (const pattern of ['/api/*', '/chat', '/insights/*', '/processes', '/processes/*', '/alerts', '/alerts/*', '/org']) {
    app.use(pattern, async (c, next) => {
      await next();
      c.header('Cache-Control', 'no-store');
    }, apiCors);
  }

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

  const authMiddlewares = [
    ...(env.AUTH_RATE_LIMIT_ENABLED ? [authRateLimit(resolvePeer)] : []),
    async (c: Context<IdentityEnv>, next: () => Promise<void>) => {
      const origin = c.req.header('origin');
      if (c.req.method === 'POST' && origin !== undefined && !trustedOrigins.includes(origin)) {
        return c.json({ error: 'untrusted_origin' }, 403);
      }
      return next();
    },
    bodyLimit({
      maxSize: 64 * 1024,
      onError: (c) => c.json({ error: 'request_too_large' }, 413),
    }),
  ];
  app.use('/api/auth/*', ...authMiddlewares);
  app.on(['GET', 'POST'], '/api/auth/*', (c) => authProxy(c.req.raw, resolvePeer(c)));
  app.get('/api/me', auth, (c) =>
    c.json({ id: c.get('identityHeaders').get('x-user-id') }),
  );

  const preferencesPath = '/api/integrations/relevance/preferences';
  const integrationLimit = bodyLimit({
    maxSize: 16 * 1024,
    onError: (c) => c.json({ error: 'request_too_large' }, 413),
  });
  const preferencesLimit = bodyLimit({
    maxSize: 128 * 1024,
    onError: (c) => c.json({ error: 'request_too_large' }, 413),
  });
  app.use('/api/integrations/*', (c, next) => {
    if (c.req.method === 'GET' && c.req.path === '/api/integrations/google/callback') return next();
    return auth(c, next);
  }, (c, next) => (c.req.method === 'PUT' && c.req.path === preferencesPath
    ? preferencesLimit : integrationLimit)(c, next));
  const forwardIntegration = (c: Context<IdentityEnv>) => {
    if (!integrationProxy) return c.json({ error: 'integration_service_unavailable' }, 503);
    return integrationProxy(c.req.raw, resolvePeer(c));
  };
  app.on(['GET', 'POST'], '/api/integrations/*', forwardIntegration);
  app.put(preferencesPath, forwardIntegration);

  const coreLimit = bodyLimit({
    maxSize: 256 * 1024,
    onError: (c) => c.json({ error: 'request_too_large' }, 413),
  });
  // Dépôt d'un document pour un brouillon de processus : 5 Mo côté core, plus l'enveloppe multipart.
  // Vérifiée après l'authentification, pour ne pas lire de gros corps anonymes.
  const PROCESS_UPLOAD_PATH = '/processes/draft/upload';
  const uploadLimit = bodyLimit({
    maxSize: 5 * 1024 * 1024 + 64 * 1024,
    onError: (c) => c.json({ error: 'request_too_large' }, 413),
  });
  for (const path of ['/chat', '/insights/*', '/processes', '/processes/*', '/alerts', '/alerts/*', '/org']) {
    app.use(path, (c, next) => (c.req.path === PROCESS_UPLOAD_PATH ? next() : coreLimit(c, next)), auth);
  }
  app.use(PROCESS_UPLOAD_PATH, uploadLimit);
  const forwardCore = (c: Context<IdentityEnv>) => {
    if (!coreProxy) return c.json({ error: 'core_service_unavailable' }, 503);
    return coreProxy(c.req.raw, resolvePeer(c), c.get('identityHeaders'));
  };
  app.post('/chat', forwardCore);
  app.on(['GET', 'POST'], '/insights/*', forwardCore);
  app.on(['GET', 'POST', 'PUT', 'DELETE'], '/processes', forwardCore);
  app.on(['GET', 'POST', 'PUT', 'DELETE'], '/processes/*', forwardCore);
  app.on(['GET', 'POST', 'PATCH'], '/alerts', forwardCore);
  app.on(['GET', 'POST', 'PATCH'], '/alerts/*', forwardCore);
  app.on(['GET'], '/org', forwardCore);

  app.onError((_error, c) => {
    console.error('Gateway request failed');
    return c.json({ error: 'internal_error' }, 500);
  });
  return app;
}
