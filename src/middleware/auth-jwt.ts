import type { MiddlewareHandler } from 'hono';
import { createRemoteJWKSet, errors, jwtVerify } from 'jose';

export type IdentityEnv = { Variables: { identityHeaders: Headers } };

const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const ROLE = /^[a-zA-Z0-9_-]{1,64}$/;

export function requireAuth(serviceOrigin: URL, issuer: string, audience: string): MiddlewareHandler<IdentityEnv> {
  const jwks = createRemoteJWKSet(new URL('/api/auth/jwks', serviceOrigin), { timeoutDuration: 2_000 });
  return async (c, next) => {
    const authorization = c.req.header('authorization') ?? '';
    const token = authorization.length <= 8_192 && /^Bearer ([\w-]+\.[\w-]+\.[\w-]+)$/i.exec(authorization)?.[1];
    const unauthorized = () => {
      c.header('WWW-Authenticate', 'Bearer');
      return c.json({ error: 'unauthorized' }, 401);
    };
    if (!token) return unauthorized();

    try {
      const { payload } = await jwtVerify(token, jwks, {
        issuer,
        audience,
        algorithms: ['EdDSA'],
        requiredClaims: ['sub', 'iat', 'exp'],
        maxTokenAge: '5m',
        clockTolerance: 5,
      });
      if (!payload.sub || !/^[a-zA-Z0-9_-]{1,128}$/.test(payload.sub)) return unauthorized();
      // A fresh object: no incoming x-user-* headers can become trusted identity.
      const identity = new Headers({
        'x-user-id': payload.sub,
        'x-user-role': typeof payload.role === 'string' && ROLE.test(payload.role) ? payload.role.toLowerCase() : 'collaborateur',
      });
      if (typeof payload.email === 'string' && EMAIL.test(payload.email.trim())) {
        identity.set('x-user-email', payload.email.trim().toLowerCase());
      }
      c.set('identityHeaders', identity);
    } catch (error) {
      if (!(error instanceof errors.JOSEError) || error instanceof errors.JWKSTimeout || error.code === 'ERR_JOSE_GENERIC') {
        return c.json({ error: 'auth_service_unavailable' }, 503);
      }
      return unauthorized();
    }
    return next();
  };
}
