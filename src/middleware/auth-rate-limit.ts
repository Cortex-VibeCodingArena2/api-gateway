import { getConnInfo } from '@hono/node-server/conninfo';
import type { MiddlewareHandler } from 'hono';

export function peerAddress(c: Parameters<typeof getConnInfo>[0]) {
  return getConnInfo(c).remote.address ?? 'unknown';
}

// Development limiter. Behind an ingress this sees the ingress address, not client-supplied XFF.
export function authRateLimit(): MiddlewareHandler {
  const requests = new Map<string, number>();
  let resetAt = 0;
  return async (c, next) => {
    const now = Date.now();
    if (now >= resetAt) {
      requests.clear();
      resetAt = now + 60_000;
    }
    const peer = peerAddress(c);
    const count = requests.get(peer) ?? 0;
    if (count >= 120 || (!requests.has(peer) && requests.size >= 10_000)) {
      c.header('Retry-After', String(Math.ceil((resetAt - now) / 1_000)));
      return c.json({ error: 'rate_limited' }, 429);
    }
    requests.set(peer, count + 1);
    return next();
  };
}
