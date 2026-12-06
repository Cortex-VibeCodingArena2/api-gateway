import { BlockList, isIP } from 'node:net';
import { getConnInfo } from '@hono/node-server/conninfo';
import type { MiddlewareHandler } from 'hono';

type ConnContext = Parameters<typeof getConnInfo>[0];

function normalizeIp(address: string): string {
  const trimmed = address.trim();
  if (trimmed.toLowerCase().startsWith('::ffff:')) {
    const mapped = trimmed.slice(7);
    if (isIP(mapped) === 4) return mapped;
  }
  return trimmed;
}

function buildBlockList(entries: readonly string[]): BlockList | null {
  if (entries.length === 0) return null;
  const list = new BlockList();
  for (const entry of entries) {
    const slash = entry.indexOf('/');
    if (slash === -1) {
      const ip = normalizeIp(entry);
      list.addAddress(ip, isIP(ip) === 6 ? 'ipv6' : 'ipv4');
    } else {
      const ip = normalizeIp(entry.slice(0, slash));
      const prefix = Number(entry.slice(slash + 1));
      list.addSubnet(ip, prefix, isIP(ip) === 6 ? 'ipv6' : 'ipv4');
    }
  }
  return list;
}

function isIpInBlockList(list: BlockList, ip: string): boolean {
  const version = isIP(ip);
  if (version === 0) return false;
  return list.check(ip, version === 6 ? 'ipv6' : 'ipv4');
}

export function createPeerResolver(trustedProxies: readonly string[] = []) {
  const list = buildBlockList(trustedProxies);
  return (c: ConnContext): string => {
    const raw = getConnInfo(c).remote.address;
    if (!raw) return 'unknown';
    const peer = normalizeIp(raw);
    if (!list || !isIpInBlockList(list, peer)) return peer;

    const xff = c.req.header('x-forwarded-for');
    if (!xff) return peer;
    const hops = xff.split(',').map(normalizeIp).filter((ip) => isIP(ip) !== 0);
    for (let i = hops.length - 1; i >= 0; i--) {
      const hop = hops[i]!;
      if (!isIpInBlockList(list, hop)) return hop;
    }
    return peer;
  };
}

export function peerAddress(c: ConnContext) {
  return getConnInfo(c).remote.address ?? 'unknown';
}

// Development/single-node limiter. Behind an ingress, configure TRUSTED_PROXIES or enforce rate limits at the Ingress.
export function authRateLimit(resolvePeer: (c: ConnContext) => string = peerAddress): MiddlewareHandler {
  const requests = new Map<string, number>();
  let resetAt = 0;
  return async (c, next) => {
    const now = Date.now();
    if (now >= resetAt) {
      requests.clear();
      resetAt = now + 60_000;
    }
    const peer = resolvePeer(c);
    const count = requests.get(peer) ?? 0;
    if (count >= 120 || (!requests.has(peer) && requests.size >= 10_000)) {
      c.header('Retry-After', String(Math.ceil((resetAt - now) / 1_000)));
      return c.json({ error: 'rate_limited' }, 429);
    }
    requests.set(peer, count + 1);
    return next();
  };
}
