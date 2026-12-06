import { isIP } from 'node:net';
import { z } from 'zod';

const origin = z.url().transform((value) => new URL(value)).refine((url) =>
  !url.username && !url.password && url.href === `${url.origin}/` &&
  (url.protocol === 'https:' || (url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname))),
  'Use an HTTPS origin or a loopback HTTP origin',
).transform((url) => url.origin);

const internalOrigin = z.url({ protocol: /^https?$/ }).transform((value) => new URL(value)).refine((url) =>
  !url.username && !url.password && url.href === `${url.origin}/`,
  'Use the internal service origin',
);

const proxyEntry = z.string().trim().min(1).refine((entry) => {
  const slash = entry.indexOf('/');
  if (slash === -1) return isIP(entry) !== 0;
  const ip = entry.slice(0, slash);
  const prefix = Number(entry.slice(slash + 1));
  const version = isIP(ip);
  if (version === 4) return Number.isInteger(prefix) && prefix >= 0 && prefix <= 32;
  if (version === 6) return Number.isInteger(prefix) && prefix >= 0 && prefix <= 128;
  return false;
}, 'Invalid IP or CIDR in TRUSTED_PROXIES');

const trustedProxies = z.string().optional().transform((value) =>
  value ? value.split(',').map((item) => item.trim()).filter(Boolean) : [],
).pipe(z.array(proxyEntry));

const bool = z.enum(['true', 'false']).default('true').transform((v) => v === 'true');

export const gatewayEnv = z.object({
  HOST: z.enum(['0.0.0.0', '127.0.0.1']).default('0.0.0.0'),
  PORT: z.coerce.number().int().min(1).max(65535).default(8080),
  AUTH_SERVICE_URL: internalOrigin,
  INTEGRATION_SERVICE_URL: internalOrigin.optional(),
  CORE_SERVICE_URL: internalOrigin.optional(),
  BETTER_AUTH_URL: origin,
  FRONTEND_URL: origin,
  JWT_AUDIENCE: z.string().min(1).default('cortex-api'),
  TRUSTED_PROXIES: trustedProxies,
  AUTH_RATE_LIMIT_ENABLED: bool,
});

export type GatewayEnv = z.infer<typeof gatewayEnv>;
