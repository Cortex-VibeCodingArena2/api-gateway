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

export const gatewayEnv = z.object({
  HOST: z.enum(['0.0.0.0', '127.0.0.1']).default('0.0.0.0'),
  PORT: z.coerce.number().int().min(1).max(65535).default(8080),
  AUTH_SERVICE_URL: internalOrigin,
  INTEGRATION_SERVICE_URL: internalOrigin.optional(),
  CORE_SERVICE_URL: internalOrigin.optional(),
  BETTER_AUTH_URL: origin,
  FRONTEND_URL: origin,
  JWT_AUDIENCE: z.string().min(1).default('cortex-api'),
});

export type GatewayEnv = z.infer<typeof gatewayEnv>;
