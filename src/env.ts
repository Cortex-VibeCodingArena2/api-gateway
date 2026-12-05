import { z } from 'zod';

const origin = z.url().transform((value) => new URL(value)).refine((url) =>
  !url.username && !url.password && url.href === `${url.origin}/` &&
  (url.protocol === 'https:' || (url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname))),
  'Use an HTTPS origin or a loopback HTTP origin',
).transform((url) => url.origin);

const encryptionKey = z.string().trim().transform((value) => Buffer.from(value, 'base64'))
  .refine((key) => key.length === 32, 'TOKEN_ENCRYPTION_KEY must be 32 bytes encoded in base64');

export const gatewayEnv = z.object({
  PORT: z.coerce.number().int().min(1).max(65535).default(8080),
  AUTH_SERVICE_URL: z.url({ protocol: /^https?$/ }).transform((value) => new URL(value)).refine((url) =>
    !url.username && !url.password && url.href === `${url.origin}/`,
    'Use the internal authentication service origin',
  ),
  BETTER_AUTH_URL: origin,
  FRONTEND_URL: origin,
  JWT_AUDIENCE: z.string().min(1).default('cortex-api'),
  // Google connector (/api/integrations/*). Defaults keep local runs and CI credential-free;
  // production must set GOOGLE_MODE=live and STORE=postgres.
  GOOGLE_MODE: z.enum(['live', 'mock']).default('mock'),
  GOOGLE_CLIENT_ID: z.string().trim().min(1).optional(),
  GOOGLE_CLIENT_SECRET: z.string().trim().min(1).optional(),
  GOOGLE_REDIRECT_URI: z.url({ protocol: /^https?$/ }).optional(),
  TOKEN_ENCRYPTION_KEY: encryptionKey.optional(),
  STORE: z.enum(['postgres', 'memory']).default('memory'),
  DATABASE_URL: z.url({ protocol: /^postgres(ql)?$/ }).optional(),
}).superRefine((env, ctx) => {
  if (env.GOOGLE_MODE === 'live') {
    for (const key of ['GOOGLE_CLIENT_ID', 'GOOGLE_CLIENT_SECRET', 'GOOGLE_REDIRECT_URI', 'TOKEN_ENCRYPTION_KEY'] as const) {
      if (!env[key]) ctx.addIssue({ code: 'custom', path: [key], message: `${key} is required when GOOGLE_MODE=live` });
    }
  }
  if (env.STORE === 'postgres' && !env.DATABASE_URL) {
    ctx.addIssue({ code: 'custom', path: ['DATABASE_URL'], message: 'DATABASE_URL is required when STORE=postgres' });
  }
});

export type GatewayEnv = z.infer<typeof gatewayEnv>;
