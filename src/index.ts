import { serve } from '@hono/node-server';
import { createApp } from './app.js';
import { gatewayEnv } from './env.js';

const env = gatewayEnv.parse(process.env);
let draining = false;
const app = createApp(env, () => draining);
const server = serve({ fetch: app.fetch, hostname: '0.0.0.0', port: env.PORT });
console.info(`api-gateway listening on :${env.PORT}`);

function shutdown() {
  if (draining) return;
  draining = true;
  const deadline = setTimeout(() => process.exit(1), 15_000).unref();
  server.close((error) => {
    clearTimeout(deadline);
    if (error) process.exitCode = 1;
  });
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
