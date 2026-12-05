import { serve } from '@hono/node-server';
import { createApp } from './app.js';
import { createConnectors } from './connectors/registry.js';
import { gatewayEnv } from './env.js';
import { MemoryStore } from './store/memory.js';
import { PostgresStore } from './store/postgres.js';

const env = gatewayEnv.parse(process.env);
const now = () => new Date();
const store = env.STORE === 'postgres' ? new PostgresStore(env.DATABASE_URL!) : new MemoryStore();
if (env.STORE === 'memory') console.warn('STORE=memory: Google connections and events are lost on restart');
let draining = false;
const app = createApp(env, () => draining, { store, connectors: createConnectors(env, now), now });
const server = serve({ fetch: app.fetch, hostname: '0.0.0.0', port: env.PORT });
console.info(`api-gateway listening on :${env.PORT} (google=${env.GOOGLE_MODE}, store=${env.STORE})`);

function shutdown() {
  if (draining) return;
  draining = true;
  const deadline = setTimeout(() => process.exit(1), 15_000).unref();
  server.close(async (error) => {
    try {
      await store.close();
      if (error) process.exitCode = 1;
    } catch {
      process.exitCode = 1;
    } finally {
      clearTimeout(deadline);
    }
  });
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
