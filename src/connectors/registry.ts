import type { GatewayEnv } from '../env.js';
import { GoogleApi, googleEndpoints, type GoogleEndpoints } from './google/api.js';
import { GoogleConnector } from './google/connector.js';

export interface Connectors {
  google: GoogleConnector;
}

/** Adding a tool = adding a connector here; the rest of the service is unchanged. */
export function createConnectors(env: GatewayEnv, now: () => Date, endpoints: GoogleEndpoints = googleEndpoints): Connectors {
  const google = env.GOOGLE_MODE === 'mock'
    ? new GoogleConnector({ mode: 'mock', now })
    : new GoogleConnector({
      mode: 'live',
      now,
      encryptionKey: env.TOKEN_ENCRYPTION_KEY!,
      api: new GoogleApi(endpoints, {
        clientId: env.GOOGLE_CLIENT_ID!,
        clientSecret: env.GOOGLE_CLIENT_SECRET!,
        redirectUri: env.GOOGLE_REDIRECT_URI!,
      }),
    });
  return { google };
}
