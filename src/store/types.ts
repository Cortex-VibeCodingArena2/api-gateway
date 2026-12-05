import type { CanonicalEvent } from '../canonical.js';

export type ConnectionMode = 'live' | 'mock';

export interface Connection {
  userId: string;
  provider: string;
  externalId: string;
  email: string | null;
  scopes: string[];
  /** AES-256-GCM sealed refresh token, never the plaintext. */
  refreshTokenEnc: string | null;
  mode: ConnectionMode;
  connectedAt: Date;
  lastSyncAt: Date | null;
}

export interface OAuthState {
  state: string;
  userId: string;
  provider: string;
  codeVerifier: string;
  browserNonceHash: string;
  expiresAt: Date;
}

export interface EventQuery {
  connector?: string;
  sourceTool?: string;
  limit: number;
}

export interface Store {
  ping(): Promise<void>;
  saveState(state: OAuthState): Promise<void>;
  /** Single use: the state is deleted whether or not it is still valid. */
  takeState(state: string, now: Date): Promise<OAuthState | null>;
  upsertConnection(connection: Connection): Promise<void>;
  getConnection(userId: string, provider: string): Promise<Connection | null>;
  markSynced(userId: string, provider: string, at: Date): Promise<void>;
  deleteConnection(userId: string, provider: string): Promise<void>;
  upsertEvents(events: CanonicalEvent[]): Promise<number>;
  listEvents(userId: string, query: EventQuery): Promise<CanonicalEvent[]>;
  deleteEvents(userId: string, connector: string): Promise<number>;
  close(): Promise<void>;
}
