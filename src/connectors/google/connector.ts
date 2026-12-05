import { decryptSecret, encryptSecret } from '../../crypto.js';
import type { Connection } from '../../store/types.js';
import type { Connector, ConnectorInfo, SyncOptions, SyncResult } from '../types.js';
import { ReauthorizationRequiredError } from '../types.js';
import { GoogleApi, GoogleApiError } from './api.js';
import { fetchCalendar } from './calendar.js';
import { fetchDrive } from './drive.js';
import { type DraftEvent, toCanonical } from './event.js';
import { fetchGmail } from './gmail.js';
import { mockDrafts } from './mock-data.js';
import { GOOGLE_PROVIDER, GOOGLE_SOURCE_IDS, GOOGLE_SOURCES, type GoogleSourceId, IDENTITY_SCOPES } from './sources.js';

type Options =
  | { mode: 'live'; api: GoogleApi; encryptionKey: Buffer; now: () => Date }
  | { mode: 'mock'; now: () => Date };

type Fetcher = (
  api: GoogleApi,
  token: string,
  sinceDays: number,
  max: number,
  now: Date,
  signal?: AbortSignal,
) => Promise<DraftEvent[]>;

const fetchers = { gmail: fetchGmail, drive: fetchDrive, calendar: fetchCalendar } satisfies Record<GoogleSourceId, Fetcher>;

export class GoogleConnector implements Connector {
  private readonly accessTokens = new Map<string, { token: string; expiresAt: number }>();

  constructor(private readonly options: Options) {}

  get mode() {
    return this.options.mode;
  }

  info(): ConnectorInfo {
    return {
      id: GOOGLE_PROVIDER,
      name: 'Google Workspace',
      mode: this.options.mode,
      access: 'direct',
      sources: GOOGLE_SOURCE_IDS.map((id) => GOOGLE_SOURCES[id]),
    };
  }

  private live() {
    if (this.options.mode !== 'live') throw new Error('Google connector is in mock mode');
    return this.options;
  }

  private sealContext = (userId: string) => `${userId}:${GOOGLE_PROVIDER}`;

  authorizationUrl(state: string, codeChallenge: string, sources: GoogleSourceId[]) {
    const { api } = this.live();
    const target = new URL(api.endpoints.authorize);
    target.search = new URLSearchParams({
      client_id: api.credentials.clientId,
      redirect_uri: api.credentials.redirectUri,
      response_type: 'code',
      // Data minimisation: only the read-only scopes of the sources the user picked.
      scope: [...IDENTITY_SCOPES, ...sources.map((id) => GOOGLE_SOURCES[id].scope)].join(' '),
      access_type: 'offline',
      prompt: 'consent',
      include_granted_scopes: 'true',
      state,
      code_challenge: codeChallenge,
      code_challenge_method: 'S256',
    }).toString();
    return target.toString();
  }

  async completeAuthorization(userId: string, code: string, codeVerifier: string): Promise<Connection> {
    const { api, encryptionKey, now } = this.live();
    const tokens = await api.exchangeCode(code, codeVerifier);
    if (!tokens.refresh_token) throw new GoogleApiError(400, 'missing_refresh_token');
    const identity = await api.userinfo(tokens.access_token);
    if (!identity.sub) throw new GoogleApiError(400, 'missing_subject');
    this.accessTokens.set(userId, { token: tokens.access_token, expiresAt: now().getTime() + tokens.expires_in * 1_000 });
    return {
      userId,
      provider: GOOGLE_PROVIDER,
      externalId: identity.sub,
      email: identity.email_verified === true ? identity.email?.toLowerCase() ?? null : null,
      scopes: (tokens.scope ?? '').split(' ').filter(Boolean).sort(),
      refreshTokenEnc: encryptSecret(encryptionKey, tokens.refresh_token, this.sealContext(userId)),
      mode: 'live',
      connectedAt: now(),
      lastSyncAt: null,
    };
  }

  mockConnection(userId: string, sources: GoogleSourceId[] = GOOGLE_SOURCE_IDS): Connection {
    return {
      userId,
      provider: GOOGLE_PROVIDER,
      externalId: `mock-${userId}`,
      email: 'demo@helios-robotics.example',
      scopes: sources.map((id) => GOOGLE_SOURCES[id].scope).sort(),
      refreshTokenEnc: null,
      mode: 'mock',
      connectedAt: this.options.now(),
      lastSyncAt: null,
    };
  }

  grantedSources(connection: Connection): GoogleSourceId[] {
    return GOOGLE_SOURCE_IDS.filter((id) => connection.scopes.includes(GOOGLE_SOURCES[id].scope));
  }

  private async accessToken(connection: Connection, signal?: AbortSignal): Promise<{ token: string; cached: boolean }> {
    const { api, encryptionKey, now } = this.live();
    const cached = this.accessTokens.get(connection.userId);
    if (cached && cached.expiresAt - 60_000 > now().getTime()) return { token: cached.token, cached: true };
    this.accessTokens.delete(connection.userId);
    if (!connection.refreshTokenEnc) throw new ReauthorizationRequiredError();
    const refreshToken = decryptSecret(encryptionKey, connection.refreshTokenEnc, this.sealContext(connection.userId));
    const tokens = await api.refresh(refreshToken, signal);
    this.accessTokens.set(connection.userId, { token: tokens.access_token, expiresAt: now().getTime() + tokens.expires_in * 1_000 });
    return { token: tokens.access_token, cached: false };
  }

  async sync(connection: Connection, options: SyncOptions, signal?: AbortSignal): Promise<SyncResult> {
    const now = this.options.now();
    const granted = this.grantedSources(connection);
    const requested = options.sources.filter((s): s is GoogleSourceId => s in GOOGLE_SOURCES);

    if (connection.mode === 'mock') {
      const result: SyncResult = { events: [], counts: {}, errors: {} };
      for (const source of requested) {
        if (!granted.includes(source)) {
          result.errors[source] = 'scope_not_granted';
          continue;
        }
        const drafts = mockDrafts(source, now).slice(0, options.maxItemsPerSource);
        result.events.push(...drafts.map((d) => toCanonical(connection.userId, d, now)));
        result.counts[source] = drafts.length;
      }
      return result;
    }

    return this.syncLive(connection, requested, granted, options, now, signal, true);
  }

  private async syncLive(
    connection: Connection,
    requested: GoogleSourceId[],
    granted: GoogleSourceId[],
    options: SyncOptions,
    now: Date,
    signal: AbortSignal | undefined,
    allowRetry: boolean,
  ): Promise<SyncResult> {
    const { api } = this.live();
    const result: SyncResult = { events: [], counts: {}, errors: {} };
    const authorized: GoogleSourceId[] = [];
    for (const source of requested) {
      if (granted.includes(source)) authorized.push(source);
      else result.errors[source] = 'scope_not_granted';
    }
    if (authorized.length === 0) return result;

    const { token, cached } = await this.accessToken(connection, signal);
    for (const source of authorized) {
      signal?.throwIfAborted();
      try {
        const drafts = await fetchers[source](api, token, options.sinceDays, options.maxItemsPerSource, now, signal);
        result.events.push(...drafts.map((d) => toCanonical(connection.userId, d, now)));
        result.counts[source] = drafts.length;
      } catch (error) {
        if (signal?.aborted) throw signal.reason;
        if (error instanceof ReauthorizationRequiredError) {
          this.accessTokens.delete(connection.userId);
          if (cached && allowRetry) {
            return this.syncLive(connection, requested, granted, options, now, signal, false);
          }
          throw error;
        }
        result.errors[source] = error instanceof GoogleApiError ? error.reason : 'sync_failed';
      }
    }
    return result;
  }

  async revoke(connection: Connection) {
    this.accessTokens.delete(connection.userId);
    if (connection.mode !== 'live' || !connection.refreshTokenEnc) return;
    const { api, encryptionKey } = this.live();
    await api.revoke(decryptSecret(encryptionKey, connection.refreshTokenEnc, this.sealContext(connection.userId)));
  }
}
