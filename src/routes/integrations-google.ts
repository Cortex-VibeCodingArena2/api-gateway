import { Hono } from 'hono';
import { deleteCookie, getCookie, setCookie } from 'hono/cookie';
import { z } from 'zod';
import { randomToken, safeEqual, sha256 } from '../crypto.js';
import { GoogleApiError } from '../connectors/google/api.js';
import type { GoogleConnector } from '../connectors/google/connector.js';
import { GOOGLE_PROVIDER, GOOGLE_SOURCE_IDS } from '../connectors/google/sources.js';
import { ReauthorizationRequiredError } from '../connectors/types.js';
import type { IdentityEnv } from '../middleware/auth-jwt.js';
import type { MiddlewareHandler } from 'hono';
import type { Connection, Store } from '../store/types.js';

const STATE_TTL_MS = 10 * 60_000;
const sourceList = z.array(z.enum(GOOGLE_SOURCE_IDS as [string, ...string[]])).min(1).max(GOOGLE_SOURCE_IDS.length)
  .transform((s) => [...new Set(s)] as typeof GOOGLE_SOURCE_IDS);

const connectBody = z.object({ sources: sourceList.default(GOOGLE_SOURCE_IDS) }).strict();
const syncBody = z.object({
  sources: sourceList.default(GOOGLE_SOURCE_IDS),
  sinceDays: z.number().int().min(1).max(90).default(14),
  maxItemsPerSource: z.number().int().min(1).max(100).default(25),
}).strict();

interface Deps {
  store: Store;
  google: GoogleConnector;
  frontendUrl: string;
  secureCookies: boolean;
  requireAuth: MiddlewareHandler<IdentityEnv>;
  now: () => Date;
}

async function jsonBody(c: { req: { text(): Promise<string> } }) {
  const text = await c.req.text();
  if (!text.trim()) return {};
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return Symbol('invalid');
  }
}

export function status(connection: Connection | null, google: GoogleConnector) {
  if (!connection) return { connected: false, mode: google.mode };
  return {
    connected: true,
    mode: connection.mode,
    email: connection.email,
    sources: google.grantedSources(connection),
    connectedAt: connection.connectedAt.toISOString(),
    lastSyncAt: connection.lastSyncAt?.toISOString() ?? null,
  };
}

export function googleRoutes({ store, google, frontendUrl, secureCookies, requireAuth, now }: Deps) {
  const app = new Hono<IdentityEnv>();
  const cookieName = secureCookies ? '__Secure-cortex_google_oauth' : 'cortex_google_oauth';
  const cookiePath = '/api/integrations/google/callback';
  const activeSyncs = new Map<string, { controller: AbortController; done: Promise<void> }>();
  const connectionWrites = new Map<string, Promise<void>>();
  const activeDisconnects = new Map<string, Promise<unknown>>();

  // Register each write before yielding so reconnects and disconnects cannot overtake one another.
  function queueConnectionWrite<T>(userId: string, write: () => Promise<T>): Promise<T> {
    const result = (connectionWrites.get(userId) ?? Promise.resolve()).then(write);
    const done = result.then(() => undefined, () => undefined);
    connectionWrites.set(userId, done);
    void done.then(() => {
      if (connectionWrites.get(userId) === done) connectionWrites.delete(userId);
    });
    return result;
  }
  const back = (status: 'connected' | 'error', reason?: string) => {
    const target = new URL('/integrations', frontendUrl);
    target.searchParams.set('provider', GOOGLE_PROVIDER);
    target.searchParams.set('status', status);
    if (reason) target.searchParams.set('reason', reason);
    return target.toString();
  };

  app.get('/status', requireAuth, async (c) =>
    c.json(status(await store.getConnection(c.get('userId'), GOOGLE_PROVIDER), google)));

  app.post('/connect', requireAuth, async (c) => {
    const body = connectBody.safeParse(await jsonBody(c));
    if (!body.success) return c.json({ error: 'invalid_request' }, 400);
    const userId = c.get('userId');

    if (google.mode === 'mock') {
      await queueConnectionWrite(userId, () => store.upsertConnection(google.mockConnection(userId, body.data.sources)));
      return c.json({ mode: 'mock', connected: true, url: back('connected') });
    }

    const state = randomToken();
    const codeVerifier = randomToken(48);
    const browserNonce = randomToken();
    await store.saveState({
      state,
      userId,
      provider: GOOGLE_PROVIDER,
      codeVerifier,
      browserNonceHash: sha256(browserNonce),
      expiresAt: new Date(now().getTime() + STATE_TTL_MS),
    });
    // Binds the flow to the browser that started it (blocks linking someone else's Google account).
    setCookie(c, cookieName, browserNonce, {
      httpOnly: true,
      secure: secureCookies,
      sameSite: 'Lax',
      path: cookiePath,
      maxAge: STATE_TTL_MS / 1_000,
    });
    return c.json({ mode: 'live', connected: false, url: google.authorizationUrl(state, sha256(codeVerifier), body.data.sources) });
  });

  app.get('/callback', async (c) => {
    const { state, code, error } = c.req.query();
    const browserNonce = getCookie(c, cookieName);
    deleteCookie(c, cookieName, { path: cookiePath, secure: secureCookies });
    if (google.mode !== 'live') return c.redirect(back('error', 'not_available'), 302);
    if (!state || !/^[\w-]{43}$/.test(state)) return c.redirect(back('error', 'invalid_state'), 302);

    const pending = await store.takeState(state, now());
    if (!pending || pending.provider !== GOOGLE_PROVIDER) return c.redirect(back('error', 'invalid_state'), 302);
    if (!browserNonce || !safeEqual(sha256(browserNonce), pending.browserNonceHash)) {
      return c.redirect(back('error', 'browser_mismatch'), 302);
    }
    if (error || !code) return c.redirect(back('error', error === 'access_denied' ? 'access_denied' : 'authorization_failed'), 302);

    try {
      const connection = await google.completeAuthorization(pending.userId, code, pending.codeVerifier);
      await queueConnectionWrite(pending.userId, () => store.upsertConnection(connection));
      return c.redirect(back('connected'), 302);
    } catch (failure) {
      const reason = failure instanceof GoogleApiError && failure.reason === 'missing_refresh_token'
        ? 'missing_refresh_token' : 'token_exchange_failed';
      return c.redirect(back('error', reason), 302);
    }
  });

  app.post('/sync', requireAuth, async (c) => {
    const body = syncBody.safeParse(await jsonBody(c));
    if (!body.success) return c.json({ error: 'invalid_request' }, 400);
    const userId = c.get('userId');
    if (activeDisconnects.has(userId)) return c.json({ error: 'not_connected' }, 409);
    if (activeSyncs.has(userId)) return c.json({ error: 'sync_in_progress' }, 409);

    const controller = new AbortController();
    let finish!: () => void;
    const done = new Promise<void>((resolve) => { finish = resolve; });
    activeSyncs.set(userId, { controller, done });

    try {
      const connection = await store.getConnection(userId, GOOGLE_PROVIDER);
      if (!connection) return c.json({ error: 'not_connected' }, 409);
      const result = await google.sync(connection, body.data, controller.signal);
      if (controller.signal.aborted || activeDisconnects.has(userId)) return c.json({ error: 'not_connected' }, 409);
      const stored = await store.upsertEvents(result.events);
      const syncedAt = now();
      await store.markSynced(userId, GOOGLE_PROVIDER, syncedAt);
      return c.json({ synced: stored, counts: result.counts, errors: result.errors, lastSyncAt: syncedAt.toISOString() });
    } catch (failure) {
      if (controller.signal.aborted) return c.json({ error: 'not_connected' }, 409);
      if (failure instanceof ReauthorizationRequiredError) return c.json({ error: 'reauthorization_required' }, 409);
      throw failure;
    } finally {
      activeSyncs.delete(userId);
      finish();
    }
  });

  /** Revokes the Google grant and erases every imported item (GDPR right to erasure). */
  app.post('/disconnect', requireAuth, async (c) => {
    const userId = c.get('userId');
    const disconnect = queueConnectionWrite(userId, async () => {
      const active = activeSyncs.get(userId);
      if (active) {
        active.controller.abort();
        await active.done;
      }
      const connection = await store.getConnection(userId, GOOGLE_PROVIDER);
      let revoked = true;
      if (connection) {
        try {
          await google.revoke(connection);
        } catch {
          revoked = false;
        }
        await store.deleteConnection(userId, GOOGLE_PROVIDER);
      }
      const deletedEvents = await store.deleteEvents(userId, GOOGLE_PROVIDER);
      return { connected: false, revoked, deletedEvents };
    });
    activeDisconnects.set(userId, disconnect);
    try {
      return c.json(await disconnect);
    } finally {
      if (activeDisconnects.get(userId) === disconnect) activeDisconnects.delete(userId);
    }
  });

  return app;
}
