import { and, desc, eq, lte, sql } from 'drizzle-orm';
import type { CanonicalEvent } from '../canonical.js';
import { createDb } from '../db/index.js';
import { connection, event, oauthState } from '../db/schema.js';
import type { Connection, EventQuery, OAuthState, Store } from './types.js';

export class PostgresStore implements Store {
  private readonly pool;
  private readonly db;

  constructor(databaseUrl: string) {
    ({ pool: this.pool, db: this.db } = createDb(databaseUrl));
  }

  async ping() {
    await this.pool.query('SELECT 1');
  }

  async close() {
    await this.pool.end();
  }

  async saveState(state: OAuthState) {
    await this.db.insert(oauthState).values(state);
  }

  async takeState(state: string, now: Date) {
    const [found] = await this.db.delete(oauthState).where(eq(oauthState.state, state)).returning();
    await this.db.delete(oauthState).where(lte(oauthState.expiresAt, now));
    return found && found.expiresAt > now ? found : null;
  }

  async upsertConnection(value: Connection) {
    const { userId, provider, ...rest } = value;
    await this.db.insert(connection).values(value)
      .onConflictDoUpdate({ target: [connection.userId, connection.provider], set: rest });
  }

  async getConnection(userId: string, provider: string) {
    const [found] = await this.db.select().from(connection)
      .where(and(eq(connection.userId, userId), eq(connection.provider, provider)));
    return found ?? null;
  }

  async markSynced(userId: string, provider: string, at: Date) {
    await this.db.update(connection).set({ lastSyncAt: at })
      .where(and(eq(connection.userId, userId), eq(connection.provider, provider)));
  }

  async deleteConnection(userId: string, provider: string) {
    await this.db.delete(connection).where(and(eq(connection.userId, userId), eq(connection.provider, provider)));
  }

  async upsertEvents(events: CanonicalEvent[]) {
    if (events.length === 0) return 0;
    const rows = events.map((e) => ({
      eventId: e.event_id,
      ownerUserId: e.owner_user_id,
      connector: e.connector,
      sourceTool: e.source_tool,
      sourceId: e.source_id,
      timestamp: new Date(e.timestamp),
      ingestedAt: new Date(e.ingested_at),
      payload: e,
    }));
    await this.db.insert(event).values(rows).onConflictDoUpdate({
      target: event.eventId,
      set: {
        timestamp: sql`excluded.timestamp`,
        ingestedAt: sql`excluded.ingested_at`,
        payload: sql`excluded.payload`,
      },
    });
    return rows.length;
  }

  async listEvents(userId: string, query: EventQuery) {
    const filters = [eq(event.ownerUserId, userId)];
    if (query.connector) filters.push(eq(event.connector, query.connector));
    if (query.sourceTool) filters.push(eq(event.sourceTool, query.sourceTool));
    const rows = await this.db.select({ payload: event.payload }).from(event)
      .where(and(...filters)).orderBy(desc(event.timestamp)).limit(query.limit);
    return rows.map((row) => row.payload);
  }

  async deleteEvents(userId: string, connector: string) {
    const deleted = await this.db.delete(event)
      .where(and(eq(event.ownerUserId, userId), eq(event.connector, connector)))
      .returning({ id: event.eventId });
    return deleted.length;
  }
}
