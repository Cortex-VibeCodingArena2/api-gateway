import type { CanonicalEvent } from '../canonical.js';
import type { Connection, EventQuery, OAuthState, Store } from './types.js';

/** Development / test store. Data is lost on restart. */
export class MemoryStore implements Store {
  private states = new Map<string, OAuthState>();
  private connections = new Map<string, Connection>();
  private events = new Map<string, CanonicalEvent>();

  async ping() {}
  async close() {}

  async saveState(state: OAuthState) {
    this.states.set(state.state, { ...state });
  }

  async takeState(state: string, now: Date) {
    const found = this.states.get(state);
    this.states.delete(state);
    for (const [key, value] of this.states) if (value.expiresAt <= now) this.states.delete(key);
    return found && found.expiresAt > now ? found : null;
  }

  async upsertConnection(connection: Connection) {
    this.connections.set(`${connection.userId}:${connection.provider}`, { ...connection });
  }

  async getConnection(userId: string, provider: string) {
    const found = this.connections.get(`${userId}:${provider}`);
    return found ? { ...found } : null;
  }

  async markSynced(userId: string, provider: string, at: Date) {
    const found = this.connections.get(`${userId}:${provider}`);
    if (found) found.lastSyncAt = at;
  }

  async deleteConnection(userId: string, provider: string) {
    this.connections.delete(`${userId}:${provider}`);
  }

  async upsertEvents(events: CanonicalEvent[]) {
    for (const event of events) this.events.set(event.event_id, structuredClone(event));
    return events.length;
  }

  async listEvents(userId: string, query: EventQuery) {
    return [...this.events.values()]
      .filter((e) => e.owner_user_id === userId
        && (!query.connector || e.connector === query.connector)
        && (!query.sourceTool || e.source_tool === query.sourceTool))
      .sort((a, b) => b.timestamp.localeCompare(a.timestamp))
      .slice(0, query.limit)
      .map((e) => structuredClone(e));
  }

  async deleteEvents(userId: string, connector: string) {
    let count = 0;
    for (const [id, e] of this.events) {
      if (e.owner_user_id === userId && e.connector === connector) {
        this.events.delete(id);
        count++;
      }
    }
    return count;
  }
}
