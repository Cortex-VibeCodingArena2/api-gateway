import { index, jsonb, pgTable, primaryKey, text, timestamp } from 'drizzle-orm/pg-core';
import type { CanonicalEvent } from '../canonical.js';

export const connection = pgTable('connection', {
  userId: text('user_id').notNull(),
  provider: text('provider').notNull(),
  externalId: text('external_id').notNull(),
  email: text('email'),
  scopes: text('scopes').array().notNull(),
  refreshTokenEnc: text('refresh_token_enc'),
  mode: text('mode', { enum: ['live', 'mock'] }).notNull(),
  connectedAt: timestamp('connected_at', { withTimezone: true }).notNull(),
  lastSyncAt: timestamp('last_sync_at', { withTimezone: true }),
}, (table) => [primaryKey({ columns: [table.userId, table.provider] })]);

export const oauthState = pgTable('oauth_state', {
  state: text('state').primaryKey(),
  userId: text('user_id').notNull(),
  provider: text('provider').notNull(),
  codeVerifier: text('code_verifier').notNull(),
  browserNonceHash: text('browser_nonce_hash').notNull(),
  expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
}, (table) => [index('oauth_state_expires_at_idx').on(table.expiresAt)]);

export const event = pgTable('event', {
  eventId: text('event_id').primaryKey(),
  ownerUserId: text('owner_user_id').notNull(),
  connector: text('connector').notNull(),
  sourceTool: text('source_tool').notNull(),
  sourceId: text('source_id').notNull(),
  timestamp: timestamp('timestamp', { withTimezone: true }).notNull(),
  ingestedAt: timestamp('ingested_at', { withTimezone: true }).notNull(),
  payload: jsonb('payload').$type<CanonicalEvent>().notNull(),
}, (table) => [
  index('event_owner_timestamp_idx').on(table.ownerUserId, table.timestamp),
  index('event_owner_connector_idx').on(table.ownerUserId, table.connector),
]);
