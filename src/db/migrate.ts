import { resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { readMigrationFiles } from 'drizzle-orm/migrator';
import { drizzle } from 'drizzle-orm/node-postgres';
import { migrate } from 'drizzle-orm/node-postgres/migrator';
import { z } from 'zod';
import { createDb } from './index.js';

export const GATEWAY_MIGRATIONS_TABLE = '__gateway_migrations';
const DEFAULT_MIGRATIONS_FOLDER = fileURLToPath(new URL('../../drizzle', import.meta.url));

export interface Queryable {
  query<T = unknown>(text: string, values?: unknown[]): Promise<{ rows: T[] }>;
}

/** Copies any gateway migrations previously recorded in Drizzle's shared default table so upgrades stay idempotent. */
export async function backfillGatewayMigrations(
  client: Queryable,
  migrationsFolder = DEFAULT_MIGRATIONS_FOLDER,
) {
  const hashes = readMigrationFiles({ migrationsFolder }).map((m) => m.hash);
  if (hashes.length === 0) return;

  await client.query('BEGIN');
  try {
    const { rows: [tables] } = await client.query<{ legacy: string | null }>(
      `SELECT to_regclass('drizzle.__drizzle_migrations') AS legacy`,
    );
    if (tables?.legacy) {
      await client.query(
        `CREATE TABLE IF NOT EXISTS "drizzle"."__gateway_migrations" (id SERIAL PRIMARY KEY, hash text NOT NULL, created_at bigint)`,
      );
      // A previous attempt may already have created the table; copy missing rows even then.
      await client.query(
        `INSERT INTO "drizzle"."__gateway_migrations" (hash, created_at)
         SELECT DISTINCT legacy.hash, legacy.created_at
         FROM "drizzle"."__drizzle_migrations" AS legacy
         WHERE legacy.hash = ANY($1::text[])
           AND NOT EXISTS (SELECT 1 FROM "drizzle"."__gateway_migrations" AS gw WHERE gw.hash = legacy.hash)`,
        [hashes],
      );
    }
    await client.query('COMMIT');
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  }
}

export async function runMigrations(databaseUrl: string, migrationsFolder = DEFAULT_MIGRATIONS_FOLDER) {
  const { pool } = createDb(databaseUrl);
  try {
    const client = await pool.connect();
    try {
      // Keep concurrent gateway migration runners out until both backfill and Drizzle finish.
      await client.query(`SELECT pg_advisory_lock(hashtext('cortex.api-gateway.migrations')::bigint)`);
      await backfillGatewayMigrations(client, migrationsFolder);
      await migrate(drizzle(client), { migrationsFolder, migrationsTable: GATEWAY_MIGRATIONS_TABLE });
      console.info('PostgreSQL migrations applied');
    } finally {
      client.release(true); // Closing the session also releases its advisory lock.
    }
  } finally {
    await pool.end();
  }
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  await runMigrations(z.url({ protocol: /^postgres(ql)?$/ }).parse(process.env.DATABASE_URL));
}
