import { drizzle } from 'drizzle-orm/node-postgres';
import pg from 'pg';

export function createDb(connectionString: string) {
  const pool = new pg.Pool({
    connectionString,
    max: 10,
    connectionTimeoutMillis: 3_000,
    query_timeout: 10_000,
    statement_timeout: 10_000,
  });
  pool.on('error', () => console.error('Idle PostgreSQL connection failed'));
  return { pool, db: drizzle(pool) };
}
