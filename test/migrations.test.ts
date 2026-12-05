import assert from 'node:assert/strict';
import { test } from 'node:test';
import { backfillGatewayMigrations } from '../src/db/migrate.js';

function mockClient({ legacy = true, insertError = false } = {}) {
  const queries: Array<{ sql: string; params?: unknown[] }> = [];
  return {
    queries,
    async query<T = unknown>(sql: string, params?: unknown[]) {
      queries.push({ sql, params });
      if (sql.includes('to_regclass')) {
        return { rows: [{ legacy: legacy ? 'drizzle.__drizzle_migrations' : null } as T] };
      }
      if (insertError && sql.startsWith('INSERT INTO')) throw new Error('injected insert failure');
      return { rows: [] as T[] };
    },
  };
}

const operations = (client: ReturnType<typeof mockClient>) => client.queries.map(({ sql }) => sql.split(' ')[0]);

test('backfill copies missing gateway hashes inside one transaction', async () => {
  const client = mockClient();
  await backfillGatewayMigrations(client);
  assert.deepEqual(operations(client), ['BEGIN', 'SELECT', 'CREATE', 'INSERT', 'COMMIT']);
  const insert = client.queries[3]!;
  assert.match(insert.sql, /WHERE legacy\.hash = ANY\(\$1::text\[\]\)/);
  assert.match(insert.sql, /NOT EXISTS/);
  assert.ok((insert.params?.[0] as unknown[]).length > 0);
});

test('backfill rolls back if copying legacy rows fails', async () => {
  const client = mockClient({ insertError: true });
  await assert.rejects(backfillGatewayMigrations(client), /injected insert failure/);
  assert.deepEqual(operations(client), ['BEGIN', 'SELECT', 'CREATE', 'INSERT', 'ROLLBACK']);
});

test('backfill skips copying when the legacy ledger is absent', async () => {
  const client = mockClient({ legacy: false });
  await backfillGatewayMigrations(client);
  assert.deepEqual(operations(client), ['BEGIN', 'SELECT', 'COMMIT']);
});
