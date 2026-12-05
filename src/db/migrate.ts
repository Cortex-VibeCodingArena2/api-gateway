import { fileURLToPath } from 'node:url';
import { migrate } from 'drizzle-orm/node-postgres/migrator';
import { z } from 'zod';
import { createDb } from './index.js';

const { pool, db } = createDb(z.url({ protocol: /^postgres(ql)?$/ }).parse(process.env.DATABASE_URL));
try {
  await migrate(db, { migrationsFolder: fileURLToPath(new URL('../../drizzle', import.meta.url)) });
  console.info('PostgreSQL migrations applied');
} finally {
  await pool.end();
}
