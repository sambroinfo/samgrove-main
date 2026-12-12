import { defineConfig } from 'drizzle-kit';
import * as dotenv from 'dotenv';

dotenv.config();

const databaseUrl = process.env.DATABASE_URL?.trim();

const sqlHost = process.env.SQL_HOST;
const sqlDbName = process.env.SQL_DB_NAME;
const user = process.env.SQL_ADMIN_USER;
const password = process.env.SQL_ADMIN_PASSWORD;

if (!databaseUrl) {
  if (!sqlHost) {
    throw new Error('Set DATABASE_URL (recommended for Supabase) or SQL_HOST.');
  }
  if (!sqlDbName) {
    throw new Error('SQL_DB_NAME must be set when DATABASE_URL is not configured.');
  }
  if (!user) {
    throw new Error('SQL_ADMIN_USER must be set when DATABASE_URL is not configured.');
  }
  if (!password) {
    throw new Error('SQL_ADMIN_PASSWORD must be set when DATABASE_URL is not configured.');
  }
}

export default defineConfig({
  schema: './src/db/schema.ts',
  out: './drizzle',
  dialect: 'postgresql',
  schemaFilter: ['public'],
  dbCredentials: databaseUrl
    ? { url: databaseUrl }
    : {
        host: sqlHost!,
        port: Number(process.env.SQL_PORT || 5432),
        user: user!,
        password: password!,
        database: sqlDbName!,
        ssl: false,
      },
  verbose: true,
});
