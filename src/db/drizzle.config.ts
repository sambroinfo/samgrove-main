import { defineConfig } from 'drizzle-kit';
import * as dotenv from 'dotenv';
import { buildDrizzleDbCredentials } from './connectionConfig.ts';

dotenv.config();

export default defineConfig({
  schema: './src/db/schema.ts',
  out: './drizzle',
  dialect: 'postgresql',
  schemaFilter: ['public'],
  dbCredentials: buildDrizzleDbCredentials(),
  verbose: true,
});
