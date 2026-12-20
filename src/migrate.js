import 'dotenv/config';
import { getDb, runMigrations } from './db.js';

const db = getDb();
const applied = runMigrations(db);

if (applied.length === 0) {
  console.log('Semua migrasi sudah diterapkan.');
} else {
  console.log('Migrasi berhasil diterapkan:', applied.join(', '));
}
