import 'dotenv/config';
import bcrypt from 'bcryptjs';
import { getDb, runMigrations } from './db.js';

const BCRYPT_ROUNDS = 12;

export async function seedAdmin(db = getDb()) {
  runMigrations(db);

  const nama = (process.env.SEED_ADMIN_NAME || 'Admin WAD03').trim();
  const email = (process.env.SEED_ADMIN_EMAIL || '').trim().toLowerCase();
  const password = process.env.SEED_ADMIN_PASSWORD || '';

  if (!email || password.length < 8) {
    throw new Error(
      'SEED_ADMIN_EMAIL dan SEED_ADMIN_PASSWORD (minimal 8 karakter) wajib disetel di environment variable.'
    );
  }

  const existing = db.prepare('SELECT id, email, role FROM users WHERE email = ?').get(email);
  if (existing) {
    return { created: false, user: existing };
  }

  const passwordHash = await bcrypt.hash(password, BCRYPT_ROUNDS);
  const result = db
    .prepare('INSERT INTO users (nama, email, password_hash, role) VALUES (?, ?, ?, ?)')
    .run(nama, email, passwordHash, 'admin');

  return {
    created: true,
    user: { id: Number(result.lastInsertRowid), nama, email, role: 'admin' },
  };
}

if (import.meta.url === `file://${process.argv[1]?.replace(/\\/g, '/')}`) {
  seedAdmin()
    .then(({ created, user }) => {
      console.log(
        created
          ? `Akun admin berhasil dibuat: ${user.email} (id: ${user.id})`
          : `Akun admin sudah ada: ${user.email} (id: ${user.id})`
      );
    })
    .catch((err) => {
      console.error('Gagal melakukan seed admin:', err.message);
      process.exit(1);
    });
}
