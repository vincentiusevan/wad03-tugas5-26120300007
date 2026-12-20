import crypto from 'node:crypto';
import express from 'express';
import bcrypt from 'bcryptjs';
import rateLimit from 'express-rate-limit';
import jwt from 'jsonwebtoken';
import { getJwtExpiresIn, getJwtSecret } from '../config/jwt.js';

const BCRYPT_ROUNDS = 12;
const POLA_EMAIL = /^\S+@\S+\.\S+$/;
// Hash dummy agar waktu respons login tetap konsisten walau email tidak terdaftar
const DUMMY_HASH = bcrypt.hashSync('dummy_password_for_timing_safety', BCRYPT_ROUNDS);

export function createAuthRouter(db, wajibLogin, { loginRateLimitMax = 20 } = {}) {
  const router = express.Router();

  const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: loginRateLimitMax,
    standardHeaders: 'draft-8',
    legacyHeaders: false,
    message: { error: 'Terlalu banyak percobaan login, silakan coba lagi nanti' },
  });

  router.post('/register', async (req, res) => {
    const { nama, email, password } = req.body || {};

    if (typeof nama !== 'string' || nama.trim().length < 2) {
      return res.status(400).json({ error: 'Nama wajib diisi minimal 2 karakter' });
    }
    if (typeof email !== 'string' || !POLA_EMAIL.test(email.trim())) {
      return res.status(400).json({ error: 'Format email tidak valid' });
    }
    if (typeof password !== 'string' || password.length < 8) {
      return res.status(400).json({ error: 'Kata sandi wajib diisi minimal 8 karakter' });
    }

    const emailBersih = email.trim().toLowerCase();
    const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(emailBersih);
    if (existing) {
      return res.status(409).json({ error: 'Email sudah terdaftar' });
    }

    const passwordHash = await bcrypt.hash(password, BCRYPT_ROUNDS);
    const roleAman = 'user';

    const result = db
      .prepare('INSERT INTO users (nama, email, password_hash, role) VALUES (?, ?, ?, ?)')
      .run(nama.trim(), emailBersih, passwordHash, roleAman);

    res.status(201).json({
      id: Number(result.lastInsertRowid),
      nama: nama.trim(),
      email: emailBersih,
      role: roleAman,
    });
  });

  router.post('/login', loginLimiter, async (req, res) => {
    const { email, password } = req.body || {};
    if (
      typeof email !== 'string' ||
      typeof password !== 'string' ||
      !email.trim() ||
      !password
    ) {
      return res.status(400).json({ error: 'Email dan kata sandi wajib diisi' });
    }

    const emailBersih = email.trim().toLowerCase();
    const user = db.prepare('SELECT * FROM users WHERE email = ?').get(emailBersih);

    // Pesan galat seragam & perbandingan konstan agar tidak membocorkan keberadaan email
    const hashTarget = user ? user.password_hash : DUMMY_HASH;
    const cocok = await bcrypt.compare(password, hashTarget);

    if (!user || !cocok) {
      return res.status(401).json({ error: 'Email atau password salah' });
    }

    const token = jwt.sign(
      { sub: user.id, role: user.role, jti: crypto.randomUUID() },
      getJwtSecret(),
      { expiresIn: getJwtExpiresIn() }
    );

    res.json({
      token,
      expiresIn: getJwtExpiresIn(),
      user: {
        id: user.id,
        nama: user.nama,
        email: user.email,
        role: user.role,
      },
    });
  });

  router.post('/logout', wajibLogin, (req, res) => {
    const sekarangDetik = Math.floor(Date.now() / 1000);
    // Bersihkan token kadaluwarsa lama dan catat jti token saat ini sebagai dicabut
    db.prepare('DELETE FROM revoked_tokens WHERE expires_at < ?').run(sekarangDetik);

    if (req.user.jti) {
      const expiresAt = Number(req.user.exp) || sekarangDetik + 900;
      db.prepare(
        'INSERT OR IGNORE INTO revoked_tokens (jti, expires_at) VALUES (?, ?)'
      ).run(req.user.jti, expiresAt);
    }

    res.json({ pesan: 'Logout berhasil dan token telah dicabut' });
  });

  router.get('/me', wajibLogin, (req, res) => {
    const user = db
      .prepare('SELECT id, nama, email, role, created_at FROM users WHERE id = ?')
      .get(req.user.sub);
    if (!user) {
      return res.status(404).json({ error: 'Pengguna tidak ditemukan' });
    }
    res.json(user);
  });

  return router;
}
