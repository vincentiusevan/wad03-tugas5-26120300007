import crypto from 'node:crypto';
import express from 'express';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { getJwtExpiresIn, getJwtSecret } from '../config/jwt.js';
import { wajibLogin } from '../middleware/auth.js';

const BCRYPT_ROUNDS = 12;
const POLA_EMAIL = /^\S+@\S+\.\S+$/;

export function createAuthRouter(db) {
  const router = express.Router();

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

  router.post('/login', async (req, res) => {
    const { email, password } = req.body || {};
    if (typeof email !== 'string' || typeof password !== 'string' || !email.trim() || !password) {
      return res.status(400).json({ error: 'Email dan kata sandi wajib diisi' });
    }

    const emailBersih = email.trim().toLowerCase();
    const user = db.prepare('SELECT * FROM users WHERE email = ?').get(emailBersih);
    if (!user) {
      return res.status(401).json({ error: 'Email tidak terdaftar' });
    }

    const cocok = await bcrypt.compare(password, user.password_hash);
    if (!cocok) {
      return res.status(401).json({ error: 'Password salah' });
    }

    // Perbaikan: ambil secret dari environment variable dan beri masa berlaku pendek (expiresIn)
    const token = jwt.sign(
      { sub: user.id, role: user.role, jti: crypto.randomUUID() },
      getJwtSecret(),
      { expiresIn: getJwtExpiresIn() }
    );
    res.json({ token, expiresIn: getJwtExpiresIn() });
  });

  router.post('/logout', wajibLogin, (_req, res) => {
    res.json({ pesan: 'Logout berhasil' });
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
