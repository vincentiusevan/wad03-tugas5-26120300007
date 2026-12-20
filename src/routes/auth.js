import express from 'express';
import jwt from 'jsonwebtoken';
import { JWT_SECRET, wajibLogin } from '../middleware/auth.js';

export function createAuthRouter(db) {
  const router = express.Router();

  // VERSI AWAL AI (bahan audit): password plain text & role dibaca dari body request
  router.post('/register', (req, res) => {
    const { nama, email, password, role } = req.body || {};
    if (!nama || !email || !password) {
      return res.status(400).json({ error: 'nama, email, dan password wajib diisi' });
    }

    const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
    if (existing) {
      return res.status(409).json({ error: 'Email sudah terdaftar' });
    }

    const rolePilihan = role || 'user';
    const result = db
      .prepare('INSERT INTO users (nama, email, password_hash, role) VALUES (?, ?, ?, ?)')
      .run(nama, email, password, rolePilihan);

    res.status(201).json({
      id: Number(result.lastInsertRowid),
      nama,
      email,
      role: rolePilihan,
    });
  });

  // VERSI AWAL AI (bahan audit): pesan error berbeda untuk email vs password, token tanpa expiresIn
  router.post('/login', (req, res) => {
    const { email, password } = req.body || {};
    if (!email || !password) {
      return res.status(400).json({ error: 'Email dan password wajib diisi' });
    }

    const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
    if (!user) {
      return res.status(401).json({ error: 'Email tidak terdaftar' });
    }
    if (user.password_hash !== password) {
      return res.status(401).json({ error: 'Password salah' });
    }

    const token = jwt.sign({ sub: user.id, role: user.role }, JWT_SECRET);
    res.json({ token });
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
