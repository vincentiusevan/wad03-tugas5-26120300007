import jwt from 'jsonwebtoken';
import { getJwtSecret } from '../config/jwt.js';

export function wajibLogin(req, res, next) {
  const header = req.headers.authorization || '';
  if (!header.startsWith('Bearer ')) {
    return res.status(403).json({ error: 'Token tidak ditemukan' });
  }

  const token = header.slice(7).trim();
  if (!token) {
    return res.status(403).json({ error: 'Token tidak ditemukan' });
  }

  try {
    // Perbaikan: verifikasi tanda tangan & masa berlaku token memakai jwt.verify
    req.user = jwt.verify(token, getJwtSecret());
    next();
  } catch {
    return res.status(403).json({ error: 'Token tidak valid atau sudah kedaluwarsa' });
  }
}

export function wajibPeran(peran) {
  return (req, res, next) => {
    if (!req.user || req.user.role !== peran) {
      return res.status(401).json({ error: 'Akses khusus ' + peran });
    }
    next();
  };
}
