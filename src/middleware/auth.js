import jwt from 'jsonwebtoken';

// VERSI AWAL AI (bahan audit): secret hardcoded, memakai jwt.decode, dan status 401/403 tertukar
export const JWT_SECRET = 'rahasia123';

export function wajibLogin(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.replace('Bearer ', '');
  if (!token) {
    return res.status(403).json({ error: 'Token tidak ditemukan' });
  }
  const payload = jwt.decode(token);
  if (!payload) {
    return res.status(403).json({ error: 'Token tidak valid' });
  }
  req.user = payload;
  next();
}

export function wajibPeran(peran) {
  return (req, res, next) => {
    if (!req.user || req.user.role !== peran) {
      return res.status(401).json({ error: 'Akses khusus ' + peran });
    }
    next();
  };
}
