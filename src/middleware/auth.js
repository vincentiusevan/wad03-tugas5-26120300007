import jwt from 'jsonwebtoken';
import { getJwtSecret } from '../config/jwt.js';

export function createWajibLogin(db) {
  return function wajibLogin(req, res, next) {
    const header = req.headers.authorization || '';
    if (!header.startsWith('Bearer ')) {
      return res.status(401).json({ error: 'Belum login: token autentikasi wajib disertakan' });
    }

    const token = header.slice(7).trim();
    if (!token) {
      return res.status(401).json({ error: 'Belum login: token autentikasi wajib disertakan' });
    }

    try {
      const payload = jwt.verify(token, getJwtSecret());

      if (payload.jti) {
        const dicabut = db
          .prepare('SELECT jti FROM revoked_tokens WHERE jti = ?')
          .get(payload.jti);
        if (dicabut) {
          return res
            .status(401)
            .json({ error: 'Sesi telah berakhir (logout), silakan login kembali' });
        }
      }

      req.user = payload;
      next();
    } catch {
      return res
        .status(401)
        .json({ error: 'Token tidak valid atau sudah kedaluwarsa' });
    }
  };
}

export function wajibPeran(peran) {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({ error: 'Belum login' });
    }
    if (req.user.role !== peran) {
      return res
        .status(403)
        .json({ error: 'Tidak berhak: endpoint ini khusus peran ' + peran });
    }
    next();
  };
}
