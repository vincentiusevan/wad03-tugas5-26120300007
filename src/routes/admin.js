import express from 'express';
import { wajibLogin, wajibPeran } from '../middleware/auth.js';

export function createAdminRouter(db) {
  const router = express.Router();

  router.get('/users', wajibLogin, wajibPeran('admin'), (_req, res) => {
    const rows = db
      .prepare(
        `SELECT u.id, u.nama, u.email, u.role, u.created_at, COUNT(t.id) AS jumlah_tugas
         FROM users u
         LEFT JOIN tasks t ON t.user_id = u.id
         GROUP BY u.id
         ORDER BY u.id ASC`
      )
      .all();
    res.json(rows);
  });

  router.delete('/users/:id', wajibLogin, wajibPeran('admin'), (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      return res.status(400).json({ error: 'ID pengguna tidak valid' });
    }
    const result = db.prepare('DELETE FROM users WHERE id = ?').run(id);
    if (result.changes === 0) {
      return res.status(404).json({ error: 'Pengguna tidak ditemukan' });
    }
    res.status(204).send();
  });

  return router;
}
