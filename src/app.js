import express from 'express';
import { getDb, runMigrations } from './db.js';

export function createApp({ db } = {}) {
  const database = db || getDb();
  runMigrations(database);

  const app = express();
  app.use(express.json());

  app.get('/api/health', (_req, res) => {
    res.json({ status: 'ok' });
  });

  app.get('/api/tasks', (_req, res) => {
    const rows = database
      .prepare('SELECT id, user_id, judul, selesai, created_at FROM tasks ORDER BY id DESC')
      .all();
    res.json(rows.map((r) => ({ ...r, selesai: Boolean(r.selesai) })));
  });

  app.get('/api/tasks/:id', (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      return res.status(400).json({ error: 'ID tugas tidak valid' });
    }
    const row = database
      .prepare('SELECT id, user_id, judul, selesai, created_at FROM tasks WHERE id = ?')
      .get(id);
    if (!row) {
      return res.status(404).json({ error: 'Tugas tidak ditemukan' });
    }
    res.json({ ...row, selesai: Boolean(row.selesai) });
  });

  app.post('/api/tasks', (req, res) => {
    const { judul, user_id: userId } = req.body || {};
    if (typeof judul !== 'string' || judul.trim().length < 3) {
      return res.status(400).json({ error: 'Judul tugas wajib diisi minimal 3 karakter' });
    }
    if (!Number.isInteger(Number(userId))) {
      return res.status(400).json({ error: 'user_id wajib berupa angka yang valid' });
    }
    const result = database
      .prepare('INSERT INTO tasks (user_id, judul, selesai) VALUES (?, ?, 0)')
      .run(Number(userId), judul.trim());
    const baru = database
      .prepare('SELECT id, user_id, judul, selesai, created_at FROM tasks WHERE id = ?')
      .get(result.lastInsertRowid);
    res.status(201).json({ ...baru, selesai: Boolean(baru.selesai) });
  });

  app.put('/api/tasks/:id', (req, res) => {
    const id = Number(req.params.id);
    const { judul, selesai } = req.body || {};
    if (!Number.isInteger(id) || id <= 0) {
      return res.status(400).json({ error: 'ID tugas tidak valid' });
    }
    if (typeof judul !== 'string' || judul.trim().length < 3) {
      return res.status(400).json({ error: 'Judul tugas wajib diisi minimal 3 karakter' });
    }
    const existing = database.prepare('SELECT id FROM tasks WHERE id = ?').get(id);
    if (!existing) {
      return res.status(404).json({ error: 'Tugas tidak ditemukan' });
    }
    database
      .prepare('UPDATE tasks SET judul = ?, selesai = ? WHERE id = ?')
      .run(judul.trim(), selesai ? 1 : 0, id);
    const updated = database
      .prepare('SELECT id, user_id, judul, selesai, created_at FROM tasks WHERE id = ?')
      .get(id);
    res.json({ ...updated, selesai: Boolean(updated.selesai) });
  });

  app.delete('/api/tasks/:id', (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      return res.status(400).json({ error: 'ID tugas tidak valid' });
    }
    const result = database.prepare('DELETE FROM tasks WHERE id = ?').run(id);
    if (result.changes === 0) {
      return res.status(404).json({ error: 'Tugas tidak ditemukan' });
    }
    res.status(204).send();
  });

  return app;
}
