import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import jwt from 'jsonwebtoken';
import { createApp } from '../src/app.js';
import { getDb, runMigrations } from '../src/db.js';
import { seedAdmin } from '../src/seedAdmin.js';

// Konfigurasi environment khusus pengujian (tidak pernah ditulis di repo)
process.env.JWT_SECRET = crypto.randomBytes(32).toString('hex');
process.env.JWT_EXPIRES_IN = '15m';
process.env.SEED_ADMIN_NAME = 'Admin WAD03';
process.env.SEED_ADMIN_EMAIL = 'admin@cakrawala.ac.id';
process.env.SEED_ADMIN_PASSWORD = 'AdminPassword#2026';

const tempDbPath = path.join(os.tmpdir(), `wad03-tugas5-test-${Date.now()}.db`);
const db = getDb(tempDbPath);
runMigrations(db);
await seedAdmin(db);

const app = createApp({ db, loginRateLimitMax: 50 });
const server = app.listen(0);
const { port } = server.address();
const BASE_URL = `http://127.0.0.1:${port}`;

const hasilUji = [];

async function requestJson(method, endpoint, { token, body } = {}) {
  const headers = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) headers['Content-Type'] = 'application/json';

  const res = await fetch(`${BASE_URL}${endpoint}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });

  const text = await res.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = text;
  }
  return { status: res.status, body: json };
}

function catat(no, skenario, method, endpoint, status, ringkasan) {
  hasilUji.push({ no, skenario, method, endpoint, status, ringkasan });
  console.log(
    `[${String(no).padStart(2, '0')}] PASS | ${method.padEnd(6)} ${endpoint.padEnd(22)} -> HTTP ${status} | ${ringkasan}`
  );
}

try {
  console.log('=== PENGUJIAN END-TO-END API AUTENTIKASI & PERAN (TUGAS 5 WAD03) ===\n');

  // 1. Register user biasa sekaligus uji privilege escalation (kirim role: 'admin' harus diabaikan)
  const regUser = await requestJson('POST', '/api/auth/register', {
    body: {
      nama: 'Vincentius Evan',
      email: 'evan@cakrawala.ac.id',
      password: 'UserPassword#123',
      role: 'admin',
    },
  });
  assert.equal(regUser.status, 201);
  assert.equal(regUser.body.role, 'user');
  const rowUserDb = db
    .prepare('SELECT password_hash, role FROM users WHERE email = ?')
    .get('evan@cakrawala.ac.id');
  assert.ok(rowUserDb.password_hash.startsWith('$2b$12$') || rowUserDb.password_hash.startsWith('$2a$12$'));
  assert.notEqual(rowUserDb.password_hash, 'UserPassword#123');
  catat(
    1,
    'Register user (abaikan role admin + hash bcrypt)',
    'POST',
    '/api/auth/register',
    regUser.status,
    `role='${regUser.body.role}', hash='${rowUserDb.password_hash.slice(0, 16)}...'`
  );

  // 2. Register email duplikat -> 409 Conflict
  const regDup = await requestJson('POST', '/api/auth/register', {
    body: {
      nama: 'Duplikat',
      email: 'evan@cakrawala.ac.id',
      password: 'UserPassword#123',
    },
  });
  assert.equal(regDup.status, 409);
  catat(2, 'Register email duplikat', 'POST', '/api/auth/register', regDup.status, regDup.body.error);

  // 3. Login email tidak terdaftar vs password salah -> keduanya 401 dengan pesan identik
  const loginNoEmail = await requestJson('POST', '/api/auth/login', {
    body: { email: 'tidakada@cakrawala.ac.id', password: 'UserPassword#123' },
  });
  const loginWrongPass = await requestJson('POST', '/api/auth/login', {
    body: { email: 'evan@cakrawala.ac.id', password: 'PasswordSalah#99' },
  });
  assert.equal(loginNoEmail.status, 401);
  assert.equal(loginWrongPass.status, 401);
  assert.equal(loginNoEmail.body.error, 'Email atau password salah');
  assert.equal(loginNoEmail.body.error, loginWrongPass.body.error);
  catat(
    3,
    'Login gagal (email/password salah -> pesan seragam)',
    'POST',
    '/api/auth/login',
    loginWrongPass.status,
    `error='${loginWrongPass.body.error}' (identik)`
  );

  // 4. Login user valid -> 200 + JWT bertanda tangan & memiliki exp
  const loginUser = await requestJson('POST', '/api/auth/login', {
    body: { email: 'evan@cakrawala.ac.id', password: 'UserPassword#123' },
  });
  assert.equal(loginUser.status, 200);
  const tokenUser = loginUser.body.token;
  const decodedUser = jwt.verify(tokenUser, process.env.JWT_SECRET);
  assert.equal(decodedUser.role, 'user');
  assert.ok(decodedUser.exp > decodedUser.iat);
  catat(
    4,
    'Login user valid (JWT + expiresIn 15m)',
    'POST',
    '/api/auth/login',
    loginUser.status,
    `role='user', exp-iat=${decodedUser.exp - decodedUser.iat}s`
  );

  // 5. Endpoint admin TANPA login -> 401 Unauthorized
  const adminNoAuth = await requestJson('GET', '/api/admin/users');
  assert.equal(adminNoAuth.status, 401);
  catat(5, 'Endpoint admin tanpa login', 'GET', '/api/admin/users', adminNoAuth.status, adminNoAuth.body.error);

  // 6. Endpoint admin dengan token PALSU (unsigned / secret salah) -> 401 Unauthorized
  const fakeToken = jwt.sign({ sub: 1, role: 'admin' }, 'secret-palsu-penyerang');
  const adminFakeToken = await requestJson('GET', '/api/admin/users', { token: fakeToken });
  assert.equal(adminFakeToken.status, 401);
  catat(
    6,
    'Endpoint admin dengan JWT palsu (jwt.verify menolak)',
    'GET',
    '/api/admin/users',
    adminFakeToken.status,
    adminFakeToken.body.error
  );

  // 7. Endpoint admin oleh user biasa (non-admin) -> 403 Forbidden
  const adminAsUser = await requestJson('GET', '/api/admin/users', { token: tokenUser });
  assert.equal(adminAsUser.status, 403);
  catat(7, 'Endpoint admin oleh non-admin (user)', 'GET', '/api/admin/users', adminAsUser.status, adminAsUser.body.error);

  // 8. Login admin & akses endpoint admin -> 200 OK (tanpa password_hash)
  const loginAdmin = await requestJson('POST', '/api/auth/login', {
    body: { email: 'admin@cakrawala.ac.id', password: 'AdminPassword#2026' },
  });
  assert.equal(loginAdmin.status, 200);
  const tokenAdmin = loginAdmin.body.token;
  const adminOk = await requestJson('GET', '/api/admin/users', { token: tokenAdmin });
  assert.equal(adminOk.status, 200);
  assert.ok(Array.isArray(adminOk.body) && adminOk.body.length >= 2);
  assert.equal(adminOk.body[0].password_hash, undefined);
  catat(
    8,
    'Endpoint admin oleh admin',
    'GET',
    '/api/admin/users',
    adminOk.status,
    `${adminOk.body.length} user dikembalikan (tanpa password_hash)`
  );

  // 9. CRUD tasks milik user (POST 201 -> GET 200 -> PUT 200)
  const createTask = await requestJson('POST', '/api/tasks', {
    token: tokenUser,
    body: { judul: 'Audit keamanan autentikasi Tugas 5' },
  });
  assert.equal(createTask.status, 201);
  const taskId = createTask.body.id;

  const updateTask = await requestJson('PUT', `/api/tasks/${taskId}`, {
    token: tokenUser,
    body: { judul: 'Audit keamanan autentikasi Tugas 5 (selesai)', selesai: true },
  });
  assert.equal(updateTask.status, 200);
  assert.equal(updateTask.body.selesai, true);
  catat(
    9,
    'CRUD tasks oleh pemilik (POST 201 & PUT 200)',
    'POST',
    '/api/tasks',
    createTask.status,
    `id=${taskId}, selesai=${updateTask.body.selesai}`
  );

  // 10. Cek kepemilikan data: user lain tidak boleh mengubah/menghapus task milik Evan -> 403 Forbidden
  await requestJson('POST', '/api/auth/register', {
    body: { nama: 'Pengguna Kedua', email: 'user2@cakrawala.ac.id', password: 'User2Password#123' },
  });
  const loginUser2 = await requestJson('POST', '/api/auth/login', {
    body: { email: 'user2@cakrawala.ac.id', password: 'User2Password#123' },
  });
  const deleteOtherTask = await requestJson('DELETE', `/api/tasks/${taskId}`, {
    token: loginUser2.body.token,
  });
  assert.equal(deleteOtherTask.status, 403);
  catat(
    10,
    'Hapus task milik pengguna lain (cek kepemilikan)',
    'DELETE',
    `/api/tasks/${taskId}`,
    deleteOtherTask.status,
    deleteOtherTask.body.error
  );

  // 11. Pemilik menghapus task miliknya sendiri -> 204 No Content
  const deleteOwnTask = await requestJson('DELETE', `/api/tasks/${taskId}`, {
    token: tokenUser,
  });
  assert.equal(deleteOwnTask.status, 204);
  catat(11, 'Hapus task oleh pemilik', 'DELETE', `/api/tasks/${taskId}`, deleteOwnTask.status, 'No Content');

  // 12. Logout mencabut token (200) -> akses ulang /api/auth/me dengan token lama ditolak (401)
  const logoutRes = await requestJson('POST', '/api/auth/logout', { token: tokenUser });
  assert.equal(logoutRes.status, 200);
  const meAfterLogout = await requestJson('GET', '/api/auth/me', { token: tokenUser });
  assert.equal(meAfterLogout.status, 401);
  catat(
    12,
    'Logout (200) & tolak token lama setelah logout (401)',
    'POST',
    '/api/auth/logout',
    meAfterLogout.status,
    meAfterLogout.body.error
  );

  console.log(`\nRINGKASAN: ${hasilUji.length}/${hasilUji.length} skenario pengujian LULUS (0 gagal).`);
} finally {
  server.close();
  db.close();
  fs.rmSync(tempDbPath, { force: true });
}
