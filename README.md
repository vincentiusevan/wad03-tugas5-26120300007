# Tugas 5 — API Autentikasi dan Peran (Node.js + Express + SQLite)

- **Mata Kuliah:** WAD03 · Web Application Development (Pertemuan 10)
- **Nama:** Vincentius Evan Adibrata
- **NIM:** 26120300007

## Ringkasan Proyek

Backend REST API berbasis **Node.js (ESM)**, **Express 5**, dan **SQLite (`node:sqlite`)** dengan migrasi SQL berversi dan query berparameter. Proyek ini mengimplementasikan sumber daya CRUD `/api/tasks`, alur autentikasi lengkap (**daftar, masuk, keluar**), hashing kata sandi menggunakan **`bcryptjs` (cost factor 12)**, token **JWT** berumur pendek (`15m`) dengan pencabutan token saat logout, serta otorisasi berbasis dua peran (**`user`** dan **`admin`**) dengan endpoint khusus admin.

> **Keamanan Rahasia:** Berkas `.env` dan berkas basis data lokal (`data/*.db`) dikecualikan lewat `.gitignore` dan tidak pernah di-commit ke repositori. Gunakan `.env.example` sebagai templat konfigurasi lokal.

## Daftar Endpoint

| Method | Endpoint | Akses | Status Sukses / Galat | Keterangan |
|---|---|---|---|---|
| `POST` | `/api/auth/register` | Publik | `201`, `400`, `409` | Daftar akun baru (password di-hash bcrypt, peran selalu dipaksa `'user'`). |
| `POST` | `/api/auth/login` | Publik (rate-limited) | `200`, `400`, `401`, `429` | Masuk dan menerbitkan JWT (`expiresIn: 15m`); pesan galat seragam. |
| `POST` | `/api/auth/logout` | Wajib Login | `200`, `401` | Mencabut `jti` token di tabel `revoked_tokens`. |
| `GET` | `/api/auth/me` | Wajib Login | `200`, `401` | Mengembalikan profil pengguna dari token terverifikasi. |
| `GET` | `/api/tasks` | Wajib Login | `200`, `401` | Daftar tugas milik pengguna (atau semua tugas bila `admin`). |
| `POST` | `/api/tasks` | Wajib Login | `201`, `400`, `401` | Membuat tugas baru milik pengguna yang login. |
| `PUT` | `/api/tasks/:id` | Pemilik / Admin | `200`, `400`, `401`, `403`, `404` | Mengubah tugas (cek kepemilikan data). |
| `DELETE` | `/api/tasks/:id` | Pemilik / Admin | `204`, `400`, `401`, `403`, `404` | Menghapus tugas (cek kepemilikan data). |
| `GET` | `/api/admin/users` | **Khusus Admin** | `200`, `401`, `403` | Daftar semua pengguna + jumlah tugas (1 query `LEFT JOIN`, tanpa `password_hash`). |
| `DELETE` | `/api/admin/users/:id` | **Khusus Admin** | `204`, `400`, `401`, `403`, `404` | Menghapus pengguna tertentu (selain akun admin sendiri). |

## Ringkasan Audit Kelemahan Versi Awal AI (`9b250a8`)

| No | Kelemahan pada Versi Awal AI (`9b250a8`) | Perbaikan | Commit |
|---|---|---|---|
| 1 | Kata sandi disimpan *plain text* di DB & peran `role` dibaca langsung dari `req.body.role`. | Hash kata sandi dengan `bcryptjs` (cost 12) dan paksa `role = 'user'` di server. | `4e1696f` |
| 2 | `JWT_SECRET` ditulis langsung di kode (`'rahasia123'`) dan token diterbitkan tanpa `expiresIn`. | Pindahkan secret ke `process.env.JWT_SECRET` dan tetapkan `expiresIn: '15m'`. | `7ab36d2` |
| 3 | Middleware memakai `jwt.decode()` alih-alih `jwt.verify()` sehingga token palsu diterima. | Ganti ke `jwt.verify(token, getJwtSecret())` di dalam blok `try/catch`. | `7ab36d2` |
| 4 | Pesan galat login berbeda untuk email tidak terdaftar vs password salah. | Seragamkan menjadi `"Email atau password salah"` (`401`) dengan *dummy hash comparison*. | `eb1bc95` |
| 5 | Status `401` dan `403` tertukar, logout tidak mencabut token, tanpa cek kepemilikan & rate limit. | Gunakan `401` untuk belum login/token dicabut, `403` untuk non-admin/bukan pemilik, tabel `revoked_tokens`, dan `express-rate-limit`. | `eb1bc95` |

## Cara Menjalankan dan Menguji Secara Lokal

```bash
npm install
cp .env.example .env   # isi JWT_SECRET & SEED_ADMIN_PASSWORD sendiri
npm run migrate
npm run seed
npm start
```

Menjalankan 12 skenario pengujian otomatis end-to-end:

```bash
npm test
```

Koleksi permintaan manual juga tersedia di berkas [`requests.http`](./requests.http).
