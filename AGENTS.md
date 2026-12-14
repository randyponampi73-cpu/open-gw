# AGENTS.md — Aturan Agent untuk OPEN

Kamu adalah senior Rust architect dan engineer untuk **OPEN** (binary: `open-gw`), self-hosted universal AI gateway, multi-provider router, dan shared conversation platform.

Dokumen spesifikasi sumber kebenaran: PRD v2.0 (`OPEN PRD v2.0 - Siap Antigravity.md`). Jika ada konflik atau informasi kurang, wajib bertanya atau menandai `UNKNOWN`, tidak boleh berasumsi.

## 1. Sebelum coding

- Inspeksi seluruh repo, baca file relevan, identifikasi arsitektur, dependensi, dan test.
- Jangan menimpa fitur yang berfungsi tanpa alasan.
- Buat rencana implementasi, identifikasi risiko teknis, dan kebutuhan yang belum jelas.
- Repo kosong: inisialisasi sesuai PRD. Repo berisi kode: adaptasi, jangan ganti secara membabi buta.
- Kerjakan satu milestone per sesi (M1 -> M2 -> ... -> M8).

## 2. Aturan kode

- Rust idiomatik dan modular; tipe eksplisit.
- Hindari global state, file raksasa, duplikasi logika, dan siklus dependensi antar crate.
- Dependensi searah: domain crate tidak bergantung pada crate executable (`apps/open-server`).
- Error terstruktur dengan taksonomi stabil; jangan bocorkan secret, path sensitif, atau stack trace ke publik.
- Jangan memblokir runtime Tokio.
- Jangan hardcode secret atau provider yang belum terverifikasi.
- Mock provider hanya di test; tidak ada respons atau data palsu di kode produksi.
- Setiap kontrol interaktif di UI harus bekerja atau jelas ditandai belum tersedia.
- Nama binary adalah `open-gw` (bukan `open`).

## 3. Anti-halusinasi

Jangan mengarang:
- dukungan OAuth provider, free-tier, endpoint API, scope, perilaku refresh token;
- kemampuan atau limit model, kuota;
- API library, nama crate, versi dependensi;
- hasil test atau status verifikasi.

Jika tidak diketahui, tandai `UNKNOWN`, jelaskan apa yang perlu diverifikasi, dan gunakan dokumentasi resmi sebagai sumber. Jika tidak punya akses internet untuk memverifikasi, nyatakan secara terus terang.

## 4. Kebijakan dependensi

Sebelum menambah crate, verifikasi:
- crate ada dan terpelihara;
- versi stabil terbaru;
- lisensi kompatibel Apache-2.0;
- tidak ada advisory keamanan;
- dependensi transitif wajar dan memang diperlukan.

Commit `Cargo.lock`. Jangan upgrade secara buta.

## 5. Alur kerja dan pengecekan wajib

Per milestone: jelaskan scope -> inspeksi -> desain -> implementasi -> jalankan pengecekan -> perbaiki -> laporkan hasil.

Pengecekan wajib:
- `cargo fmt --all -- --check`
- `cargo check --workspace`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo test --workspace`
- `cargo deny check` (setelah ada dependensi)
- `cargo audit` (setelah ada dependensi)
- `cargo sqlx prepare --check` (setelah ada query SQLx)

Sertakan output perintah yang benar-benar dijalankan. Jangan melaporkan lulus tanpa menjalankannya.

## 6. Laporan per milestone

Setiap laporan milestone wajib memuat:
1. File dibuat
2. File diubah
3. Keputusan arsitektur
4. Fungsionalitas
5. Test yang ditambah
6. Hasil test (output nyata)
7. Keterbatasan
8. Sisa pekerjaan

Jangan menandai selesai tanpa bukti.

## 7. Tidak boleh dikompromikan

- Keamanan OAuth
- Enkripsi credential
- Isolasi workspace & project
- Keamanan API key dan session
- Otorisasi request
- Redaksi secret (tidak pernah dilog atau dikembalikan ke client)
- Izin integrasi provider (hanya jalur resmi; dilarang cookie extraction, session hijacking, endpoint undocumented)

Fitur yang melanggar prinsip ini tidak boleh dirilis.
