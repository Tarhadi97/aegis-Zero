# AEGIS Zero

[![ci](https://github.com/Tarhadi97/aegis-Zero/actions/workflows/ci.yml/badge.svg)](https://github.com/Tarhadi97/aegis-Zero/actions/workflows/ci.yml)
[![audit](https://github.com/Tarhadi97/aegis-Zero/actions/workflows/audit.yml/badge.svg)](https://github.com/Tarhadi97/aegis-Zero/actions/workflows/audit.yml)
[![pages](https://github.com/Tarhadi97/aegis-Zero/actions/workflows/pages.yml/badge.svg)](https://github.com/Tarhadi97/aegis-Zero/actions/workflows/pages.yml)

English summary: [`README.en.md`](README.en.md)

Brankas data **tanpa server**. Kamu memasukkan teks atau berkas, halaman mengenkripsinya
di perangkatmu dan memecah kuncinya menjadi *n* shard. Butuh *k* shard (dan, jika dipilih,
sebuah sandi) untuk membukanya. Tidak ada akun, tidak ada unggahan, tidak ada jaringan.

Dibangun dari nol dengan satu prinsip: **tulis spesifikasi dulu, lalu buktikan bahwa tiga
implementasi independen menghasilkan byte yang sama.**

| Bagian | Isi |
|---|---|
| `spec/FORMAT.md` | Spesifikasi format (sumber kebenaran) dan `spec/kat.txt` (jawaban baku) |
| `spec/TOTP.md` | Spesifikasi Pengesah (kode 2 langkah, RFC 6238, SHA-1/256/512) |
| `vault/` | Situs (JavaScript + WebCrypto, tanpa dependensi). Dibangun jadi **satu berkas** HTML |
| `engine/` | Mesin Rust (pustaka dan CLI `aegis`) |
| `check/` | Pemeriksa Haskell independen (Shamir, shard, CRC, tabel GF) |
| `tests/` | Tes Vault, alat uji silang, uji peramban (Playwright) |
| `tools/run-all.sh` | Menjalankan semuanya. `tools/mutation.sh`: uji mutasi |
| `THREAT_MODEL.md`, `SECURITY.md` | Model ancaman jujur dan cara melapor |

## Pengesah: pengganti aplikasi kode 2 langkah

Tab **Pengesah** menghitung kode TOTP di perangkatmu (SHA-1, SHA-256 atau SHA-512; 6 sampai 8 digit; periode 10 sampai 300 detik).
Tambah akun dari URI `otpauth://` atau isi manual; akun hanya di memori sampai kamu menekan **Simpan sebagai data terkunci**,
yang memasukkannya ke wadah AEGIS (terenkripsi, dibagi shard). Tersedia juga di CLI: `aegis totp --uri '…'`.
Hasil resmi RFC 4226 dan 6238 lulus di Rust, JavaScript dan peramban.

Jujur soal batasnya: layanan pihak ketiga (Google, bank, dll.) menentukan sendiri algoritmanya dan hampir semuanya hanya SHA-1;
SHA-512 berguna untuk layanan buatanmu sendiri. Kode 2 langkah bisa dipancing situs palsu; passkey atau kunci keamanan
perangkat keras lebih kuat. Kekuatan praktis TOTP dibatasi panjang kode dan jendela waktu, bukan hash.

## Cara pakai

**Situs:** unduh `index.html` dan `SHA512SUMS` dari **Releases**, periksa SHA-512 dan atestasi asalnya
(langkah lengkap di [`docs/VERIFIKASI.md`](docs/VERIFIKASI.md)), lalu buka berkasnya di peramban (idealnya mode
pesawat). Halaman Pages juga tersedia, tetapi hash dari server yang sama dengan berkasnya tidak melindungi
dari server yang dibobol: bandingkan dengan sumber kedua.

**Baris perintah (Rust):**

```sh
cd engine && cargo build --release
printf 'kata sandi\n' > /tmp/sandi.txt            # opsional
./target/release/aegis lock --in rahasia.pdf --out rahasia.aegis --k 3 --n 5 --pass-file /tmp/sandi.txt > shards.txt
./target/release/aegis unlock --in rahasia.aegis --shards shards.txt --pass-file /tmp/sandi.txt --out hasil.pdf
```

Berkas `.aegis` dibuat situs bisa dibuka CLI dan sebaliknya (diuji di CI).

## Yang diuji (semuanya di `tools/run-all.sh`)

- Tes unit dan sifat Rust, termasuk **semua** pembalikan satu bit pada wadah, 20.000 mutasi fuzz, dan
  pemeriksaan kerahasiaan sempurna Shamir dengan menghitung semua koefisien yang mungkin di GF(256) untuk contoh titik.
- 16 + 8 tes JavaScript (wadah, pengesah) dan 63 tes peramban (390 px): kunci, buka, sandi, XSS, unduhan, pengesah, tanpa jaringan, CSP.
- Pengesah: vektor resmi RFC 4226/6238, 400 kode acak dari tiap arah (Rust memeriksa JavaScript dan sebaliknya), 60 kasus URI termasuk jebakan Unicode.
- **Tabel perkalian GF(256) penuh (65.792 nilai)** identik di Rust, Haskell dan JavaScript.
- **Pita acak:** vektor dibuat dari aliran byte yang sama. Rust dan JavaScript harus menghasilkan wadah
  dan shard yang identik byte demi byte; Haskell membuat ulang semua shard dengan metode lain.
- Kasus galat: 217 kasus buka dan 803 kasus shard, kode galatnya harus sama di semua implementasi.
- **Uji mutasi:** 31 bug yang sengaja ditanam (Rust 14, JavaScript 13, Haskell 4); semuanya tertangkap. Sebagian hanya tertangkap oleh
  pembanding antar-bahasa, bukan oleh tes di bahasa itu sendiri.
- Build situs deterministik (dua kali build, byte sama) dan CSP berbasis hash.

## Soal "10.000 tahun" dan pembaruan otomatis

Tidak ada sistem yang bisa menjanjikan itu. Yang ada: format berversi (data lama dibuka lalu dikunci ulang dengan algoritma baru),
Dependabot dan audit kerentanan otomatis, dan seluruh uji silang tiap perubahan. Kode kripto yang mengubah dirinya sendiri sengaja
tidak dibuat. Detail di `THREAT_MODEL.md`.

## Batas (jujur)

- Ini bukan "tidak bisa diretas" dan bukan bukti formal. Ini pengujian diferensial yang ketat; tekniknya
  mapan, bukan temuan baru.
- Yang diandalkan: AES-256-GCM, HKDF, HMAC, PBKDF2 dari WebCrypto dan RustCrypto (bukan buatan sendiri).
- Perangkat yang terinfeksi, shard yang bocor, dan sandi lemah mengalahkan semuanya. Lihat `THREAT_MODEL.md`.
- Belum diaudit pihak luar. Jangan jadikan satu-satunya pelindung aset bernilai besar.

## Lisensi

Apache-2.0, lihat `LICENSE`.
