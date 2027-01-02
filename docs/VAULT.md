# Brankas data dan catatan audit

Untuk data yang **disimpan**: saldo, aset, biodata. Saluran di `README.id.md`
melindungi data yang **dikirim**; keduanya terpisah.

> **Belum ditinjau ahli kriptografi.** Jangan dipakai untuk uang atau data orang
> sungguhan sebelum daftar periksa di bagian bawah terpenuhi.

## Cara pakai

```rust
use aegis_zero::vault::{Keyring, Place};
use aegis_zero::ledger::{self, Ledger};

// Kunci induk diambil dari KMS/HSM. Dibuat sekali: Keyring::generate_master_key().
let keyring = Keyring::new(1, &master);

// Sekali per nasabah. Simpan `wrapped`.
let (customer, wrapped) = keyring.create_subject(b"cust-42")?;

let place = Place { record: b"acct-7", field: b"balance", version: 1 };
let stored = customer.seal(&place, b"150000000")?;
let value = keyring.open_subject(b"cust-42", &wrapped)?.open(&place, &stored)?;

// Catatan audit: tambah kejadian, tanda tangani secara berkala.
let mut log = Ledger::new(b"cabang-7")?;
log.append(b"teller-3 mengubah acct-7 balance ke versi 1")?;
let checkpoint = log.checkpoint(&auditor_key)?; // kirim ke tempat lain
ledger::verify(b"cabang-7", &events, &checkpoint, &auditor_public)?;
```

## Kunci bertingkat

    kunci induk (KMS/HSM)  ->  membungkus kunci tiap nasabah (101 byte, disimpan)
    kunci nasabah          ->  mengenkripsi tiap nilai (+65 byte)

Setiap nilai terikat pada nasabah, baris, kolom, dan versinya. Menyalinnya ke
tempat lain membuatnya ditolak.

## Aturan wajib

1. **Kunci induk** tidak boleh berada di database, repo, atau backup yang sama
   dengan datanya. Simpan cadangannya terpisah: kalau hilang, semua data hilang.
2. **Satu `id` untuk satu kunci induk.** Jangan pernah dipakai ulang.
3. `subject`, `record`, `field` memakai ID internal yang tidak berubah.
4. **Naikkan `version` setiap nilai berubah** dan simpan angka yang seharusnya di
   tempat yang tidak bisa ditulis admin database, misalnya catatan audit. Tanpa
   itu, nilai lama bisa dipasang kembali tanpa ketahuan.
5. **Ganti kunci induk:** buat keyring baru, `add_old_key` yang lama, jalankan
   `rewrap_subject` untuk semua nasabah, baru hapus kunci lama. Backup lama
   masih memerlukan kunci lama.
6. **Hapus data nasabah:** hapus kunci terbungkusnya di *semua* tempat, termasuk
   replika dan backup. Backup yang masih menyimpan kunci itu masih bisa dibaca.
   Karena itu simpan kunci nasabah terpisah dengan masa simpan backup yang pendek.
7. **Checkpoint** dibuat rutin, dikirim ke tempat yang tidak bisa diubah admin
   (auditor, layanan lain, media sekali tulis), dan ditandatangani kunci yang
   terpisah dari kunci server. Kejadian sesudah checkpoint terakhir belum
   terlindungi. Isi kejadian tidak dienkripsi.

## Prosedur rotasi kunci induk

Rotasi bukan satu transaksi memori. Aplikasi harus mengoordinasikan perubahan
keyring dengan penyimpanan database, replika, dan backup. API vault ini tidak
menyediakan transaksi, inventaris nasabah, atau penguncian lintas proses.

1. **Siapkan kunci baru.** Ambil kunci baru dari KMS/HSM, tetapkan ID yang belum
   pernah dipakai, dan simpan versi lama serta baru di pengelola kunci. Jangan
   menimpa material kunci lama atau memakai ulang ID.
2. **Buat keyring transisi.** Jadikan kunci baru sebagai current melalui
   `Keyring::new(new_id, &new_master)`, lalu tambahkan kunci lama dengan
   `add_old_key(old_id, &old_master)`. Batasi akses ke keyring ini selama
   migrasi.
3. **Inventarisasi dan validasi.** Ambil seluruh record wrapped-key dalam
   snapshot yang konsisten. `master_key_id` hanya membaca label ID di header;
   hasilnya bukan bukti autentikasi. Panggil `open_subject` sebelum
   mempercayai atau memproses record.
4. **Migrasikan per record.** Jalankan `rewrap_subject` dengan subject yang
   benar. Simpan hasilnya menggunakan transaksi atau compare-and-swap terhadap
   nilai wrapped-key lama, agar proses paralel tidak menimpa pembaruan yang
   lebih baru. Jangan mengubah ciphertext nilai: kunci subject tetap sama.
5. **Buat proses dapat dilanjutkan.** Catat kemajuan migrasi di penyimpanan
   operasional yang tahan restart. Setelah crash, baca ulang record dari
   database; jangan menganggap checkpoint kemajuan sebagai bukti bahwa
   penyimpanan berhasil. Record yang sudah memakai ID baru boleh dilewati
   setelah berhasil dibuka dengan keyring baru saja.
6. **Verifikasi sebelum pensiun.** Pastikan semua record aktif telah berhasil
   dibuka dengan keyring yang hanya berisi kunci baru. Periksa replika, antrean,
   ekspor, snapshot, dan backup sesuai kebijakan retensi. Simpan laporan jumlah
   record sukses, gagal, tertunda, dan pengecualian; selidiki setiap selisih.
7. **Pensiunkan kunci lama secara terkontrol.** Jangan hapus kunci lama sampai
   seluruh data yang masih harus dipulihkan—termasuk backup yang belum kedaluwarsa—
   tidak lagi bergantung padanya. Uji pemulihan backup sebelum menghapus
   material lama. Setelah pensiun, hapus material lama sesuai prosedur KMS/HSM
   dan dokumentasikan persetujuannya.

Jika ada record yang gagal dibuka atau ditulis, hentikan pensiun kunci lama.
Pertahankan kedua kunci, simpan identitas record yang gagal tanpa membocorkan
material kunci, lalu lakukan rekonsiliasi. Jangan menganggap rotasi selesai
hanya karena semua record dalam satu batch berhasil.

## Yang tidak dilindungi

- Server aplikasi yang sudah dikuasai penyerang: ia bisa memakai kunci.
- Panjang setiap nilai terlihat. Nilai terenkripsi tidak bisa dicari atau
  diurutkan oleh database.
- Baris yang dihapus atau dikembalikan ke versi lama tanpa `version` tepercaya.
- Gangguan fisik, side channel, kompiler atau perangkat keras yang disusupi.
- Login, hak akses, jaringan, dan backup: tetap tugas aplikasi.

## Format penyimpanan (versi 1)

`encode(a, b, ...)` berarti setiap bagian didahului panjangnya (8 byte
big-endian).

Kunci nasabah terbungkus, 101 byte:

| byte | isi |
|---|---|
| 0 | `0x01` |
| 1..5 | id kunci induk, big-endian |
| 5..37 | salt acak |
| 37..101 | `lapisan(kunci induk, salt, konteks, kunci nasabah 32 byte)` |

Konteksnya `encode("AEGIS-ZERO vault v1 subject key", byte 0..5, subject)`.

Nilai tersimpan, 65 + n byte:

| byte | isi |
|---|---|
| 0 | `0x01` |
| 1..33 | salt acak |
| 33.. | `lapisan(kunci nasabah, salt, konteks, nilai)` |

Konteksnya
`encode("AEGIS-ZERO vault v1 value", 0x01, subject, record, field, version 8 byte BE)`.

`lapisan(kunci, salt, konteks, isi)`:

1. `k` = HKDF-SHA-512(ikm = kunci, salt = salt, info = konteks), 64 byte
2. `dalam` = AES-256-GCM(`k[0..32]`, nonce 12 byte nol, isi, aad = konteks)
3. hasil = XChaCha20-Poly1305(`k[32..64]`, nonce 24 byte nol, `dalam`, aad = konteks)

Nonce nol aman karena setiap pasangan kunci hanya dipakai sekali.

### Rantai audit

`H(a, b, ...)` adalah SHA-512 atas setiap bagian yang didahului panjangnya
(8 byte **little-endian**).

- `head(0)` = H("AEGIS-ZERO ledger v1 start", nama)
- `head(i)` = H("AEGIS-ZERO ledger v1 event", head(i-1), i 8 byte BE, kejadian)
- `checkpoint` = jumlah (8 byte BE) ‖ head (64) ‖ tanda tangan (4691)
- yang ditandatangani: H(nama, jumlah 8 byte BE, head), dengan domain
  `AEGIS-ZERO ledger checkpoint v1`: Ed25519 atas `domain ‖ 0x00 ‖ pesan`, lalu
  ML-DSA-87 atas pesan dengan `context = domain`

`interop/interop.py` adalah implementasi kedua yang ditulis dari format ini; CI
memeriksa keduanya cocok dua arah.

## Daftar periksa sebelum data sungguhan

- [ ] Tinjauan kriptografi dan uji penetrasi oleh pihak independen
- [ ] Kunci induk di KMS/HSM; aksesnya dibatasi dan dicatat
- [ ] Login dengan MFA, hak akses per peran, pemisahan tugas
- [ ] TLS 1.3 untuk semua koneksi; jangan hanya mengandalkan saluran ini
- [ ] Pemulihan dari backup sudah pernah dicoba
- [ ] Rencana kebocoran data: UU 27/2022 (PDP) mewajibkan pemberitahuan dalam
      3×24 jam; aturan pelaksananya, PP 33/2026, berlaku mulai 16 Januari 2027
- [ ] Untuk bank: POJK 11/POJK.03/2022, PADK OJK 1/2026, SEOJK 29/SEOJK.03/2022
- [ ] Nomor kartu: sebaiknya tidak disimpan sama sekali (PCI DSS)

Daftar ini bukan nasihat hukum; pastikan dengan ahli hukum dan kepatuhan.
