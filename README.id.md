# aegis-Zero

Pustaka Rust eksperimental untuk kanal terenkripsi hibrida tahan kuantum.

[English](README.md)

> **Belum diaudit pihak independen dan belum bersertifikat. Jangan dipakai untuk
> melindungi data sungguhan.** Untuk produksi, gunakan TLS 1.3 dengan grup hibrida
> `X25519MLKEM768`.

## Susunan keamanan

| Bagian | Yang dipakai |
|---|---|
| Pertukaran kunci | X25519 + ML-KEM-1024 (FIPS 203), kunci sekali pakai di kedua sisi |
| Autentikasi server | Ed25519 + ML-DSA-87 (FIPS 204), keduanya harus sah |
| Autentikasi klien | opsional, dua algoritma yang sama, terikat ke sambungan |
| Penurunan kunci | HKDF-SHA-512 atas seluruh jabat tangan, dengan konfirmasi kunci |
| Enkripsi pesan | AES-256-GCM di dalam XChaCha20-Poly1305, kunci terpisah tiap arah |
| Akhir sambungan | pesan penutup yang terautentikasi |

## Cara pakai

Lihat contoh kode di [README.md](README.md#usage).

1. Server membuat seed sekali (`IdentitySecretKey::generate_seed`) dan
   menyimpannya dengan aman. Klien memperoleh kunci publiknya lewat jalur tepercaya.
2. Klien `ClientHandshake::start` lalu server `server_handshake`, kemudian klien
   `finish`.
3. Kirim dengan `seal`, terima dengan `open`, akhiri dengan `close`.
4. Untuk mengenali klien: klien mengirim `prove_client`, server memeriksa dengan
   `verify_client`.

## Data tersimpan dan catatan audit

Untuk saldo, aset, dan biodata yang disimpan: `vault` mengenkripsi dengan satu
kunci per nasabah dan mengikat setiap nilai ke tempatnya; `ledger` membuat catatan
audit bertanda tangan yang ketahuan kalau diubah. Belum ditinjau ahli; baca
[docs/VAULT.md](docs/VAULT.md) sebelum memakainya.

## Aturan untuk aplikasi

* Kunci publik lawan harus diperoleh dari jalur yang Anda percaya.
* Kirim setiap record tepat sekali dan berurutan. Kalau pengiriman gagal, kirim
  ulang byte yang sama atau buat sambungan baru; jangan enkripsi ulang.
* Kalau beberapa thread mengirim lewat satu sesi, pakai satu kunci (lock) untuk
  `seal` sekaligus penulisannya, supaya urutan record tidak tertukar.
* Kalau `open` mengembalikan galat, putuskan sambungan.
* Kalau sambungan berakhir saat `peer_closed()` masih `false`, ada data yang hilang.
* Jangan menyalin atau memulihkan snapshot mesin virtual yang memegang sesi,
  karena tidak bisa dideteksi. (`fork` terdeteksi: salinannya mendapat galat.)
* Batasi laju dan jumlah jabat tangan, dan pasang batas waktu jaringan.
* Jabat tangan memerlukan stack sekitar 400 KiB.

## Dokumen

* [Protokol dan vektor uji](docs/PROTOCOL.md) (bahasa Inggris)
* [Model ancaman](docs/THREAT_MODEL.md) (bahasa Inggris)
* [Hasil audit](docs/AUDIT.md)
* [Kebijakan keamanan](SECURITY.md)

## Menjalankan tes

    cargo test

Fuzzing (input acak) perlu `cargo-fuzz` dan Rust nightly:
`cargo +nightly fuzz run record` (target lain: `handshake`, `public_key`,
`signature`).
