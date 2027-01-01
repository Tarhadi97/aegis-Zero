# Laporan audit aegis-Zero

Tanggal: 31 Desember 2026 – 1 Januari 2027.
Yang diperiksa: kode lama di `main` (commit `6f6b13d`) dan penulisan ulangnya
(protokol versi 5).

> **Batas laporan ini.** Audit dikerjakan oleh asisten AI (Claude) yang juga
> menulis perbaikannya. Ini **bukan audit independen**, dan belum ada ahli
> kriptografi manusia yang memeriksa. Tinjauan terakhir oleh agen AI terpisah
> terpotong batas pemakaian sebelum selesai. Jangan dipakai untuk melindungi data
> sungguhan.

## Ringkasan

| Tingkat | Temuan | Diperbaiki | Masih terbuka |
|---|---|---|---|
| Critical | 2 | 2 | 0 |
| High | 3 | 2 | 1 |
| Medium | 8 | 4 | 4 |
| Low | 14 | 8 | 6 |

Arti tingkat:

* **Critical:** data bisa dibaca atau dipalsukan, atau pustaka tidak bisa dipakai.
* **High:** kelemahan serius dalam pemakaian wajar.
* **Medium:** melemahkan jaminan, atau terjadi pada kondisi tertentu.
* **Low:** pengerasan dan batas yang perlu diketahui.

## Critical

**C1. Pertukaran kunci tidak diautentikasi** (kode lama).
Kecuali aplikasinya menambahkan sendiri, penyerang di tengah jaringan bisa
menyamar sebagai server lalu membaca dan mengubah semua data.
*Diperbaiki:* server menandatangani seluruh jabat tangan dengan Ed25519 **dan**
ML-DSA-87; keduanya harus sah.
*Uji:* `man_in_the_middle_is_rejected`, `modified_server_hello_is_rejected`,
`an_old_server_hello_cannot_be_replayed`, `both_signatures_must_be_valid`.

**C2. Kode lama tidak bisa di-compile.**
Tidak ada satu pun perlindungan yang benar-benar berjalan.
*Diperbaiki:* ditulis ulang.
*Uji:* build dan tes di CI (Linux x86-64 dan ARM, Windows, macOS, Rust 1.89).

## High

**H1. Satu kunci untuk dua arah, tanpa nomor urut** (kode lama).
Pesan bisa diulang, atau dipantulkan kembali ke pengirimnya, dan tetap diterima.
*Diperbaiki:* kunci terpisah per arah dan nonce dari nomor urut.
*Uji:* `replay_reorder_and_reflection_are_rejected`,
`each_direction_has_its_own_keys`, `every_modified_byte_is_rejected`,
`a_record_lost_by_the_network_stops_the_channel`.

**H2. Data yang terpotong tidak ketahuan** (kode lama dan versi PR #13).
Penyerang memutus sambungan di tengah, penerima mengira datanya lengkap.
*Diperbaiki:* pesan penutup terautentikasi; `peer_closed()` memberi tahu apakah
aliran data selesai dengan benar.
*Uji:* `closing_is_authenticated_and_final`, `an_empty_message_is_not_a_close`,
`unexpected_record_types_are_rejected`.

**H3. Protokol buatan sendiri dengan pustaka belum diaudit.** *Terbuka.*
Rancangannya belum ditinjau ahli; pembuat `ml-kem` dan `ml-dsa` menyatakan
pustakanya belum pernah diaudit pihak independen.
*Saran:* untuk data sungguhan pakai TLS 1.3 dengan `X25519MLKEM768`.

## Medium

**M1. Pustaka pasca-kuantum lama tidak dipelihara.**
`pqcrypto-kyber` dan `pqcrypto-dilithium` (RUSTSEC-2024-0381 dan -0380); hasil
verifikasi Dilithium juga berbeda antar-CPU tanpa perbaikan (RUSTSEC-2026-0593).
*Diperbaiki:* diganti ML-KEM-1024 dan ML-DSA-87 (FIPS 203 dan 204).
*Uji:* pemeriksaan `cargo deny` di CI.

**M2. Klien tidak bisa diautentikasi.**
*Diperbaiki:* `prove_client` / `verify_client`, terikat pada satu sambungan.
*Uji:* `a_client_can_prove_who_it_is`, `signature_domains_are_separate`.

**M3. Tidak ada implementasi pembanding.**
Salah tafsir protokol tidak akan terlihat oleh tes yang memakai kode yang sama.
*Diperbaiki:* implementasi kedua di atas OpenSSL (`interop/interop.py`) dan
vektor uji tetap.
*Uji:* job CI "Cross-check with OpenSSL", `key_schedule_matches_test_vectors`,
`records_match_test_vectors`, `identity_keys_match_test_vectors`.

**M4. Celah pada tes.**
Uji mutasi menunjukkan tidak ada tes yang memeriksa bahwa tanda tangan Ed25519
mencakup isi pesan. Kodenya benar, tetapi kalau kelak rusak, CI tetap hijau.
*Diperbaiki:* tes ditambahkan.
*Uji:* `each_half_of_a_signature_covers_the_message`,
`the_ed25519_half_signs_the_domain_and_the_message`,
`published_constants_match_the_protocol`.

**M5. Server bisa dibanjiri jabat tangan.** *Terbuka.*
Siapa pun bisa memaksa server bekerja sekitar 0,6–0,8 ms CPU per permintaan
(kira-kira 1.200 per detik menghabiskan satu inti).
*Saran:* aplikasi wajib membatasi laju dan jumlah sambungan.

**M6. Menggandakan proses membocorkan data.** *Diperkeras sebagian; validasi fork nyata masih diperlukan.*
`Session` kini menyimpan PID saat dibuat dan `seal`/`open` menolak sesi bila PID proses berubah (`SessionInvalidatedByFork`). Tes regresi mensimulasikan perubahan PID secara deterministik. Ini mencegah penggunaan sesi oleh child setelah `fork` pada sistem yang memberikan PID berbeda, tetapi belum merupakan uji integrasi `fork()` nyata dan tidak mendeteksi snapshot/clone VM yang mempertahankan PID. `Direction` sudah memakai `Zeroize + ZeroizeOnDrop`; belum ada tipe bernama `SessionKeys`, `RatchetState`, atau `HandshakeState` pada implementasi ini. **JANGAN fork proses yang memegang sesi.**

**M7. Kunci identitas tidak bisa dicabut.** *Terbuka.*
Kalau kunci server bocor, klien tetap percaya sampai aplikasinya diganti
kuncinya. Rekaman lama tetap aman karena kunci sesi bersifat sementara.

**M8. Cabang `main` tidak dilindungi.** *Terbuka.*
Siapa pun atau alat apa pun yang punya akses tulis bisa langsung mengubahnya,
dan sudah ada beberapa PR dengan rancangan yang saling bertentangan.
*Saran:* pasang ruleset (larang force push, wajib CI hijau).

**M9. Batas byte penerimaan dan AAD tidak simetris.** *Diperbaiki pada branch remediation; menunggu CI.* Penerima kini menghitung byte plaintext dan AAD sebelum mengubah counter, membatasi AAD hingga 64 KiB pada seal/close/open, menghitung AAD penutup, dan menolak record data pada counter terakhir yang dicadangkan untuk close.
*Uji:* `aad_is_bounded_on_send_close_and_receive`, `receive_byte_budget_is_enforced_before_state_commit`, `final_record_number_accepts_only_authenticated_close`.

## Low

Diperbaiki:

* **L1.** Program berhenti mendadak (panic) kalau keacakan sistem operasi gagal
  saat jabat tangan; sekarang berupa galat.
  *Uji:* `losing_randomness_is_an_error_not_a_panic`.
* **L2.** Batas 256 GiB per arah kini diperiksa saat mengirim dan menerima; AAD juga dihitung. Batas AAD per record adalah 64 KiB.
  *Uji:* `byte_limit_ends_the_session`, `record_limit_ends_the_session`.
* **L3.** Teks asli yang diterima tidak dihapus dari memori; sekarang dihapus
  otomatis (dijamin oleh tipe data).
* **L4.** Sisa hitungan hash di dalam ML-KEM tidak dihapus; fitur penghapusan
  diaktifkan (diperiksa dengan `cargo tree`, tidak ada tes perilaku).
* **L5.** Penolakan klien terhadap kunci lemah kiriman server tidak punya tes.
  *Uji:* `a_dishonest_server_is_still_held_to_the_rules` (gagal kalau
  pemeriksaannya dihapus).
* **L6.** Alat fuzzing kami sendiri akan berhenti setelah 16,7 juta pesan (batas
  sesi). Ditemukan agen peninjau.
* **L7.** Versi Rust tertua yang didukung tidak pernah diuji; ada job CI.
* **L8.** Alur rilis berada di folder bernama `. github` (ada spasi) sehingga
  tidak pernah jalan; dihapus. Saat ini tidak ada rilis otomatis.

Terbuka, sudah didokumentasikan:

* **L9.** Record yang ditolak tidak mengunci sesi; aplikasi wajib memutus
  sambungan.
* **L10.** Kalau beberapa thread mengirim, `seal` dan penulisan ke jaringan harus
  dalam satu lock, atau urutan tertukar dan kanal berhenti.
* **L11.** Kehabisan memori menghentikan proses (perilaku umum Rust); batasi
  ukuran pesan yang ditandatangani atau diterima aplikasi.
* **L12.** Panjang dan waktu pengiriman pesan tetap terlihat.
* **L13.** Perlu stack sampai sekitar 400 KiB; thread dengan stack sangat kecil
  akan berhenti. *Uji:* `a_handshake_fits_in_a_one_megabyte_stack`.
* **L14.** Seed identitas yang berasal dari kata sandi mudah ditebak; pakai
  `generate_seed`.

## Pengujian

| Jenis | Hasil |
|---|---|
| Tes unit, integrasi, dan contoh dokumentasi | 11 + 26 + 1 lulus |
| Implementasi pembanding (OpenSSL), dua arah | lulus |
| Uji mutasi (127 perubahan sengaja pada kode) | 93 tertangkap, 34 tidak bisa di-compile, 0 lolos |
| Fuzzing `handshake` | 44.423 input, 0 crash |
| Fuzzing `public_key` | 568.941 input, 0 crash |
| Fuzzing `signature` | 299.285 input, 0 crash, 0 pemalsuan |
| Fuzzing `record` | 6,8 juta + 17,5 juta input, 0 crash, 0 pemalsuan |

Fuzzing `handshake` masih pendek (sekitar 100 detik). Belum diuji: kebocoran
lewat waktu eksekusi (side channel), perangkat 32-bit, dan WebAssembly.

Menjalankan ulang:

    cargo test
    cargo build --example interop
    python interop/interop.py target/debug/examples/interop
    cargo +nightly fuzz run record
    cargo mutants
