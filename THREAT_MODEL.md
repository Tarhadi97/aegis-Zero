# Model ancaman AEGIS Zero

## Aset dan tujuan

Menjaga kerahasiaan dan keutuhan data yang dikunci (teks atau berkas), dengan syarat "butuh k dari n shard"
(dan sandi bila dipilih), tanpa mempercayai server mana pun (tidak ada server).

## Penyerang yang dihadapi

| Penyerang | Hasil |
|---|---|
| Memegang data terkunci saja | Tidak bisa membuka: kunci AES 256 bit acak, tidak ada di data |
| Memegang kurang dari k shard | Tidak belajar apa pun tentang kunci (kerahasiaan sempurna Shamir; diperiksa dengan menghitung semua koefisien yang mungkin pada contoh titik) |
| Memegang k shard, data, tanpa sandi | Bisa membuka bila data tidak memakai sandi. Dengan sandi: harus menebak sandi (PBKDF2, 1.000.000 iterasi) |
| Mengubah data atau shard | Terdeteksi: komitmen kunci (HMAC) dan GCM; satu bit berubah menggagalkan pembukaan (diuji semua bit) |
| Komputer kuantum | Algoritma Grover memangkas AES-256 menjadi sekitar 128 bit, yang masih aman. Tidak ada pertukaran kunci asimetris yang bisa dipatahkan algoritma Shor |
| Situs jahat / skrip sisipan | CSP berbasis hash melarang skrip lain; `connect-src 'none'` melarang koneksi keluar; hasil ditampilkan lewat `textContent` |
| Pemegang rahasia TOTP (Pengesah) | Rahasia hanya di memori halaman; tersimpan hanya jika kamu menguncinya lewat wadah di atas. Kode dihitung lokal, tanpa jaringan |
| Server dibobol | Tidak ada server data. Satu-satunya risiko: berkas situs diganti. Lawannya: unduh, cek SHA-512, pakai offline |

## Yang TIDAK dilindungi

1. **Perangkat terinfeksi**: keylogger, perekam layar, ekstensi peramban jahat. Enkripsi tidak menolong.
2. **Shard yang bocor**: k shard di satu tempat = kunci di satu tempat. Pisahkan per orang, tempat, dan media.
3. **Sandi lemah**: penyerang dengan k shard dan data bisa menebak tanpa batas waktu secara offline. PBKDF2 lebih lemah
   daripada Argon2id terhadap GPU (WebCrypto belum punya Argon2). Pakai sandi acak yang dibuat halaman (bawaan 160 bit, pilihan 120 atau 200 bit).
4. **Pemegang shard curang atau keliru**: Shamir polos tidak bisa menunjuk shard yang salah.
5. **Panjang data**: wadah membocorkan ukuran kasar (PADME membatasi kebocoran sampai ~12%).
6. **Pemulihan memori**: JavaScript tidak menjamin penghapusan memori (halaman menolkan salinan yang dikuasainya, tetapi mesin JS bisa membuat salinan lain). Rust memakai `zeroize` sebagai upaya terbaik.
7. **Ketersediaan**: kehilangan lebih dari n-k shard atau sandi berarti data hilang selamanya. Tidak ada pemulihan.
8. **Normalisasi sandi**: NFKC memakai tabel Unicode peramban/Rust yang bisa beda versi untuk karakter yang sangat baru.

9. **Pengesah (TOTP)**: bisa dipancing lewat situs palsu yang meneruskan kode; rahasia TOTP di perangkat yang sama dengan
   sandi membuat satu perangkat terinfeksi mengalahkan dua faktor; jam perangkat yang salah memberi kode salah. Layanan
   pihak ketiga biasanya hanya menerima SHA-1, jadi SHA-512 hanya menolong layanan yang kamu kendalikan sendiri.
   Passkey atau kunci keamanan FIDO2 lebih kuat untuk akun penting.

8. **Jalur pengiriman halaman**: TLS ke GitHub Pages dan akun GitHub memakai kriptografi kurva eliptik/RSA, yang kelak bisa dipatahkan komputer kuantum (algoritma Shor). Itu sebabnya halaman dibangun deterministik dan diberi SHA-512 (`dist/SHA512SUMS`): unduh, cocokkan hash, pakai offline.
9. **Papan ketik dan clipboard**: papan ketik HP bisa mengingat ketikan, clipboard bisa dibaca aplikasi lain atau riwayat clipboard. Halaman tidak bisa mencegahnya.

## Kuantum, komponen demi komponen

| Komponen | Bergantung pada | Terhadap komputer kuantum |
|---|---|---|
| Pemisahan Shamir (GF(256)) | Matematika murni (informasi-teoretis) | Aman tanpa syarat: tidak ada asumsi komputasi untuk dipatahkan |
| AES-256-GCM | Kunci acak 256 bit | Grover: sekitar 128 bit usaha. Masih aman |
| SHA-512, HMAC, HKDF | Keluaran 512 bit | Mencari kebalikan: sekitar 256 bit. Tabrakan: jauh di atas 128 bit. Aman |
| Sandi (PBKDF2-SHA512) | Entropi sandi | Grover kira-kira membelah entropi: sandi acak 160 bit menjadi sekitar 80 bit langkah kuantum, tiap langkah sebuah PBKDF2 1.000.000 iterasi, tidak praktis. Sandi buatan manusia (30 sampai 40 bit) lemah dengan atau tanpa komputer kuantum |
| TOTP (HMAC) | Rahasia bersama | HMAC tidak bergantung pada tabrakan hash, jadi SHA-1 pun belum terpatahkan di sini |
| Pengiriman halaman (TLS, akun) | Kurva eliptik / RSA | **Tidak tahan kuantum** (Shor). Mitigasi: cek SHA-512, pakai offline |

Rancangan ini sengaja tidak memakai kriptografi kunci publik sama sekali, jadi tidak ada bagian yang perlu diganti dengan algoritma
pasca-kuantum (ML-KEM, ML-DSA). "Lebih kuat dari komputer kuantum" dalam arti terukur: tidak ada komponen di atas yang diketahui
runtuh oleh komputer kuantum; satu-satunya jalur yang runtuh (pengiriman halaman) ditutup dengan verifikasi hash. Itu bukan jaminan
terhadap serangan yang belum diketahui.

## Isolasi (pembatasan ruang gerak kode)

Halaman web:
- CSP: `default-src 'none'`; skrip dan gaya hanya dengan hash SHA-512; `connect-src`, `frame-src`, `worker-src`, `object-src`,
  `form-action`, `base-uri` semuanya `'none'`; `require-trusted-types-for 'script'` dan `trusted-types 'none'` (setiap sisipan
  HTML/skrip dinamis diblokir peramban; diuji).
- Anti-bingkai: halaman mengosongkan diri bila dibuka di dalam bingkai situs lain (`<meta>` CSP tidak bisa `frame-ancestors`).
- Pembersihan otomatis: hasil buka 5 menit; semua isian, hasil, dan akun pengesah 15 menit tanpa aktivitas; sandi dikosongkan setelah berhasil membuka.
- Catatan online: halaman mengingatkan memakai mode pesawat untuk rahasia penting.
- Nama berkas dari data tak tepercaya disaring (pemisah jalur, karakter kontrol, bidi, nama khusus Windows).

CLI Rust: berkas rahasia dibuat dengan izin 0600, tidak menimpa dan tidak mengikuti symlink (kecuali `--force`), batas ukuran baca, sandi hanya
dari berkas (bukan argumen proses), salinan rahasia dihapus dengan `zeroize`, `#![forbid(unsafe_code)]`.

Pembangunan dan CI: satu berkas HTML deterministik dengan hash; aksi GitHub dikunci pada SHA commit; izin workflow minimal (`contents: read`
di tingkat workflow, izin tulis hanya di job yang memerlukannya); tidak menyimpan kredensial; tidak ada rahasia di CI;
`cargo audit` dengan versi terkunci; versi Rust di `ci` dikunci (lint tidak berubah sendiri); folder kerja uji acak dan sekali pakai;
Dependabot menunda versi baru 7 hari; workflow diperiksa dengan `zizmor`.

Rilis: tag `v*` memicu build ulang, pemeriksaan versi, dan **atestasi asal build** (Sigstore) untuk `index.html`.
Ini mengikat berkas ke commit dan workflow tertentu, jadi pemalsuan di sisi server atau unduhan terdeteksi.
Batasnya: tanda tangan Sigstore memakai kurva eliptik (**tidak tahan kuantum**), dan atestasi tidak membuktikan kode bebas bug.
Workflow rilis ini belum pernah dijalankan di server GitHub saat ditulis.

Operasional (di luar kode): pakai perangkat atau profil peramban khusus, mode pesawat, dan jangan menyimpan semua shard di satu tempat.

## Hasil audit ketat (2026-12-27)

Alat: clippy dengan lint ketat (pedantic, cast, panic, indexing), `cargo audit` (31 dependensi, 0 kerentanan), ESLint dengan plugin keamanan,
pembacaan baris demi baris seluruh Rust dan JavaScript, 31 uji mutasi, uji silang tiga bahasa. Dua peninjau otomatis independen
terputus oleh batas pemakaian sebelum melapor, jadi tidak ada tinjauan pihak ketiga; ini bukan audit pihak luar.

Ditemukan dan diperbaiki:
1. CLI menulis hasil rahasia dengan izin umum, menimpa berkas yang ada, dan mengikuti symlink.
2. CLI membaca berkas tanpa batas ukuran (kehabisan memori).
3. Salinan rahasia tidak dihapus: sandi ternormalisasi, plaintext, koefisien Shamir (penghapusan biasa bisa dibuang kompiler), kunci AES (kini fitur `zeroize`); di JavaScript, bahan kunci kini dinolkan.
4. Daftar pengesah yang rusak lolos validasi dengan algoritma bernama `constructor`/`__proto__` atau berupa larik.
5. Nama berkas unduhan bisa memuat karakter penyamar arah teks (bidi), titik/spasi ujung, atau nama khusus Windows.
6. Sandi dan hasil bisa tertinggal di layar tanpa batas waktu.
7. Pembaca base64 JavaScript memakai memori sangat boros untuk data besar; kini sekali jalan tanpa larik antara.
8. CSP belum melarang pekerja latar, bingkai, dan sisipan HTML dinamis.
9. Penggantian templat build bisa memindai ulang isi yang disisipkan; kini satu putaran dengan penjaga.
10. `cargo-audit` di workflow tidak dikunci versinya.
11. `hotp`/`totp` di pustaka Rust bisa panik bila dipanggil dengan digit/periode di luar batas.

## Soal masa depan ("10.000 tahun", pembaruan otomatis)

Tidak ada yang bisa menjamin keamanan 10.000 tahun: kriptografi hanya bisa diuji terhadap serangan yang sudah diketahui.
Yang bisa dilakukan, dan dilakukan di sini:

- **Format berversi** (`spec/FORMAT.md` bagian 8). Semua algoritma ditentukan byte versi. Data lama dibuka lalu dikunci ulang
  ke versi baru; pembuka lama dipertahankan selama perlu. Ini kelincahan kriptografi, bukan kode yang mengubah dirinya sendiri
  (kode kripto yang menulis ulang dirinya tidak bisa diuji dan menambah risiko).
- **Pemeriksaan berkala otomatis** di CI: Dependabot untuk dependensi dan aksi GitHub (dengan SHA terkunci), audit kerentanan
  tiap 6 jam, seluruh uji silang tiap perubahan. Yang otomatis adalah *peringatan dan uji*; keputusan mengganti algoritma tetap
  keputusan manusia setelah uji.
- **Data lama tidak mengenkripsi ulang dirinya**: itu butuh kunci. Berkas yang sudah disalin penyerang tetap seperti saat disalin.
- Shamir sendiri aman secara informasi-teoretis (tidak bergantung pada kekuatan hitung). Lapisan AES-256-GCM bergantung pada
  asumsi komputasi; terhadap komputer kuantum AES-256 turun ke sekitar 128 bit, SHA-512 ke sekitar 256 bit (algoritma Grover).

## Keputusan desain

- **Tanpa server**: permukaan serangan terkecil adalah yang tidak ada.
- **Primitif standar** (WebCrypto, RustCrypto), bukan buatan sendiri. Yang buatan sendiri hanya GF(256)/Shamir dan format,
  dan itu yang diuji silang paling keras.
- **Komitmen kunci**: GCM tidak mengikat ciphertext ke satu kunci; HMAC atas header menutup celah itu.
- **Satu kesalahan untuk "sandi salah" dan "shard salah"**: tidak memberi petunjuk kepada penyerang.
- **Kunci baru tiap wadah**: tidak ada pemakaian ulang nonce.
- **Hash-pinned build**: satu berkas, SHA-512 diterbitkan, build deterministik.

## Belum dilakukan

- Audit independen. Fuzzing berkelanjutan (hanya fuzz bawaan tes). Pemeriksaan formal.
- Verifikasi shard (Feldman/Pedersen VSS) agar pemegang curang bisa ditunjuk.
- Argon2id lewat WASM bila ada pustaka yang bisa dikunci hash-nya dan diaudit.
