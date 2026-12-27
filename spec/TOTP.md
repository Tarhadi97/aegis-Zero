# AEGIS Zero: spesifikasi Pengesah (TOTP)

Dua implementasi, JavaScript (`vault/totp.js`) dan Rust (`engine/src/totp.rs`), harus memberi hasil
**identik** untuk setiap masukan di bawah ini. Dasarnya RFC 4226 (HOTP) dan RFC 6238 (TOTP).
Haskell tidak ikut karena pustaka dasarnya tidak punya HMAC; Haskell tetap memeriksa Shamir.

## 1. Kode

```
hotp(secret, algo, counter, digits):
  m   = HMAC-algo(secret, counter sebagai 8 byte big-endian)
  off = m[len(m)-1] & 15
  bin = ((m[off] & 0x7f) << 24) | (m[off+1] << 16) | (m[off+2] << 8) | m[off+3]
  kode = (bin mod 10^digits), diisi nol di kiri sampai digits karakter

totp(secret, algo, period, digits, unix) = hotp(secret, algo, floor(unix / period), digits)
```

- `algo` salah satu dari `SHA1`, `SHA256`, `SHA512` (HMAC memakai hash itu).
- `digits` 6, 7 atau 8. `period` 10..300 detik. Rahasia 10..128 byte.
- Waktu = detik Unix dari jam perangkat. Tidak ada koreksi jam; jam yang salah memberi kode yang salah.

## 2. Base32 (masukan pengguna, longgar)

Alfabet RFC 4648: `A-Z2-7`. Sebelum dibaca:

1. Buang spasi, tab, CR, LF dan `-` di mana pun.
2. Buang semua `=` di ujung.
3. Huruf kecil ASCII `a-z` dijadikan besar. Huruf non-ASCII **tidak** diubah (jadi `ſ` dan `ı` ditolak).
4. Kosong, atau panjang mod 8 sama dengan 1, 3 atau 6, ditolak. Karakter di luar alfabet ditolak.

## 3. URI `otpauth://`

Berlaku hanya untuk bentuk `otpauth://totp/LABEL?PARAMETER`:

- Awalan `otpauth://` harus persis (huruf kecil). Bagian setelah `#` dibuang.
- Jenis (sebelum `/` pertama) harus persis `totp`; `hotp` ditolak.
- Label dan parameter didekode persen secara ketat: `%` harus diikuti dua heksadesimal, hasilnya harus UTF-8 sah (tanpa surrogate, tanpa bentuk terlalu panjang). `+` tetap `+`.
- Parameter dipisah `&`, parameter kosong dilewati, nama dan nilai dipisah di `=` pertama. Nama peka huruf. Jika ada nama ganda, **yang pertama** dipakai. Parameter tak dikenal diabaikan.
- `secret` wajib, dibaca sebagai base32 (bagian 2), panjang 10..128 byte.
- `algorithm`: bawaan `SHA1`; nilai dibandingkan tanpa peka huruf (hanya ASCII); selain tiga di atas ditolak.
- `digits`: bawaan 6; hanya teks `6`, `7`, `8` (kosong ditolak).
- `period`: bawaan 30; harus 1 sampai 4 angka ASCII (`0030` boleh, `+30` tidak), nilainya 10..300.
- `issuer`: bawaan kosong. Label dipertahankan apa adanya (termasuk awalan `Penerbit:`).

Ringkasan kanonik untuk uji silang: `ok:LABELHEX:ISSUERHEX:ALGO:DIGITS:PERIOD:SECRETHEX`
(`LABELHEX`/`ISSUERHEX` adalah UTF-8 dalam heksadesimal, `-` jika kosong) atau `err`.

## 4. Daftar akun tersimpan

Teks JSON ini dikunci lewat wadah AEGIS biasa (`spec/FORMAT.md`), jadi mendapat enkripsi dan shard yang sama:

```json
{"aegis":"totp-list","v":1,"accounts":[{"label":"…","issuer":"…","algo":"SHA512","digits":8,"period":30,"secret":"BASE32"}]}
```

Maksimal 200 akun. Bentuk lain bukan daftar (halaman tidak menawarkan memuatnya); daftar yang rusak ditolak.

## 5. Pengujian

- Vektor resmi RFC 4226 (10 kode) dan RFC 6238 (6 waktu × SHA-1/256/512) di Rust, JavaScript dan peramban.
- Pembanding ketiga di tes peramban: `hmac` dan `hashlib` Python.
- `tools/run-all.sh` langkah 7: 400 baris acak dari tiap arah (Rust memeriksa JS dan sebaliknya), 33 + 27 kasus URI termasuk jebakan Unicode.
- Uji mutasi (`tools/mutation.sh`): offset pemotongan, alfabet base32, modulus, langkah waktu, huruf besar Unicode, panjang period.

## 6. Batas

- SHA-512 meningkatkan kekuatan hash, tetapi kekuatan TOTP praktis dibatasi oleh panjang kode (6 sampai 8 digit) dan jendela waktu, bukan oleh hash.
- Layanan pihak ketiga memilih algoritmanya sendiri; hampir semuanya hanya menerima SHA-1, 6 digit, 30 detik. SHA-512 berguna untuk layanan yang kamu bangun sendiri.
- Aplikasi pengesah populer historis mengabaikan parameter `algorithm`, jadi akun SHA-512 mungkin tidak cocok di sana.
- TOTP bisa dipancing (situs palsu meminta kode lalu meneruskannya). Passkey atau kunci keamanan perangkat keras (FIDO2) tahan terhadap itu.
- Kode dan sandi di perangkat yang sama berarti satu perangkat terinfeksi mengalahkan keduanya.
