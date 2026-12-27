# AEGIS Zero: spesifikasi format (versi 2, semua hash SHA-512)

Dokumen ini adalah sumber kebenaran. Tiga implementasi (Rust di `engine/`,
JavaScript di `vault/aegis.js`, Haskell di `check/`) harus menghasilkan keluaran
yang **identik byte demi byte** dari masukan dan pita acak yang sama.

Kata MUST, MUST NOT, dan MAY dipakai seperti di RFC 2119.

## 1. Primitif

| Fungsi | Standar |
|---|---|
| AES-256-GCM, tag 128 bit | NIST SP 800-38D |
| HKDF-SHA512 | RFC 5869 |
| HMAC-SHA512 | RFC 2104, FIPS 198-1 |
| PBKDF2-HMAC-SHA512 | RFC 8018 |
| CRC-32 (ISO-HDLC, polinomial 0xEDB88320) | hanya deteksi salah ketik shard, bukan keamanan (untuk salah ketik, CRC menjamin tertangkapnya semua galat beruntun <= 32 bit; hash terpotong tidak) |
| GF(256), polinomial 0x11b | FIPS 197 |
| NFKC | Unicode, untuk sandi |

Semua bilangan multi-byte big-endian. "hex" selalu huruf kecil saat menulis;
saat membaca, huruf besar dan kecil sama-sama diterima.

## 2. Pita acak

Semua keacakan diambil dari satu aliran byte ("pita") dengan urutan **tetap**.
Implementasi produksi mengisi pita dari CSPRNG sistem; vektor uji memakai pita
yang ditetapkan. Urutan pengambilan pada `lock`:

1. `S`: 32 byte (rahasia yang dibagi).
2. Koefisien: untuk `b` dari 0 sampai 31, untuk `d` dari 1 sampai k-1: satu byte.
   Total `32*(k-1)` byte, indeks `b*(k-1) + (d-1)`.
3. `id`: 8 byte.
4. `salt`: 16 byte.
5. `nonce`: 12 byte.

Pita yang habis atau tersisa adalah kesalahan pemanggil, bukan format.

## 3. Pemisahan rahasia (Shamir)

Polinomial per byte: `f_b(x) = S[b] + c1*x + ... + c_{k-1}*x^{k-1}` di GF(256).
Shard ke-`x` (x = 1..n) memegang `y[b] = f_b(x)`. Syarat: `2 <= k <= n <= 255`.
Penggabungan: interpolasi Lagrange di x = 0 memakai tepat `k` shard pertama
yang diberikan.

## 4. Format shard (teks)

```
AEGIS3S:<k>:<x>:<id hex 16>:<data hex 64>:<crc hex 8>
```

`k` dan `x` desimal tanpa nol di depan (`k` 2..255, `x` 1..255). `crc` adalah
CRC-32 atas 42 byte: `k, x, id (8 byte), data (32 byte)`. Spasi di tepi
(hanya spasi ASCII, tab, CR, LF) diabaikan. Selain itu bentuknya harus persis; kesalahan apa pun adalah `SHARD`.

## 5. Muatan (payload) sebelum dienkripsi

```
0      1   jenis: 0 = teks, 1 = berkas
1      2   panjang nama (u16), 0..255; jenis 0 MUST 0
3      nl  nama (UTF-8 valid). Hanya label tampilan: MUST NOT dipakai sebagai jalur berkas.
3+nl   4   panjang isi (u32)
7+nl   cl  isi (jenis 0: UTF-8 valid)
...        nol sampai panjang total = padLen(7 + nl + cl)
```

`padLen(L)`: jika `L <= 64` maka 64. Jika tidak: `E = floor(log2 L)`,
`S = floor(log2 E) + 1`, `m = 2^(E-S) - 1`, hasil `(L + m) & ~m` (PADME,
Nikitin dkk., 2019). Tujuannya menyembunyikan panjang asli dengan tambahan
paling banyak sekitar 12%. Pengurai MUST menolak panjang total yang bukan
`padLen`, byte pengisi yang bukan nol, dan isi di luar batas.
Batas: `7 + nl + cl <= 2^26` (64 MiB).

## 6. Wadah (container)

```
0   4  "AEG3"
4   1  versi format = 2
5   1  flags: bit0 = memakai sandi; bit lain MUST 0
6   1  k
7   1  n
8   4  iters (PBKDF2); MUST 0 jika bit0 = 0; jika bit0 = 1, 1..10_000_000
12  8  id
20 16  salt
36 12  nonce
48 64  commit
112 .. ciphertext || tag(16); panjang >= 80 dan <= 2^27 + 16 (wadah utuh >= 192 byte)
```
`H` = byte 0..47 (header). Turunan kunci:

```
P    = PBKDF2-HMAC-SHA512(utf8(NFKC(sandi)), salt, iters, 64 byte)   (hanya jika bit0 = 1)
ikm  = S            (bit0 = 0)
ikm  = S || P       (bit0 = 1; 96 byte; sandi MUST tidak kosong)
ek   = HKDF-SHA512(ikm, salt = salt, info = "AEGIS3v2/enc"    || H, 32 byte)
ck   = HKDF-SHA512(ikm, salt = salt, info = "AEGIS3v2/commit" || H, 64 byte)
commit = HMAC-SHA512(ck, H)                                    (64 byte)
ciphertext||tag = AES-256-GCM(ek, nonce, AAD = H, muatan berpad)
```

Komitmen kunci: GCM saja tidak mengikat ciphertext ke satu kunci. `commit`
mengikatnya: pembuka MUST memeriksa `commit` (banding waktu-konstan) **sebelum**
mendekripsi. Header dimasukkan ke `info` dan AAD, jadi mengubah satu bit header
membuat semuanya gagal.

Bentuk teks/berkas: `AEGIS3:` + base64url tanpa padding (RFC 4648 §5) atas
byte wadah. Spasi ASCII, tab, CR dan LF dibuang sebelum diurai (bukan spasi Unicode lain). Pengurai MUST menolak
karakter lain dan bit sisa yang tidak nol (hanya bentuk kanonik diterima).
Berkas `.aegis` berisi bentuk teks ini.

## 7. Urutan pemeriksaan `unlock` (menentukan kode galat)

1. Urai wadah: `FORMAT` (magic, versi, flags, k/n, iters, panjang), `PARAMS`
   tidak dipakai di tahap ini.
2. Urai semua shard: `SHARD`.
3. Semua shard MUST punya `k` dan `id` sama dengan header: `MISMATCH`.
4. `x` MUST berbeda-beda: `DUP`.
5. Jumlah shard >= k: `FEW`.
6. Sandi: bit0 = 1 dan sandi kosong: `PASS`. Bit0 = 0 dan sandi diberikan: `PARAMS`.
7. Gabungkan `k` shard pertama, turunkan kunci, periksa `commit`: `AUTH`.
8. Dekripsi GCM: `AUTH`.
9. Urai muatan: `FORMAT`.

Parameter `lock` yang salah (k, n, iters, ukuran): `PARAMS` atau `LIMIT`.
Semua kegagalan 7 dan 8 memakai kode dan pesan yang sama (`AUTH`), supaya
penyerang tidak bisa membedakan "sandi salah" dari "shard salah".

## 8. Versi dan migrasi (kelincahan kriptografi)

Byte versi di header menentukan **seluruh paket algoritma**. Mengganti algoritma apa pun berarti versi baru.
Aturan: pembuka versi lama tetap dipertahankan selama dibutuhkan, `lock` hanya menulis versi terbaru, dan data lama
dimigrasi dengan membuka lalu mengunci ulang (di CLI: `aegis unlock` lalu `aegis lock`). Versi 1 (SHA-256) adalah
rancangan yang tidak pernah dirilis; pengurai versi 2 menolaknya dengan `FORMAT`.
Pengesah TOTP punya spesifikasi sendiri: `spec/TOTP.md`; daftar akunnya disimpan sebagai teks di dalam wadah ini.

## 9. Hal yang sengaja TIDAK dijanjikan

- Shamir tidak bisa memeriksa kejujuran pemegang shard. Satu shard salah membuat
  hasil gagal (`AUTH`), tanpa petunjuk siapa yang salah.
- Panjang wadah membocorkan ukuran muatan secara kasar (PADME membatasinya).
- Tanpa sandi, keamanan seluruhnya ada pada kerahasiaan `k` shard.
- Dengan sandi, kekuatan sandi menentukan; PBKDF2 tidak sekuat Argon2id
  terhadap GPU, karena WebCrypto belum menyediakan Argon2.
- Penghapusan memori (zeroize) hanya upaya terbaik di JavaScript.

## 10. Berkas vektor (untuk implementasi lain)

`spec/kat.txt` berisi jawaban baku. Satu baris per vektor, kolom dipisah satu spasi, `-` berarti kosong:

```
k n iters pass_hex kind name_hex content_hex tape_hex container shard_1 ... shard_n
```

`kind` adalah `t` (teks) atau `f` (berkas); `pass_hex` dan `name_hex` berupa UTF-8 dalam hex; `iters` 0 jika tanpa
sandi; `tape_hex` panjangnya tepat `32 + 32*(k-1) + 36` byte. Implementasi yang benar, diberi `k n iters pass kind name content tape`,
menghasilkan `container` (bentuk teks) dan semua `shard` yang **identik karakter demi karakter**.
