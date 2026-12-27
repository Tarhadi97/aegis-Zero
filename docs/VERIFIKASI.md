# Memeriksa bahwa halaman AEGIS Zero asli

Halaman ini yang memegang kunci dan data kamu. Kalau halamannya diganti orang, semua kriptografi di dalamnya sia-sia.
Jadi periksa sebelum dipakai, lalu simpan berkas yang sudah kamu periksa dan pakai salinan itu.

## 1. Ambil berkasnya

Cara paling baik: buka **Releases** di repo ini, unduh `index.html` dan `SHA512SUMS` dari rilis terbaru.
Alternatif: dari situs Pages (`index.html` dan `SHA512SUMS` ada di alamat yang sama).

## 2. Hitung SHA-512 berkas yang kamu unduh

| Perangkat | Perintah |
|---|---|
| Linux | `sha512sum index.html` |
| macOS | `shasum -a 512 index.html` |
| Windows (PowerShell) | `Get-FileHash -Algorithm SHA512 index.html` |
| Android | Termux: `sha512sum index.html` |
| iPhone atau iPad | Aplikasi Pintasan (Shortcuts): aksi **Hash**, pilih SHA512 |

Hasilnya 128 karakter heksadesimal. Harus **sama persis** dengan isi `SHA512SUMS`.

## 3. Bandingkan dengan sumber kedua

Hash yang diunduh dari tempat yang sama dengan berkasnya hanya melindungi dari berkas yang rusak saat diunduh,
bukan dari server yang dibobol. Karena itu ambil hash dari tempat lain juga:

- log build di tab **Actions** (langkah "Uji lalu bangun satu berkas" mencetak `SHA512SUMS`),
- `SHA512SUMS` yang kamu simpan dari perangkat atau jaringan lain,
- catatan rilis.

## 4. Bukti asal (komputer dengan `gh`)

Setiap rilis membawa atestasi yang ditandatangani lewat Sigstore: bukti bahwa berkas itu dibuat oleh workflow `release`
di repo ini dari commit tertentu.

```sh
gh attestation verify index.html --repo PEMILIK/NAMA-REPO
```

Ganti `PEMILIK/NAMA-REPO` dengan nama repo ini di GitHub. Perintah harus berakhir dengan "Verification succeeded".

## 5. Bangun sendiri dan bandingkan

Build-nya deterministik: sumber yang sama menghasilkan byte yang sama.

```sh
git clone https://github.com/PEMILIK/NAMA-REPO
cd NAMA-REPO
git checkout v3.2.0          # ganti dengan tag rilis yang kamu pakai
node build/build.mjs
sha512sum dist/index.html    # harus sama dengan SHA512SUMS rilis
```

## Batas

- Hash dan atestasi membuktikan **berkas ini sama dengan yang dibangun dari kode di repo**. Keduanya tidak membuktikan kodenya bebas bug.
  Baca `THREAT_MODEL.md` untuk apa yang diuji dan apa yang tidak.
- Tanda tangan Sigstore memakai kurva eliptik, jadi **tidak tahan komputer kuantum**. Hash SHA-512 tetap berguna. Atestasi melindungi dari pemalsuan hari ini,
  bukan dari lawan dengan komputer kuantum. Salinan yang sudah kamu periksa dan simpan tidak perlu diperiksa ulang.
- Perangkat yang sudah terinfeksi bisa mengubah berkas setelah kamu memeriksanya. Pakai perangkat bersih, mode pesawat, dan jendela pribadi.
