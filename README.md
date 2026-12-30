# aegis-Zero

Pustaka Rust eksperimental untuk riset kanal terenkripsi hibrida dengan komponen kriptografi klasik dan post-quantum.

> **Status keamanan:** belum diaudit secara independen dan belum disertifikasi. Jangan gunakan untuk data produksi, rahasia, teregulasi, atau keselamatan-kritis. Implementasi ML-KEM/ML-DSA yang dipakai juga belum dinyatakan telah diaudit independen oleh pengembang pustakanya.

## Susunan keamanan

Protokol wire versi 4 menggunakan satu konstruksi AEAD AES-256-GCM, bukan
mengenkripsi dua kali dengan cipher berbeda. Setiap arah memakai kunci terpisah;
nonce GCM dibentuk dari prefiks tetap dan penghitung 64-bit yang tidak berulang.
Tag autentikasi berukuran 16 byte. Konfirmasi kunci server berupa HMAC-SHA-512
atas transcript, bukan pengiriman material kunci konfirmasi secara langsung.
Batas penggunaan tiap arah adalah 1 GiB plaintext plus AAD atau 2^20 record,
lebih dahulu tercapai yang mana pun; AAD per record dibatasi 64 KiB. Setelah
batas tercapai, aplikasi harus membuat handshake baru.
Konteks handshake dibatasi maksimal 1024 byte.

| Bagian | Yang dipakai |
|---|---|
| Pertukaran kunci | X25519 + ML-KEM-1024, parameter set yang ditujukan mengikuti FIPS 203 |
| Autentikasi server | Ed25519 + ML-DSA-87, keduanya harus sah dan mencakup kunci baru klien |
| Penurunan kunci | HKDF-SHA-512 atas transcript, konfirmasi HMAC-SHA-512 |
| Enkripsi pesan | AES-256-GCM dengan nonce urut 96-bit dan satu tag autentikasi |
| Kunci | terpisah untuk tiap arah, dengan nomor urut sebagai nonce |

## Cara pakai

```rust
use aegis_zero::{server_handshake, ClientHandshake, IdentitySecretKey};

fn main() -> Result<(), aegis_zero::AegisError> {
    // Sekali saja: server membuat seed dan menyimpannya dengan aman.
    let seed = IdentitySecretKey::generate_seed()?;
    let identity = IdentitySecretKey::from_seed(&seed);
    // Klien harus memperoleh kunci publik ini lewat jalur tepercaya.
    let server_public = identity.public_key();

    // Setiap sambungan:
    // 1. Klien mengirim client_hello.
    let (pending, client_hello) = ClientHandshake::start()?;
    // 2. Server menjawab dengan server_hello.
    let (mut server, server_hello) = server_handshake(&identity, &client_hello, b"aplikasi-v1")?;
    // 3. Klien memeriksa server.
    let mut client = pending.finish(&server_public, &server_hello, b"aplikasi-v1")?;

    let record = client.seal(b"halo", b"header")?;
    assert_eq!(server.open(&record, b"header")?.as_slice(), b"halo");
    Ok(())
}
```

## Sasaran desain (belum dibuktikan melalui audit independen)

- Penyadapan, termasuk "rekam sekarang, buka nanti" dengan komputer kuantum.
- Server palsu (man-in-the-middle), **selama** klien mendapat kunci publik server
  dari jalur tepercaya.
- Pesan yang diubah, diulang, ditukar urutannya, atau dipantulkan balik.
- Jawaban server lama yang direkam lalu diputar ulang.
- Bocornya kunci identitas di kemudian hari tidak membuka rekaman lama.

## Batasan dan risiko yang diketahui

- Klien tidak diautentikasi. Kalau membuat login sendiri, ikat ke sambungannya:
  tanda tangani `Session::channel_binding()`.
- Perangkat yang sudah disusupi.
- Ukuran dan waktu pengiriman pesan tetap terlihat.
- Pemblokiran atau banjir permintaan (DoS). Batasi laju `server_handshake`.
- Penyerang yang membuang pesan-pesan terakhir tidak terdeteksi; kirim penanda
  "selesai" dari aplikasi.
- Penyimpanan seed kunci identitas adalah tanggung jawab aplikasi.

Pesan harus tiba utuh dan berurutan (misalnya lewat TCP).

## Menjalankan tes

    cargo test


## Audit dan sertifikasi

AEGIS Zero belum memperoleh validasi NIST CAVP, sertifikat CMVP/FIPS 140-3,
sertifikat Common Criteria, atau persetujuan pemerintah. Menggunakan algoritma
yang ditetapkan NIST tidak otomatis memvalidasi implementasi atau modul ini.
Tidak ada klaim bahwa keseluruhan kanal telah terbukti tahan terhadap semua
serangan kuantum atau klasik.

Baca:
- [Threat Model](docs/THREAT_MODEL.md)
- [Certification Evidence Plan](docs/CERTIFICATION_EVIDENCE_PLAN.md)

Pengujian CI, test vector, dan audit pihak ketiga merupakan bukti yang berbeda.
Sertifikat hanya boleh diklaim setelah otoritas skema terkait menerbitkan hasil
yang dapat diverifikasi untuk versi dan konfigurasi produk yang tepat.


Spesifikasi wire protocol dan format pesan: [Protocol v4](docs/PROTOCOL_V4.md).
