# aegis-Zero

Pustaka Rust eksperimental untuk kanal terenkripsi hibrida tahan kuantum.

> **Belum diaudit secara independen. Jangan dipakai untuk melindungi data sungguhan.**

## Susunan keamanan

| Bagian | Yang dipakai |
|---|---|
| Pertukaran kunci | X25519 + ML-KEM-1024 (FIPS 203), kunci sekali pakai di kedua sisi |
| Autentikasi server | Ed25519 + ML-DSA-87 (FIPS 204), keduanya harus sah dan mencakup kunci baru klien |
| Penurunan kunci | HKDF-SHA-512 atas seluruh jabat tangan, dengan konfirmasi kunci |
| Enkripsi pesan | AES-256-GCM di dalam XChaCha20-Poly1305 |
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
    assert_eq!(server.open(&record, b"header")?, b"halo");
    Ok(())
}
```

## Yang dilindungi

- Penyadapan, termasuk "rekam sekarang, buka nanti" dengan komputer kuantum.
- Server palsu (man-in-the-middle), **selama** klien mendapat kunci publik server
  dari jalur tepercaya.
- Pesan yang diubah, diulang, ditukar urutannya, atau dipantulkan balik.
- Jawaban server lama yang direkam lalu diputar ulang.
- Bocornya kunci identitas di kemudian hari tidak membuka rekaman lama.

## Yang tidak dilindungi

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
