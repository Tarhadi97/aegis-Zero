# Keamanan

## Melapor kerentanan

Jangan buka isu publik. Pakai **Security → Report a vulnerability** di repo ini (pelaporan privat GitHub).
Sertakan langkah menirukan dan versi (lihat kaki halaman situs: `AEGIS Zero x.y.z · kode: ...`).

## Cakupan

Dalam cakupan: kesalahan kriptografi pada format wadah/shard, perbedaan perilaku antar implementasi,
kebocoran data lewat halaman (jaringan, penyimpanan, log), pelanggaran CSP, XSS, dan dependensi rentan.

Di luar cakupan: perangkat yang sudah terinfeksi, rekayasa sosial terhadap pemegang shard, sandi lemah
yang dipilih pengguna.

## Jaminan dan batas

Lihat `THREAT_MODEL.md`. Tidak ada jaminan "tidak bisa diretas".

## Memeriksa rilis

Hash SHA-512 dan atestasi asal build: lihat `docs/VERIFIKASI.md`. Hanya pakai berkas dari **Releases** yang lolos pemeriksaan itu.

## Pengaturan repo yang disarankan (di GitHub)

- Akun: 2FA dengan passkey atau kunci keamanan, bukan SMS.
- Settings → Code security: nyalakan Dependabot alerts, Dependabot security updates, Secret scanning dan Push protection, Private vulnerability reporting.
- Settings → Rules → Rulesets (atau Branches): lindungi `main`: blokir force-push dan penghapusan; wajibkan status check `semua` (dari workflow ci) lulus; wajibkan riwayat linear.
- Settings → Actions → General: Workflow permissions = Read repository contents; matikan "Allow GitHub Actions to create and approve pull requests"; Fork pull request workflows: wajibkan persetujuan untuk semua kontributor luar.
- Settings → Code security → Code scanning → Set up → **Default** (CodeQL untuk JavaScript dan Rust, tanpa berkas workflow tambahan).
- Settings → Pages: Source = GitHub Actions, centang Enforce HTTPS.
- Jangan menaruh rahasia, shard, atau sandi di repo, isu, atau komentar.
