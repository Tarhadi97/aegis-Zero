# Laporan audit aegis-Zero

> Modul `vault` dan `ledger` ditambahkan setelah audit ini dan **belum diaudit**.
> Lihat [VAULT.md](VAULT.md).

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
| Medium | 10 | 6 | 4 |
| Low | 16 | 10 | 6 |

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

**M6. Proses atau mesin yang digandakan memakai nonce yang sama.**
*Sebagian diperbaiki.* `fork` sekarang ditolak, termasuk untuk jabat tangan yang
belum selesai. Salinan atau snapshot mesin virtual tetap tidak bisa dideteksi.
*Uji:* `a_forked_child_cannot_use_the_handshake_or_the_session` (`fork` sungguhan).

**M7. Kunci identitas tidak bisa dicabut.** *Terbuka.*
Kalau kunci server bocor, klien tetap percaya sampai aplikasinya diganti
kuncinya. Rekaman lama tetap aman karena kunci sesi bersifat sementara.

**M8. Cabang `main` tidak dilindungi.** *Terbuka.*
Siapa pun atau alat apa pun yang punya akses tulis bisa langsung mengubahnya,
dan sudah ada beberapa PR dengan rancangan yang saling bertentangan.
*Saran:* pasang ruleset (larang force push, wajib CI hijau).

**M9. Gangguan perangkat keras saat menandatangani bisa membocorkan kunci.**
Tanda tangan Ed25519 bersifat deterministik; hasil yang salah hitung dan terlanjur
dikirim bisa dipakai untuk menghitung kunci rahasia.
*Diperbaiki:* setiap tanda tangan diverifikasi sebelum dikeluarkan (jabat tangan
server jadi sekitar 0,15 ms lebih lambat).
*Uji:* `a_wrong_signature_is_never_released`.

**M10. Satu bit terbalik pada penghitung membuat nonce terpakai ulang.**
Kedua lapis enkripsi akan bocor untuk dua pesan itu.
*Diperbaiki:* penghitung disimpan dua kali (asli dan terbalik) lalu dibandingkan.
*Uji:* `a_flipped_bit_in_a_counter_cannot_repeat_a_nonce` dan model formal.

## Low

Diperbaiki:

* **L1.** Program berhenti mendadak (panic) kalau keacakan sistem operasi gagal
  saat jabat tangan; sekarang berupa galat.
  *Uji:* `losing_randomness_is_an_error_not_a_panic`.
* **L2.** Tidak ada batas jumlah byte per sesi; sekarang 256 GiB per arah.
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

* **L15.** Penerima tidak memaksa lawan bicara mematuhi batas byte dan nomor
  terakhir yang disediakan untuk penutup. Pertama diusulkan di PR #18 dan #19
  (alat lain). *Uji:* `a_peer_is_held_to_the_limits_too`.
* **L16.** Ukuran `aad` tidak dibatasi; sekarang paling besar 64 KiB (diusulkan
  juga di PR #15, #18, #19). *Uji:* sama dengan L15.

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

## Batas yang tidak bisa ditutup dengan kode ini

Tidak ada perangkat lunak yang bisa dinyatakan "tanpa celah". Yang tetap terbuka:

* gangguan fisik (laser, Rowhammer) yang melompati satu pemeriksaan atau mengubah
  kunci di memori;
* kebocoran lewat waktu eksekusi atau mikroarsitektur (Spectre), belum diukur;
* kompiler, sistem operasi, atau pustaka yang sudah disusupi;
* snapshot mesin virtual;
* kesalahan rancangan yang belum terlihat tanpa tinjauan ahli manusia.

## Pengujian

| Jenis | Hasil |
|---|---|
| Tes unit, integrasi, dan contoh dokumentasi | 14 + 26 + 1 lulus |
| Tes kekacauan: jaringan jahat, 100 jalur × 300 langkah | lulus |
| Tes `fork` sungguhan (Unix) | lulus |
| Model formal TLA+ lapisan record (`formal/`) | 1.722 keadaan, semua sifat terpenuhi |
| Implementasi pembanding (OpenSSL), dua arah | lulus |
| Uji mutasi (155 perubahan sengaja pada kode) | 120 tertangkap, 34 tidak bisa di-compile, 1 tidak berlaku (kode khusus WebAssembly) |
| Fuzzing `handshake` | 44.423 input, 0 crash |
| Fuzzing `public_key` | 568.941 input, 0 crash |
| Fuzzing `signature` | 299.285 input, 0 crash, 0 pemalsuan |
| Fuzzing `record` | 6,8 juta + 17,5 juta input, 0 crash, 0 pemalsuan |

Fuzzing `handshake` masih pendek (sekitar 100 detik). Belum diuji: kebocoran
lewat waktu eksekusi (side channel), perangkat 32-bit, dan WebAssembly.

Model formal hanya membuktikan sifat rancangan lapisan record dengan
kriptografi yang dianggap sempurna. Ia bukan pembuktian kode Rust-nya.

Menjalankan ulang:

    cargo test
    cargo build --example interop
    python interop/interop.py target/debug/examples/interop
    cargo +nightly fuzz run record
    cargo mutants
    cd formal && java -cp tla2tools.jar tlc2.TLC -config Guarded.cfg RecordLayer.tla


## حالة المعالجة بعد مراجعة 1 يناير 2027

تمت مراجعة البنود مقابل واجهة v5 الحالية. هذا القسم يميز بين عيب داخل
المكتبة، ومتطلب تكامل على التطبيق، ومهمة إعداد للمستودع، ومخاطر لا يمكن
إغلاقها دون جهة مستقلة.

| البند | التصنيف العملي | الإجراء |
|---|---|---|
| M5 — إغراق المصافحة | مسؤولية طبقة الخادم/التطبيق | لا توجد واجهة خادم شبكي داخل هذه المكتبة تملك إدارة الاتصالات. يجب على التطبيق فرض حد للمعدل والتزامن، ومهلة قبل/أثناء المصافحة، وحد أقصى للطوابير. لا يُعلن البند مغلقًا حتى يقدم التطبيق اختبارات تحميل/إغراق. |
| M6 — استنساخ العملية/الآلة | خطر متبقٍ | فحص PID يرفض fork، لكنه لا يكشف استعادة VM snapshot أو استنساخ الآلة. لا يمكن إصلاح هذا بالكامل من داخل المكتبة؛ يمنع تشغيل جلسات حية داخل صور قابلة للاستنساخ. |
| M7 — إبطال مفاتيح الهوية | إدارة هوية خارج البروتوكول | المكتبة لا تملك مصدر ثقة أو سجل إبطال موزعًا. على التطبيق نشر مفاتيح موثوقة بإصدارات، وإبطال/تدوير المفاتيح عبر قناة موثوقة، ورفض المفاتيح الملغاة. |
| M8 — حماية main | إعداد مستودع GitHub | يتطلب صلاحية إدارة Rulesets/Branch protection. المطلوب منع force-push والحذف، واشتراط PR ومراجعة ونجاح CI. لا يمكن اعتباره إصلاحًا في Rust. |
| H3 — مراجعة تشفير مستقلة | تحقق خارجي | لا يُغلق بزيادة الاختبارات أو بمراجعة AI. يلزم تقرير مكتوب من مختصين مستقلين في تصميم البروتوكولات والتشفير والتنفيذ. |
| L9–L14 | شروط تشغيل/تكامل موثقة | ليست كلها عيوبًا في المكتبة. تبقى تعليمات إلزامية للتطبيق: إسقاط الاتصال بعد خطأ السجل، تسلسل الإرسال تحت قفل واحد، حدود موارد التطبيق، مراعاة تسريب أحجام/توقيت الرسائل، حجم stack، وتوليد seed عشوائيًا. |

### تصحيح ميزانية البايتات

يجب أن تشمل ميزانية كل اتجاه plaintext وAAD لكل سجل، بما في ذلك سجل الإغلاق.
تم تشديد التنفيذ في فرع المعالجة بحيث يُرفض سجل الإغلاق إذا تجاوز AAD
المتبقي الميزانية، ويُحتسب AAD الخاص بالإغلاق عند الاستقبال أيضًا. أضيفت
اختبارات انحدار لحالة الحد الدقيق ولحالة تجاوز الميزانية. لا تُعد هذه
التغييرات معتمدة حتى ينجح CI على فرع المعالجة.

### قائمة العمل البرمجية النشطة

بعد مطابقة البنود مع تصميم v5، لا ينبغي إنشاء إصلاحات Rust وهمية لـ M5 وM7
وM8 أو H3؛ فهي تتطلب تكامل التطبيق أو إعداد GitHub أو مراجعة مستقلة. أما
L9–L14 فهي قيود تشغيلية وليست ثغرات قابلة للإزالة من مكتبة القناة وحدها.
تبقى هذه البنود في السجل التاريخي مع تصنيفها أعلاه، ولا تُحذف من سجل التدقيق.
