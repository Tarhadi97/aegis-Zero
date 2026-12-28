#!/bin/sh
# Menjalankan SEMUA pemeriksaan AEGIS Zero. Berhenti pada galat pertama.
# Perlu: cargo, ghc, node (python3 + playwright hanya untuk uji peramban lokal).
set -eu
cd "$(dirname "$0")/.."
# Folder kerja acak dan sekali pakai (nama tetap di /tmp bisa dibajak atau bentrok dengan pengguna lain).
OUT="$(mktemp -d "${TMPDIR:-/tmp}/aegis-out.XXXXXX")"
trap '[ -n "${KEEP_OUT:-}" ] || rm -rf "$OUT"' EXIT
mkdir -p "$OUT/hs"
CARGO_FLAGS="--locked"
RS=engine/target/release/aegis
HS="$OUT/aegis-check"
JS="node tests/xcheck.js"
[ -n "${CARGO_TARGET_DIR:-}" ] && RS="$CARGO_TARGET_DIR/release/aegis"

echo "== 1. Bangun (Rust, Haskell, situs)"
(cd engine && cargo build --release --quiet $CARGO_FLAGS)
"${GHC:-ghc}" -O1 -Wall -Werror -v0 -icheck -outputdir "$OUT/hs" -o "$HS" check/Main.hs
node build/build.mjs

echo "== 2. Tes unit, sifat, fuzz, kerahasiaan sempurna"
if [ -z "${SKIP_LINT:-}" ]; then
  (cd engine && cargo fmt --check && cargo clippy --release --all-targets --quiet $CARGO_FLAGS -- -D warnings)
fi
(cd engine && cargo test --release --quiet $CARGO_FLAGS)
"$HS" selftest
node tests/test_vault.js
node tests/test_totp.js

echo "== 3. Tabel lengkap GF(256): 65.792 nilai identik di tiga bahasa"
"$RS" table > "$OUT/t-rs.txt"; "$HS" table > "$OUT/t-hs.txt"; $JS table > "$OUT/t-js.txt"
cmp "$OUT/t-rs.txt" "$OUT/t-hs.txt"; cmp "$OUT/t-rs.txt" "$OUT/t-js.txt"
echo "OK: tabel identik (Rust = Haskell = JavaScript)"

echo "== 4. Vektor jawaban-baku (spec/kat.txt)"
"$RS" vectors verify spec/kat.txt; $JS verify spec/kat.txt; "$HS" verify spec/kat.txt

echo "== 5. Vektor pita acak: pembuat diperiksa dua lainnya, wadah identik byte demi byte"
"$RS" vectors gen 400 21 > "$OUT/r.txt"
$JS gen 400 22 > "$OUT/j.txt"
$JS verify "$OUT/r.txt"; "$HS" verify "$OUT/r.txt"
"$RS" vectors verify "$OUT/j.txt"; "$HS" verify "$OUT/j.txt"

echo "== 6. Kasus buka (kode galat harus sama) dan kasus shard"
"$RS" vectors cases-gen 1 > "$OUT/c.txt"
"$RS" vectors cases-verify "$OUT/c.txt"; $JS cases-verify "$OUT/c.txt"
"$RS" vectors shards-gen 5 > "$OUT/s.txt"
"$RS" vectors shards-verify "$OUT/s.txt"; $JS shards-verify "$OUT/s.txt"; "$HS" shards-verify "$OUT/s.txt"

echo "== 7. Pengesah TOTP: Rust dan JavaScript saling memeriksa kode (SHA-1/256/512) dan penguraian URI"
"$RS" totp-vectors gen 400 31 > "$OUT/tr.txt"; $JS totp-gen 400 32 > "$OUT/tj.txt"
$JS totp-verify "$OUT/tr.txt"; "$RS" totp-vectors verify "$OUT/tj.txt"
"$RS" totp-vectors uri-gen > "$OUT/ur.txt"; $JS uri-gen > "$OUT/uj.txt"
$JS uri-verify "$OUT/ur.txt"; "$RS" totp-vectors uri-verify "$OUT/uj.txt"

echo "== 8. Berkas sungguhan: CLI Rust dan JavaScript saling membuka (acak OS, sandi dari berkas)"
head -c 300000 /dev/urandom > "$OUT/data.bin"
printf 'sandi uji \303\251\n' > "$OUT/pass.txt"
"$RS" lock --in "$OUT/data.bin" --out "$OUT/rs.aegis" --k 3 --n 5 --pass-file "$OUT/pass.txt" --iters 20000 > "$OUT/rs.shards" 2>/dev/null
$JS unlockfile "$OUT/rs.aegis" "$OUT/rs.shards" "$OUT/rs.out" "$OUT/pass.txt"; cmp "$OUT/data.bin" "$OUT/rs.out"
$JS lockfile "$OUT/data.bin" "$OUT/js.aegis" 2 3 "$OUT/pass.txt" > "$OUT/js.shards"
"$RS" unlock --in "$OUT/js.aegis" --shards "$OUT/js.shards" --pass-file "$OUT/pass.txt" --out "$OUT/js.out" 2>/dev/null; cmp "$OUT/data.bin" "$OUT/js.out"
echo "OK: Rust mengunci, JavaScript membuka; JavaScript mengunci, Rust membuka"

echo "== 8b. Pengerasan CLI Rust: izin 0600, tidak menimpa, tidak mengikuti symlink, batas ukuran"
[ "$(stat -c %a "$OUT/js.out")" = "600" ] || { echo "GAGAL: berkas rahasia bukan izin 600"; exit 1; }
if "$RS" unlock --in "$OUT/js.aegis" --shards "$OUT/js.shards" --pass-file "$OUT/pass.txt" --out "$OUT/js.out" >/dev/null 2>&1; then echo "GAGAL: menimpa tanpa --force"; exit 1; fi
cmp "$OUT/data.bin" "$OUT/js.out"
"$RS" unlock --in "$OUT/js.aegis" --shards "$OUT/js.shards" --pass-file "$OUT/pass.txt" --out "$OUT/js.out" --force >/dev/null 2>&1; cmp "$OUT/data.bin" "$OUT/js.out"
printf 'jangan-disentuh' > "$OUT/korban.txt"; ln -s "$OUT/korban.txt" "$OUT/tautan.out"
if "$RS" unlock --in "$OUT/js.aegis" --shards "$OUT/js.shards" --pass-file "$OUT/pass.txt" --out "$OUT/tautan.out" >/dev/null 2>&1; then echo "GAGAL: mengikuti symlink"; exit 1; fi
[ "$(cat "$OUT/korban.txt")" = "jangan-disentuh" ] || { echo "GAGAL: berkas korban berubah"; exit 1; }
head -c 70000 /dev/zero | tr '\0' 'a' > "$OUT/sandi-besar.txt"
if "$RS" unlock --in "$OUT/js.aegis" --shards "$OUT/js.shards" --pass-file "$OUT/sandi-besar.txt" >/dev/null 2>&1; then echo "GAGAL: berkas sandi raksasa diterima"; exit 1; fi
head -c 67200000 /dev/zero > "$OUT/raksasa.bin"
if "$RS" lock --in "$OUT/raksasa.bin" --out "$OUT/raksasa.aegis" >/dev/null 2>&1; then echo "GAGAL: data lebih dari 2^26 diterima"; exit 1; fi
[ ! -e "$OUT/raksasa.aegis" ] || { echo "GAGAL: wadah raksasa ditulis"; exit 1; }
rm -f "$OUT/raksasa.bin"
echo "OK: izin 600, tidak menimpa, tidak mengikuti symlink, batas ukuran ditegakkan"

echo "== 9. Kontrol negatif: data yang diubah HARUS ditolak"
awk 'NR==3 { n=NF; s=$n; c=substr(s,length(s)); c=(c=="0")?"1":"0"; $n=substr(s,1,length(s)-1) c } {print}' "$OUT/r.txt" > "$OUT/r-bad.txt"
if "$RS" vectors verify "$OUT/r-bad.txt" >/dev/null 2>&1; then echo "GAGAL: Rust menerima vektor rusak"; exit 1; fi
if $JS verify "$OUT/r-bad.txt" >/dev/null 2>&1; then echo "GAGAL: JavaScript menerima vektor rusak"; exit 1; fi
if "$HS" verify "$OUT/r-bad.txt" >/dev/null 2>&1; then echo "GAGAL: Haskell menerima vektor rusak"; exit 1; fi
awk -F'|' 'BEGIN{OFS="|"} NR==5 { $5 = ($5 ~ /^ok:/) ? "err:AUTH" : "ok:00" } {print}' "$OUT/c.txt" > "$OUT/c-bad.txt"
if "$RS" vectors cases-verify "$OUT/c-bad.txt" >/dev/null 2>&1; then echo "GAGAL: Rust menerima kasus rusak"; exit 1; fi
if $JS cases-verify "$OUT/c-bad.txt" >/dev/null 2>&1; then echo "GAGAL: JavaScript menerima kasus rusak"; exit 1; fi
awk 'NR==10 { $1 = ($1=="ok") ? "bad" : "ok" } {print}' "$OUT/s.txt" > "$OUT/s-bad.txt"
if "$RS" vectors shards-verify "$OUT/s-bad.txt" >/dev/null 2>&1; then echo "GAGAL: Rust menerima kasus shard rusak"; exit 1; fi
if $JS shards-verify "$OUT/s-bad.txt" >/dev/null 2>&1; then echo "GAGAL: JavaScript menerima kasus shard rusak"; exit 1; fi
if "$HS" shards-verify "$OUT/s-bad.txt" >/dev/null 2>&1; then echo "GAGAL: Haskell menerima kasus shard rusak"; exit 1; fi
awk 'NR==3 { c=substr($6,length($6)); $6=substr($6,1,length($6)-1) ((c=="0")?"1":"0") } {print}' "$OUT/tr.txt" > "$OUT/tr-bad.txt"
if "$RS" totp-vectors verify "$OUT/tr-bad.txt" >/dev/null 2>&1; then echo "GAGAL: Rust menerima kode TOTP salah"; exit 1; fi
if $JS totp-verify "$OUT/tr-bad.txt" >/dev/null 2>&1; then echo "GAGAL: JavaScript menerima kode TOTP salah"; exit 1; fi
awk -F'|' 'BEGIN{OFS="|"} NR==1 { $NF = ($NF ~ /^ok:/) ? "err" : "ok:00" } {print}' "$OUT/ur.txt" > "$OUT/ur-bad.txt"
if "$RS" totp-vectors uri-verify "$OUT/ur-bad.txt" >/dev/null 2>&1; then echo "GAGAL: Rust menerima URI rusak"; exit 1; fi
if $JS uri-verify "$OUT/ur-bad.txt" >/dev/null 2>&1; then echo "GAGAL: JavaScript menerima URI rusak"; exit 1; fi
echo "OK: semua implementasi menolak data yang diubah"

echo "== 10. Build situs deterministik"
cp dist/index.html "$OUT/index1.html"; node build/build.mjs >/dev/null; cmp dist/index.html "$OUT/index1.html"
echo "OK: dua kali build menghasilkan byte yang sama"
echo "== SEMUA LULUS"
