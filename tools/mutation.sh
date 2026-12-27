#!/bin/sh
# Uji mutasi: menanam bug sengaja di salinan proyek; run-all.sh HARUS gagal untuk tiap bug.
# Pakai: sh tools/mutation.sh [rust|js|haskell|all]   (perlu python3; lama sekitar 5-10 menit)
set -u
cd "$(dirname "$0")/.."
WHICH="${1:-all}"
MUT="${TMPDIR:-/tmp}/aegis-mut"
mkdir -p "$MUT"
caught=0; survived=0

mut() { # nama berkas lama baru
  name="$1"; file="$2"; d="$MUT/$name"
  rm -rf "$d"; mkdir -p "$d"
  tar --exclude=target --exclude=dist --exclude=.git -cf - . | tar -xf - -C "$d"
  find "$d" -type f -exec touch {} + # cargo membandingkan waktu berkas; tanpa ini build mutan lama bisa terpakai
  python3 - "$d/$file" "$3" "$4" <<'PY' || { echo "GAGAL: pola tidak ditemukan atau tidak unik ($name)"; exit 1; }
import sys
p, old, new = sys.argv[1:4]
s = open(p, encoding="utf-8").read()
if s.count(old) != 1:
    sys.exit(1)
open(p, "w", encoding="utf-8").write(s.replace(old, new))
PY
  if (cd "$d" && SKIP_LINT=1 CARGO_TARGET_DIR="$MUT/target" sh tools/run-all.sh >"$d/log" 2>&1); then
    echo "LOLOS (BURUK): $name"; survived=$((survived + 1))
  else
    echo "TERTANGKAP: $name  ($(grep '^== ' "$d/log" | tail -1))"; caught=$((caught + 1))
  fi
}

if [ "$WHICH" = rust ] || [ "$WHICH" = all ]; then
  mut R1-poli-gf engine/src/gf.rs '0x1b & 0u8.wrapping_sub(hi)' '0x1d & 0u8.wrapping_sub(hi)'
  mut R2-tanpa-inv engine/src/shamir.rs 'let w = mul(num, inv(den));' 'let w = mul(num, den);'
  mut R3-tanpa-komitmen engine/src/container.rs 'if !bool::from(keys.commit.ct_eq(&c.commit)) {' 'if false && !bool::from(keys.commit.ct_eq(&c.commit)) {'
  mut R4-padme engine/src/payload.rs '(l + m) & !m' '(l + m + 1) & !m'
  mut R5-crc-awal engine/src/util.rs 'let mut c = 0xffff_ffffu32;' 'let mut c = 0xffff_fffeu32;'
  mut R6-label-hkdf engine/src/container.rs 'info(b"AEGIS3v2/enc")' 'info(b"AEGIS3v2/enc ")'
  mut R7-tanpa-crc-shard engine/src/shard.rs 'if crc != crc32(&body(k, x, &id, &data)) {' 'if false && crc != crc32(&body(k, x, &id, &data)) {'
  mut R8-nfc-bukan-nfkc engine/src/container.rs 'p.nfkc().collect()' 'p.nfc().collect()'
  mut R9-totp-offset engine/src/totp.rs '(m[m.len() - 1] & 15) as usize' '(m[m.len() - 1] & 7) as usize'
  mut R10-totp-base32-alfabet engine/src/totp.rs 'b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"' 'b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234576"'
  mut R11-totp-modulus engine/src/totp.rs 'bin % 10u32.pow(digits)' 'bin % 10u32.pow(digits - 1)'
  mut R12-totp-langkah engine/src/totp.rs 'unix / o.period.max(1)' 'unix / (o.period + 1)'
  mut R13-cli-menimpa engine/src/main.rs 'o.create_new(true);' 'o.create(true).truncate(true);'
  mut R14-cli-izin-longgar engine/src/main.rs 'o.mode(0o600);' 'o.mode(0o644);'
fi
if [ "$WHICH" = js ] || [ "$WHICH" = all ]; then
  mut J1-poli-gf vault/aegis.js 'a ^= 0x1b & -hi;' 'a ^= 0x1d & -hi;'
  mut J2-tanpa-komitmen vault/aegis.js 'if (!ctEq(keys.commit, c.commit)) throw AegisError("AUTH");' ''
  mut J3-padme vault/aegis.js 'Math.floor((L + m) / (m + 1)) * (m + 1)' 'Math.floor((L + m + 1) / (m + 1)) * (m + 1)'
  mut J4-tanpa-crc-shard vault/aegis.js 'if (crc !== crc32(concat(new Uint8Array([k, x]), id, data)))' 'if (false)'
  mut J5-header-lepas-dari-hkdf vault/aegis.js 'var ek = await hkdf(ikm, salt, concat(te.encode("AEGIS3v2/enc"), H), 256);' 'var ek = await hkdf(ikm, salt, te.encode("AEGIS3v2/enc"), 256);'
  mut J6-crc-awal vault/aegis.js 'var c = 0xffffffff;
    for (var i = 0; i < u.length; i++) c = CRC_T' 'var c = 0xfffffffe;
    for (var i = 0; i < u.length; i++) c = CRC_T'
  mut J7-totp-offset vault/totp.js 'var off = m[m.length - 1] & 15;' 'var off = m[m.length - 1] & 7;'
  mut J8-totp-huruf-besar-unicode vault/totp.js 'return s.replace(/[a-z]/g, function (c) { return c.toUpperCase(); });' 'return s.toUpperCase();'
  mut J9-totp-period-longgar vault/totp.js '/^[0-9]{1,4}$/.test(p)' '/^[0-9]+$/.test(p)'
  mut J10-totp-base32-panjang-6 vault/totp.js 'm === 1 || m === 3 || m === 6' 'm === 1 || m === 3'
  mut J11-totp-algo-bukan-string vault/totp.js 'return typeof a === "string" && ALGOS[a] !== undefined;' 'return ALGOS[a] !== undefined;'
  mut J12-totp-algo-prototipe vault/totp.js 'var ALGOS = Object.create(null);' 'var ALGOS = {};'
  mut J13-b64-tidak-kanonik vault/aegis.js 'if (acc !== 0) throw AegisError("FORMAT", "base64 tidak kanonik");' 'if (false) throw AegisError("FORMAT", "base64 tidak kanonik");'
fi
if [ "$WHICH" = haskell ] || [ "$WHICH" = all ]; then
  mut H1-poli-gf check/Gf.hs 'then 0x1b else 0' 'then 0x1d else 0'
  mut H2-urutan-horner check/Shamir.hs 'foldr (\c acc -> mul x (c `xor` acc)) 0 cs' 'foldl (\c acc -> mul x (c `xor` acc)) 0 cs'
  mut H3-crc-awal check/Crc.hs 'foldl'"'"' step 0xffffffff' 'foldl'"'"' step 0xfffffffe'
  mut H4-k-satu-diterima check/Shard.hs 'if k < 2 || k > 255' 'if k < 1 || k > 255'
fi
echo "Tertangkap: $caught, lolos: $survived"
[ "$survived" -eq 0 ]
