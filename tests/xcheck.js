"use strict";
// Alat uji silang JavaScript: membuat dan memeriksa vektor yang sama dengan mesin Rust dan pemeriksa Haskell.
const fs = require("fs");
const A = require("../vault/aegis.js");
const T = require("../vault/totp.js");
const te = new TextEncoder();
const tdf = new TextDecoder("utf-8", { fatal: true });

const dash = (s) => (s === "" ? "-" : s);
const undash = (s) => (s === "-" ? "" : s);
const hexStr = (s) => tdf.decode(A.unhex(undash(s)));

function mulberry(seed) {
  let a = seed >>> 0;
  const next = () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  return { below: (n) => Math.floor(next() * n), bytes: (n) => Uint8Array.from({ length: n }, () => Math.floor(next() * 256)) };
}

const PASSES = ["sandi", "café", "cafe\u0301", "ＡＢＣ１２３", "pässwörd-日本語-🔐", "z".repeat(80)];
const GLYPHS = ["a", "b", "Z", " ", "\n", "é", "ñ", "日", "本", "🙂", "ß", "0", "9", "-"];
const LENS = [0, 1, 2, 31, 32, 57, 58, 59, 64, 65, 127, 128, 200, 1000];

function randomSpec(r) {
  const k = 2 + r.below(5), n = k + r.below(4);
  const isFile = r.below(2) === 1;
  let name = "";
  if (isFile) name = ["", "catatan.txt", "ünï-çødé.bin", "n".repeat(255)][r.below(4)];
  const len = r.below(4) === 0 ? r.below(5000) : LENS[r.below(14)];
  let content;
  if (isFile) content = r.bytes(len);
  else { let s = ""; for (let i = 0; i < Math.min(len, 400); i++) s += GLYPHS[r.below(14)]; content = te.encode(s); }
  let pass = "", iters = 0;
  if (r.below(2) === 1) { pass = PASSES[r.below(6)]; iters = 1 + r.below(3000); }
  return { k, n, iters, pass, isFile, name, content, tape: r.bytes(32 + 32 * (k - 1) + 36) };
}

async function lockSpec(s) {
  const rng = A.tapeRng(s.tape);
  const r = await A.lock({ kind: s.isFile ? "file" : "text", name: s.name, content: s.content, k: s.k, n: s.n, pass: s.pass, iters: s.iters || undefined }, rng);
  return { c: A.containerText(r.container), shards: r.shards };
}

function lineOf(s, c, sh) {
  return [s.k, s.n, s.iters, dash(A.hex(te.encode(s.pass))), s.isFile ? "f" : "t", dash(A.hex(te.encode(s.name))), dash(A.hex(s.content)), A.hex(s.tape), c, ...sh].join(" ");
}

async function verifyLine(line) {
  const f = line.split(" ");
  if (f.length < 10) throw new Error("baris terlalu pendek");
  const k = +f[0], n = +f[1], iters = +f[2];
  const pass = hexStr(f[3]);
  const s = { k, n, iters, pass: iters > 0 ? pass : "", isFile: f[4] === "f", name: hexStr(f[5]), content: A.unhex(undash(f[6])), tape: A.unhex(f[7]) };
  if (f.length !== 9 + n) throw new Error("jumlah shard salah");
  const { c, shards } = await lockSpec(s);
  if (c !== f[8]) throw new Error("wadah berbeda");
  shards.forEach((x, i) => { if (x !== f[9 + i]) throw new Error("shard " + (i + 1) + " berbeda"); });
  const given = f.slice(9);
  for (const sub of [given.slice(0, k), given.slice(n - k), given]) {
    const o = await A.unlock(f[8], sub, iters > 0 ? pass : "");
    if ((o.kind === "file") !== s.isFile || o.name !== s.name || A.hex(o.content) !== A.hex(s.content)) throw new Error("isi berbeda");
  }
}

async function outcome(container, shards, pass) {
  try {
    const o = await A.unlock(container, shards, pass);
    return "ok:" + dash(A.hex(o.content));
  } catch (e) {
    if (e && e.name === "AegisError") return "err:" + e.code;
    throw e; // galat tak terduga = bug
  }
}

async function main() {
  const [cmd, a1, a2] = process.argv.slice(2);
  const lines = (p) => fs.readFileSync(p, "utf8").split("\n").filter((l) => l.length);
  if (cmd === "gen") {
    const r = mulberry(+a2 || 1);
    for (let i = 0; i < +a1; i++) { const s = randomSpec(r); const { c, shards } = await lockSpec(s); console.log(lineOf(s, c, shards)); }
  } else if (cmd === "verify") {
    const L = lines(a1);
    for (let i = 0; i < L.length; i++) { try { await verifyLine(L[i]); } catch (e) { console.log("GAGAL baris " + (i + 1) + ": " + e.message); process.exit(1); } }
    console.log("OK: " + L.length + " vektor cocok (JavaScript)");
  } else if (cmd === "cases-verify") {
    const L = lines(a1);
    for (const l of L) {
      const f = l.split("|");
      if (f.length !== 5) { console.log("GAGAL baris rusak"); process.exit(1); }
      const got = await outcome(f[1], f[2].split(","), hexStr(f[3]));
      if (got !== f[4]) { console.log("GAGAL " + f[0] + ": diharapkan " + f[4] + ", didapat " + got); process.exit(1); }
    }
    console.log("OK: " + L.length + " kasus buka cocok (JavaScript)");
  } else if (cmd === "shards-verify") {
    const L = fs.readFileSync(a1, "utf8").split("\n"); if (L[L.length - 1] === "") L.pop();
    for (const l of L) {
      const i = l.indexOf(" ");
      const tag = l.slice(0, i), s = l.slice(i + 1);
      let ok = true;
      try { A.parseShard(s); } catch (e) { if (!(e && e.name === "AegisError")) throw e; ok = false; }
      if (ok !== (tag === "ok")) { console.log("GAGAL shard " + s.slice(0, 60) + ": diharapkan " + tag); process.exit(1); }
    }
    console.log("OK: " + L.length + " kasus shard cocok (JavaScript)");
  } else if (cmd === "lockfile") {
    // lockfile MASUK KELUAR [k n PASSFILE]  (acak sungguhan; shard ke stdout)
    const [, , , , , k, n, pf] = process.argv;
    const pass = pf ? fs.readFileSync(pf, "utf8").replace(/[\r\n]+$/, "") : "";
    const r = await A.lock({ kind: "file", name: a1.split("/").pop(), content: new Uint8Array(fs.readFileSync(a1)), k: +k || 3, n: +n || 5, pass });
    fs.writeFileSync(a2, A.containerText(r.container));
    r.shards.forEach((x) => console.log(x));
  } else if (cmd === "unlockfile") {
    // unlockfile WADAH SHARDFILE KELUAR [PASSFILE]
    const [, , , , , out, pf] = process.argv;
    const pass = pf ? fs.readFileSync(pf, "utf8").replace(/[\r\n]+$/, "") : "";
    const sh = fs.readFileSync(a2, "utf8").split(/[ \t\r\n]+/).filter(Boolean);
    const o = await A.unlock(fs.readFileSync(a1, "utf8"), sh, pass);
    fs.writeFileSync(out, o.content);
    console.log("OK: " + o.content.length + " byte dibuka (JavaScript)");
  } else if (cmd === "totp-gen") {
    const r = mulberry(+a2 || 1);
    const algos = ["SHA1", "SHA256", "SHA512"], periods = [30, 60, 15, 10, 300, 45];
    const times = [0, 29, 30, 59, 60, 1111111109, 4102444800, 4294967301, 253402300799];
    for (let i = 0; i < +a1; i++) {
      const algo = algos[r.below(3)], digits = 6 + r.below(3), period = periods[r.below(6)];
      const secret = r.bytes(10 + r.below(55));
      const unix = r.below(3) === 0 ? times[r.below(9)] : r.below(5000000000);
      console.log([algo, digits, period, T.hex(secret), unix, await T.totp({ algo, digits, period, secret }, unix)].join(" "));
    }
  } else if (cmd === "totp-verify") {
    const L = lines(a1);
    for (let i = 0; i < L.length; i++) {
      const f = L[i].split(" ");
      if (f.length !== 6) { console.log("GAGAL baris rusak"); process.exit(1); }
      const got = await T.totp({ algo: f[0], digits: +f[1], period: +f[2], secret: T.unhex(f[3]) }, +f[4]);
      if (got !== f[5]) { console.log("GAGAL baris " + (i + 1) + ": diharapkan " + f[5] + ", didapat " + got); process.exit(1); }
    }
    console.log("OK: " + L.length + " kode TOTP cocok (JavaScript)");
  } else if (cmd === "uri-gen") {
    const U = [
      "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=sha\u0131512", // huruf i tanpa titik: bukan ASCII
      "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=\u017fHA256", // s panjang: bukan ASCII
      "otpauth://totp/x?secret=jbsw\u017f3dpehpk3pxp", // s panjang di dalam base32
      "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=030",
      "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=00300",
      "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=+30",
      "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=06",
      "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=8&digits=6",
      "otpauth://totp/x?SECRET=JBSWY3DPEHPK3PXP",
      "otpauth://totp/x?secret%3D=JBSWY3DPEHPK3PXP",
      "otpauth://totp/x?%73ecret=JBSWY3DPEHPK3PXP",
      "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&issuer=%F0%9F%94%90",
      "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&issuer=%ED%A0%80",
      "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&issuer=%C0%80",
      "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&issuer=%F4%90%80%80",
      "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&&&issuer=A",
      "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&issuer",
      "otpauth://totp/x/y?secret=JBSWY3DPEHPK3PXP",
      "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP?issuer=B",
      "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP\tx",
      "otpauth://totp/x?secret=" + "A".repeat(208), // 130 byte: terlalu panjang
      "otpauth://totp/x?secret=" + "A".repeat(205), // 128 byte: batas atas
      "otpauth://totp/x?secret=" + "A".repeat(16), // 10 byte: batas bawah
      "otpauth://totp/x?secret=" + "A".repeat(15),
      " otpauth://totp/x?secret=JBSWY3DPEHPK3PXP",
      "otpauth://totp/\u00e9?secret=JBSWY3DPEHPK3PXP",
      "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&label=\u65e5\u672c",
    ];
    for (const u of U) {
      let d;
      try { d = T.describe(T.parseOtpauth(u)); } catch (e) { if (!(e && e.name === "TotpError")) throw e; d = "err"; }
      console.log(u + "|" + d);
    }
  } else if (cmd === "uri-verify") {
    const L = fs.readFileSync(a1, "utf8").split("\n"); if (L[L.length - 1] === "") L.pop();
    for (const l of L) {
      const i = l.lastIndexOf("|");
      if (i < 0) { console.log("GAGAL baris rusak"); process.exit(1); }
      let d;
      try { d = T.describe(T.parseOtpauth(l.slice(0, i))); } catch (e) { if (!(e && e.name === "TotpError")) throw e; d = "err"; }
      if (d !== l.slice(i + 1)) { console.log("GAGAL " + l.slice(0, 70) + ": diharapkan " + l.slice(i + 1, i + 61) + ", didapat " + d.slice(0, 60)); process.exit(1); }
    }
    console.log("OK: " + L.length + " kasus URI otpauth cocok (JavaScript)");
  } else if (cmd === "table") {
    A.gfTable().forEach((r) => console.log(r));
  } else {
    console.log("pakai: xcheck.js gen N SEED | verify F | cases-verify F | shards-verify F | totp-gen N SEED | totp-verify F | uri-gen | uri-verify F | table");
    process.exit(2);
  }
}
main().catch((e) => { console.log("GALAT: " + (e && e.stack || e)); process.exit(1); });
