"use strict";
/* AEGIS Zero, inti JavaScript. Mengikuti spec/FORMAT.md. Tanpa dependensi: hanya WebCrypto. */
(function (root) {
  var VERSION = "3.2.0";
  var MAX_PAYLOAD = 67108864; // 2^26
  var MAX_ITERS = 10000000;
  var DEFAULT_ITERS = 1000000;
  var MSG = {
    FORMAT: "Format data atau shard salah.",
    PARAMS: "Parameter tidak valid.",
    LIMIT: "Data terlalu besar.",
    SHARD: "Shard rusak atau salah ketik.",
    MISMATCH: "Shard ini bukan milik data tersebut.",
    DUP: "Ada shard ganda; pakai shard yang berbeda.",
    FEW: "Jumlah shard kurang.",
    PASS: "Data ini perlu sandi.",
    AUTH: "Gagal membuka: shard, sandi, atau data salah atau rusak.",
  };

  function AegisError(code, detail) {
    var e = new Error(detail || MSG[code] || code);
    e.name = "AegisError";
    e.code = code;
    return e;
  }

  var te = new TextEncoder();
  var tdFatal = new TextDecoder("utf-8", { fatal: true });

  // ---------- util ----------
  function concat() {
    var n = 0, i, a;
    for (i = 0; i < arguments.length; i++) n += arguments[i].length;
    var out = new Uint8Array(n), o = 0;
    for (i = 0; i < arguments.length; i++) { a = arguments[i]; out.set(a, o); o += a.length; }
    return out;
  }
  function hex(u) {
    var s = "";
    for (var i = 0; i < u.length; i++) s += (u[i] < 16 ? "0" : "") + u[i].toString(16);
    return s;
  }
  function unhex(s) {
    if (typeof s !== "string" || s.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(s)) throw AegisError("FORMAT", "hex tidak valid");
    var u = new Uint8Array(s.length / 2);
    for (var i = 0; i < u.length; i++) u[i] = parseInt(s.substr(i * 2, 2), 16);
    return u;
  }
  function be32(n) { return new Uint8Array([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]); }
  function rd32(u, o) { return ((u[o] << 24) | (u[o + 1] << 16) | (u[o + 2] << 8) | u[o + 3]) >>> 0; }
  function ctEq(a, b) {
    if (a.length !== b.length) return false;
    var d = 0;
    for (var i = 0; i < a.length; i++) d |= a[i] ^ b[i];
    return d === 0;
  }

  var B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  var B64R = (function () {
    var t = new Int16Array(128).fill(-1);
    for (var i = 0; i < 64; i++) t[B64.charCodeAt(i)] = i;
    return t;
  })();
  function b64enc(u) {
    var parts = [], i, s;
    for (i = 0; i < u.length; i += 3) {
      var a = u[i], b = i + 1 < u.length ? u[i + 1] : 0, c = i + 2 < u.length ? u[i + 2] : 0;
      s = B64[a >> 2] + B64[((a & 3) << 4) | (b >> 4)];
      if (i + 1 < u.length) s += B64[((b & 15) << 2) | (c >> 6)];
      if (i + 2 < u.length) s += B64[c & 63];
      parts.push(s);
    }
    return parts.join("");
  }
  function b64dec(s) {
    var n = s.length;
    if (n % 4 === 1) throw AegisError("FORMAT", "base64 tidak valid");
    var out = new Uint8Array(Math.floor((n * 6) / 8)), o = 0, acc = 0, bits = 0, i;
    for (i = 0; i < n; i++) {
      var c = s.charCodeAt(i), v = c > 127 ? -1 : B64R[c];
      if (v < 0) throw AegisError("FORMAT", "karakter tidak valid");
      acc = (acc << 6) | v;
      bits += 6;
      if (bits >= 8) { bits -= 8; out[o++] = (acc >> bits) & 255; acc &= (1 << bits) - 1; }
    }
    if (acc !== 0) throw AegisError("FORMAT", "base64 tidak kanonik"); // sisa bit harus nol
    return out;
  }

  // ---------- acak ----------
  function osRandom(n) {
    var out = new Uint8Array(n);
    for (var o = 0; o < n; o += 65536) root.crypto.getRandomValues(out.subarray(o, Math.min(n, o + 65536)));
    return out;
  }
  function tapeRng(tape) {
    var off = 0;
    return function (n) {
      if (off + n > tape.length) throw AegisError("PARAMS", "pita acak habis");
      var r = tape.slice(off, off + n);
      off += n;
      return r;
    };
  }

  // ---------- GF(256), polinomial 0x11b ----------
  function gmul(a, b) {
    var p = 0;
    for (var i = 0; i < 8; i++) {
      p ^= a & -(b & 1);
      var hi = a >> 7;
      a = (a << 1) & 255;
      a ^= 0x1b & -hi;
      b >>= 1;
    }
    return p;
  }
  function ginv(a) {
    var r = 1, base = a, e = 254;
    while (e > 0) { if (e & 1) r = gmul(r, base); base = gmul(base, base); e >>= 1; }
    return r;
  }
  function gfTable() {
    var rows = [], a, b, r;
    for (a = 0; a < 256; a++) {
      r = [];
      for (b = 0; b < 256; b++) r.push(hex(new Uint8Array([gmul(a, b)])));
      rows.push(r.join(""));
    }
    r = [];
    for (a = 0; a < 256; a++) r.push(hex(new Uint8Array([ginv(a)])));
    rows.push(r.join(""));
    return rows;
  }

  // ---------- CRC-32 ----------
  var CRC_T = (function () {
    var t = new Uint32Array(256);
    for (var n = 0; n < 256; n++) {
      var c = n;
      for (var k = 0; k < 8; k++) c = c & 1 ? (0xedb88320 ^ (c >>> 1)) : c >>> 1;
      t[n] = c >>> 0;
    }
    return t;
  })();
  function crc32(u) {
    var c = 0xffffffff;
    for (var i = 0; i < u.length; i++) c = CRC_T[(c ^ u[i]) & 255] ^ (c >>> 8);
    return (c ^ 0xffffffff) >>> 0;
  }

  // ---------- Shamir ----------
  function splitSecret(S, k, n, rng) {
    var coef = rng(32 * (k - 1));
    var ys = [];
    for (var x = 1; x <= n; x++) {
      var y = new Uint8Array(32);
      for (var b = 0; b < 32; b++) {
        var acc = 0;
        for (var d = k - 1; d >= 1; d--) acc = gmul(acc ^ coef[b * (k - 1) + d - 1], x);
        y[b] = acc ^ S[b];
      }
      ys.push(y);
    }
    return ys;
  }
  function combineShares(pts) { // pts: [{x, d}] tepat k buah, x berbeda
    var out = new Uint8Array(32);
    for (var j = 0; j < pts.length; j++) {
      var num = 1, den = 1;
      for (var m = 0; m < pts.length; m++) {
        if (m === j) continue;
        num = gmul(num, pts[m].x);
        den = gmul(den, pts[j].x ^ pts[m].x);
      }
      var w = gmul(num, ginv(den));
      for (var b = 0; b < 32; b++) out[b] ^= gmul(pts[j].d[b], w);
    }
    return out;
  }

  // ---------- shard ----------
  function formatShard(k, x, id, data) {
    var body = concat(new Uint8Array([k, x]), id, data);
    return "AEGIS3S:" + k + ":" + x + ":" + hex(id) + ":" + hex(data) + ":" + hex(be32(crc32(body)));
  }
  function parseShard(str) {
    if (typeof str !== "string") throw AegisError("SHARD");
    var p = str.replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, "").split(":");
    if (p.length !== 6 || p[0] !== "AEGIS3S") throw AegisError("SHARD");
    if (!/^[1-9][0-9]{0,2}$/.test(p[1]) || !/^[1-9][0-9]{0,2}$/.test(p[2])) throw AegisError("SHARD");
    var k = parseInt(p[1], 10), x = parseInt(p[2], 10);
    if (k < 2 || k > 255 || x < 1 || x > 255) throw AegisError("SHARD");
    if (!/^[0-9a-fA-F]{16}$/.test(p[3]) || !/^[0-9a-fA-F]{64}$/.test(p[4]) || !/^[0-9a-fA-F]{8}$/.test(p[5])) throw AegisError("SHARD");
    var id = unhex(p[3]), data = unhex(p[4]);
    var crc = rd32(unhex(p[5]), 0);
    if (crc !== crc32(concat(new Uint8Array([k, x]), id, data))) throw AegisError("SHARD", "Ringkasan shard salah (salah ketik?).");
    return { k: k, x: x, id: id, d: data };
  }

  // ---------- muatan ----------
  function ilog2(n) { var e = 0; while (n > 1) { n = Math.floor(n / 2); e++; } return e; }
  function padLen(L) {
    if (L <= 64) return 64;
    var E = ilog2(L), S = ilog2(E) + 1, m = Math.pow(2, E - S) - 1;
    return Math.floor((L + m) / (m + 1)) * (m + 1);
  }
  function buildPayload(kind, name, content) {
    var nameB = kind === 1 ? te.encode(name || "") : new Uint8Array(0);
    if (nameB.length > 255) throw AegisError("PARAMS", "Nama berkas terlalu panjang.");
    var L = 7 + nameB.length + content.length;
    if (L > MAX_PAYLOAD) throw AegisError("LIMIT");
    var out = new Uint8Array(padLen(L));
    out[0] = kind;
    out[1] = nameB.length >> 8; out[2] = nameB.length & 255;
    out.set(nameB, 3);
    out.set(be32(content.length), 3 + nameB.length);
    out.set(content, 7 + nameB.length);
    return out;
  }
  function parsePayload(u) {
    if (u.length < 64 || u.length > MAX_PAYLOAD * 2) throw AegisError("FORMAT");
    var kind = u[0];
    if (kind > 1) throw AegisError("FORMAT");
    var nl = (u[1] << 8) | u[2];
    if (nl > 255 || (kind === 0 && nl !== 0) || 7 + nl > u.length) throw AegisError("FORMAT");
    var cl = rd32(u, 3 + nl);
    var L = 7 + nl + cl;
    if (L > MAX_PAYLOAD || L > u.length || u.length !== padLen(L)) throw AegisError("FORMAT");
    for (var i = L; i < u.length; i++) if (u[i] !== 0) throw AegisError("FORMAT");
    var name = "";
    try {
      if (nl > 0) name = tdFatal.decode(u.subarray(3, 3 + nl));
      var content = u.slice(7 + nl, L);
      if (kind === 0) tdFatal.decode(content);
      return { kind: kind === 0 ? "text" : "file", name: name, content: content };
    } catch (e) {
      if (e && e.name === "AegisError") throw e;
      throw AegisError("FORMAT", "UTF-8 tidak valid.");
    }
  }

  // ---------- kunci ----------
  var subtle = function () { return root.crypto.subtle; };
  async function hkdf(ikm, salt, info, bits) {
    var key = await subtle().importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
    return new Uint8Array(await subtle().deriveBits({ name: "HKDF", hash: "SHA-512", salt: salt, info: info }, key, bits));
  }
  async function deriveKeys(S, pass, salt, iters, H) {
    // Salinan rahasia di memori dinolkan secepatnya (sebisa mungkin; JavaScript tidak menjamin tidak ada salinan lain).
    var ikm = S;
    if (pass !== null) {
      var pw = te.encode(pass.normalize("NFKC"));
      var pk = await subtle().importKey("raw", pw, "PBKDF2", false, ["deriveBits"]);
      var P = new Uint8Array(await subtle().deriveBits({ name: "PBKDF2", hash: "SHA-512", salt: salt, iterations: iters }, pk, 512));
      pw.fill(0);
      ikm = concat(S, P);
      P.fill(0);
    }
    var ek = await hkdf(ikm, salt, concat(te.encode("AEGIS3v2/enc"), H), 256);
    var ck = await hkdf(ikm, salt, concat(te.encode("AEGIS3v2/commit"), H), 512);
    if (ikm !== S) ikm.fill(0);
    var hk = await subtle().importKey("raw", ck, { name: "HMAC", hash: "SHA-512" }, false, ["sign"]);
    ck.fill(0);
    var commit = new Uint8Array(await subtle().sign("HMAC", hk, H));
    return { ek: ek, commit: commit };
  }

  // ---------- lock ----------
  async function lock(o, rng) {
    rng = rng || osRandom;
    var kind = o.kind === "file" ? 1 : 0;
    var k = o.k, n = o.n;
    if (!Number.isInteger(k) || !Number.isInteger(n) || k < 2 || n < k || n > 255) throw AegisError("PARAMS", "Syarat: 2 <= k <= n <= 255.");
    var hasPass = typeof o.pass === "string" && o.pass.length > 0;
    var iters = 0;
    if (hasPass) {
      iters = o.iters === undefined ? DEFAULT_ITERS : o.iters;
      if (!Number.isInteger(iters) || iters < 1 || iters > MAX_ITERS) throw AegisError("PARAMS", "Jumlah iterasi tidak valid.");
    }
    var content = o.content;
    if (!(content instanceof Uint8Array)) throw AegisError("PARAMS");
    var payload = buildPayload(kind, o.name, content);
    var S = rng(32);
    var ys = splitSecret(S, k, n, rng);
    var id = rng(8), salt = rng(16), nonce = rng(12);
    var H = new Uint8Array(48);
    H.set(te.encode("AEG3"), 0);
    H[4] = 2; H[5] = hasPass ? 1 : 0; H[6] = k; H[7] = n;
    H.set(be32(iters), 8);
    H.set(id, 12); H.set(salt, 20); H.set(nonce, 36);
    var keys = await deriveKeys(S, hasPass ? o.pass : null, salt, iters, H);
    var gk = await subtle().importKey("raw", keys.ek, "AES-GCM", false, ["encrypt"]);
    keys.ek.fill(0);
    var ct = new Uint8Array(await subtle().encrypt({ name: "AES-GCM", iv: nonce, additionalData: H, tagLength: 128 }, gk, payload));
    payload.fill(0);
    var container = concat(H, keys.commit, ct);
    var shards = [];
    for (var i = 0; i < n; i++) shards.push(formatShard(k, i + 1, id, ys[i]));
    S.fill(0);
    return { container: container, shards: shards };
  }

  // ---------- unlock ----------
  function parseContainer(input) {
    var u = input;
    if (typeof input === "string") {
      var s = input.replace(/[ \t\r\n]+/g, "");
      if (s.slice(0, 7) !== "AEGIS3:") throw AegisError("FORMAT");
      u = b64dec(s.slice(7));
    }
    if (!(u instanceof Uint8Array) || u.length < 192 || u.length > 134217728 + 128) throw AegisError("FORMAT");
    if (te.encode("AEG3").some(function (c, i) { return u[i] !== c; })) throw AegisError("FORMAT");
    if (u[4] !== 2 || (u[5] & 254) !== 0) throw AegisError("FORMAT");
    var k = u[6], n = u[7], iters = rd32(u, 8), hasPass = (u[5] & 1) === 1;
    if (k < 2 || n < k) throw AegisError("FORMAT");
    if (hasPass ? (iters < 1 || iters > MAX_ITERS) : iters !== 0) throw AegisError("FORMAT");
    return {
      bytes: u, H: u.slice(0, 48), k: k, n: n, iters: iters, hasPass: hasPass,
      id: u.slice(12, 20), salt: u.slice(20, 36), nonce: u.slice(36, 48),
      commit: u.slice(48, 112), ct: u.slice(112),
    };
  }
  function inspect(input) {
    var c = parseContainer(input);
    return { k: c.k, n: c.n, hasPass: c.hasPass, iters: c.iters, id: hex(c.id), size: c.bytes.length };
  }
  async function unlock(input, shardStrs, pass) {
    var c = parseContainer(input);
    var sh = shardStrs.map(parseShard), i;
    for (i = 0; i < sh.length; i++) {
      if (sh[i].k !== c.k || !ctEq(sh[i].id, c.id)) throw AegisError("MISMATCH");
    }
    var seen = {};
    for (i = 0; i < sh.length; i++) {
      if (seen[sh[i].x]) throw AegisError("DUP");
      seen[sh[i].x] = true;
    }
    if (sh.length < c.k) throw AegisError("FEW", "Butuh " + c.k + " shard, baru ada " + sh.length + ".");
    pass = pass === undefined || pass === null ? "" : pass;
    if (c.hasPass && pass.length === 0) throw AegisError("PASS");
    if (!c.hasPass && pass.length > 0) throw AegisError("PARAMS", "Data ini tidak memakai sandi; kosongkan kolom sandi.");
    var S = combineShares(sh.slice(0, c.k));
    var keys = await deriveKeys(S, c.hasPass ? pass : null, c.salt, c.iters, c.H);
    S.fill(0);
    if (!ctEq(keys.commit, c.commit)) throw AegisError("AUTH");
    var gk = await subtle().importKey("raw", keys.ek, "AES-GCM", false, ["decrypt"]);
    keys.ek.fill(0);
    var pt;
    try {
      pt = new Uint8Array(await subtle().decrypt({ name: "AES-GCM", iv: c.nonce, additionalData: c.H, tagLength: 128 }, gk, c.ct));
    } catch (e) {
      throw AegisError("AUTH");
    }
    try { return parsePayload(pt); } finally { pt.fill(0); }
  }

  // ---------- uji-diri (jawaban baku dari spec/kat.txt) ----------
  var KAT = [
    "2 3 0 - t - 68616c6f204145474953 01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c434a51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c232a31383f464d545b626970777e858c939aa1a8afb6 AEGIS3:QUVHMwIAAgMAAAAAwcjP1t3k6_L5AAcOFRwjKjE4P0ZNVFtiaXB3foWMk5qhqK-2HElQOnEjRz3yOI4iu2i4Ll9Tdx5Tkh02HWpkQrejApZyo-YDIHoobScHSwZvupiM2mGvl7oTLOMGLun5JLP9EEs9VJRvwildEUBbbzdLvEKvFiVYupOzxNdy3eK3R82IL3RYv1nvCP0uCh8a9MMgZL3jsj8ph0q3kXN2QbGzA8wwcap-A9rVXodIJc8n8H3r AEGIS3S:2:1:c1c8cfd6dde4ebf2:e0e0e0e0e02020202060606060602020202020e0e0e0e0202020202060606060:827f7512 AEGIS3S:2:2:c1c8cfd6dde4ebf2:d8c3cae1fc2c3d160b0009123f24e5fed3c8c14a577c6dbda08b8299948faeb5:10f78256 AEGIS3S:2:3:c1c8cfd6dde4ebf2:392b25170128360412202e3c0a18a6b482909e2c3a08163f291b150731231d0f:35f450b3",
    "2 3 1000 73616e64692d6b6174 t - 68616c6f204145474953 01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c434a51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c232a31383f464d545b626970777e858c939aa1a8afb6 AEGIS3:QUVHMwIBAgMAAAPowcjP1t3k6_L5AAcOFRwjKjE4P0ZNVFtiaXB3foWMk5qhqK-23e1P-hTtJDM8MBIHIBeqrDZuOi0RocDdB2r-87ubxioekEkjxouBXuJp5xLwsZo99AatOiCxwPWm7D7xQtycKIz-7rS9-QMgOTOhGCTTFIKd8S-ES5bBYCWaUsv0nMq_yIpGFdAX9RT5hysAlJByzG26KWM0PGtIS_yKjv7zBzVGx_Q0kI36BK9hSXA0C2EN AEGIS3S:2:1:c1c8cfd6dde4ebf2:e0e0e0e0e02020202060606060602020202020e0e0e0e0202020202060606060:827f7512 AEGIS3S:2:2:c1c8cfd6dde4ebf2:d8c3cae1fc2c3d160b0009123f24e5fed3c8c14a577c6dbda08b8299948faeb5:10f78256 AEGIS3S:2:3:c1c8cfd6dde4ebf2:392b25170128360412202e3c0a18a6b482909e2c3a08163f291b150731231d0f:35f450b3"
  ];

  async function selfTest() {
    var res = [];
    function add(name, ok) { res.push({ name: name, ok: !!ok }); }
    if (!root.crypto || !root.crypto.subtle) {
      add("WebCrypto tersedia (butuh HTTPS atau berkas lokal)", false);
      return res;
    }
    add("GF(256): 0x57 x 0x83 = 0xc1 (FIPS-197)", gmul(0x57, 0x83) === 0xc1);
    add("GF(256): 0x57 x 0x13 = 0xfe (FIPS-197)", gmul(0x57, 0x13) === 0xfe);
    add("GF(256): kebalikan 0x53 = 0xca", ginv(0x53) === 0xca);
    add("CRC-32 jawaban baku", crc32(te.encode("123456789")) === 0xcbf43926);
    add("Pengisi PADME: 65 jadi 72, 1000 jadi 1024", padLen(65) === 72 && padLen(1000) === 1024);
    for (var i = 0; i < KAT.length; i++) {
      var ok = false;
      try {
        var f = KAT[i].split(" ");
        var k = +f[0], n = +f[1], iters = +f[2];
        var pass = f[3] === "-" ? "" : tdFatal.decode(unhex(f[3]));
        var r = await lock({ kind: "text", content: unhex(f[6]), k: k, n: n, pass: pass, iters: iters || undefined }, tapeRng(unhex(f[7])));
        ok = containerText(r.container) === f[8] && r.shards.join(" ") === f.slice(9).join(" ");
        var o = await unlock(f[8], [f[11], f[9]], pass);
        ok = ok && hex(o.content) === f[6];
      } catch (e) { ok = false; }
      add("Vektor jawaban-baku " + (i + 1) + (i === 0 ? " (tanpa sandi)" : " (dengan sandi)") + ": wadah identik byte demi byte", ok);
    }
    try {
      var t = await lock({ kind: "text", content: te.encode("uji"), k: 2, n: 3 });
      var back = await unlock(containerText(t.container), [t.shards[2], t.shards[0]], "");
      add("Kunci lalu buka dengan acak sungguhan", tdFatal.decode(back.content) === "uji");
      var bad = t.container.slice();
      bad[bad.length - 1] ^= 1;
      var rejected = false;
      try { await unlock(bad, [t.shards[0], t.shards[1]], ""); } catch (e) { rejected = e && e.code === "AUTH"; }
      add("Data yang diubah satu bit ditolak", rejected);
    } catch (e) { add("Kunci lalu buka dengan acak sungguhan", false); }
    return res;
  }

  function containerText(u) { return "AEGIS3:" + b64enc(u); }

  var api = {
    VERSION: VERSION, DEFAULT_ITERS: DEFAULT_ITERS, MSG: MSG, AegisError: AegisError,
    lock: lock, unlock: unlock, inspect: inspect, containerText: containerText,
    parseShard: parseShard, formatShard: formatShard, parseContainer: parseContainer,
    parsePayload: parsePayload, buildPayload: buildPayload, padLen: padLen,
    gmul: gmul, ginv: ginv, gfTable: gfTable, crc32: crc32,
    splitSecret: splitSecret, combineShares: combineShares,
    hex: hex, unhex: unhex, b64enc: b64enc, b64dec: b64dec, concat: concat,
    tapeRng: tapeRng, osRandom: osRandom, selfTest: selfTest, KAT: KAT,
  };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.AEGIS = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
