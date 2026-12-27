"use strict";
/* AEGIS Zero, Pengesah TOTP (RFC 6238 / HOTP RFC 4226). Mengikuti spec/TOTP.md. Tanpa dependensi: hanya WebCrypto. */
(function (root) {
  var B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  // Tanpa prototipe: "constructor", "__proto__" dan sejenisnya bukan algoritma.
  var ALGOS = Object.create(null);
  ALGOS.SHA1 = "SHA-1"; ALGOS.SHA256 = "SHA-256"; ALGOS.SHA512 = "SHA-512";
  var te = new TextEncoder();
  function knownAlgo(a) { return typeof a === "string" && ALGOS[a] !== undefined; }

  function TotpError(detail) {
    var e = new Error(detail);
    e.name = "TotpError";
    return e;
  }
  function upperAscii(s) { return s.replace(/[a-z]/g, function (c) { return c.toUpperCase(); }); }
  function hex(u) {
    var s = "";
    for (var i = 0; i < u.length; i++) s += (u[i] < 16 ? "0" : "") + u[i].toString(16);
    return s;
  }
  function unhex(s) {
    if (s.length % 2 || /[^0-9a-f]/.test(s)) throw TotpError("hex salah");
    var u = new Uint8Array(s.length / 2);
    for (var i = 0; i < u.length; i++) u[i] = parseInt(s.substr(i * 2, 2), 16);
    return u;
  }

  // Base32 longgar: abaikan spasi, tab, CR, LF, '-' dan '=' di ujung; huruf kecil boleh (hanya ASCII).
  function base32decode(s) {
    var body = upperAscii(s.replace(/[ \t\r\n-]/g, "").replace(/=+$/, ""));
    var m = body.length % 8;
    if (body.length === 0 || m === 1 || m === 3 || m === 6) throw TotpError("panjang base32 salah");
    var acc = 0, bits = 0, out = [];
    for (var i = 0; i < body.length; i++) {
      var v = B32.indexOf(body.charAt(i));
      if (v < 0) throw TotpError("karakter base32 salah");
      acc = (acc << 5) | v;
      bits += 5;
      if (bits >= 8) {
        bits -= 8;
        out.push((acc >> bits) & 255);
        acc &= (1 << bits) - 1;
      }
    }
    return Uint8Array.from(out);
  }
  function base32encode(u) {
    var acc = 0, bits = 0, s = "";
    for (var i = 0; i < u.length; i++) {
      acc = (acc << 8) | u[i];
      bits += 8;
      while (bits >= 5) { bits -= 5; s += B32.charAt((acc >> bits) & 31); }
      acc &= (1 << bits) - 1;
    }
    if (bits > 0) s += B32.charAt((acc << (5 - bits)) & 31);
    return s;
  }

  async function hotp(secret, algo, counter, digits) {
    if (!knownAlgo(algo)) throw TotpError("algoritma tidak dikenal");
    var name = ALGOS[algo];
    var msg = new Uint8Array(8);
    var dv = new DataView(msg.buffer);
    dv.setUint32(0, Math.floor(counter / 4294967296));
    dv.setUint32(4, counter >>> 0);
    var key = await root.crypto.subtle.importKey("raw", secret, { name: "HMAC", hash: name }, false, ["sign"]);
    var m = new Uint8Array(await root.crypto.subtle.sign("HMAC", key, msg));
    var off = m[m.length - 1] & 15;
    var bin = (((m[off] & 0x7f) << 24) | (m[off + 1] << 16) | (m[off + 2] << 8) | m[off + 3]) >>> 0;
    var code = String(bin % Math.pow(10, digits));
    while (code.length < digits) code = "0" + code;
    return code;
  }
  function totp(o, unix) { return hotp(o.secret, o.algo, Math.floor(unix / o.period), o.digits); }

  // Pendekode persen ketat: UTF-8 salah atau %XX tak lengkap ditolak.
  function pct(s) {
    if (/%(?![0-9A-Fa-f]{2})/.test(s)) throw TotpError("persen salah");
    try { return decodeURIComponent(s); } catch (e) { throw TotpError("UTF-8 tidak valid"); }
  }

  function parseOtpauth(uri) {
    if (uri.slice(0, 10) !== "otpauth://") throw TotpError("bukan URI otpauth://");
    var rest = uri.slice(10).split("#")[0];
    var slash = rest.indexOf("/");
    if (slash < 0) throw TotpError("URI tidak lengkap");
    if (rest.slice(0, slash) !== "totp") throw TotpError("hanya TOTP yang didukung");
    var tail = rest.slice(slash + 1);
    var q = tail.indexOf("?");
    var labelRaw = q < 0 ? tail : tail.slice(0, q);
    var query = q < 0 ? "" : tail.slice(q + 1);
    var label = pct(labelRaw);
    var params = [];
    query.split("&").forEach(function (pair) {
      if (pair === "") return;
      var e = pair.indexOf("=");
      var k = e < 0 ? pair : pair.slice(0, e), v = e < 0 ? "" : pair.slice(e + 1);
      params.push([pct(k), pct(v)]);
    });
    function get(name) {
      for (var i = 0; i < params.length; i++) if (params[i][0] === name) return params[i][1];
      return null;
    }
    var sec = get("secret");
    if (sec === null) throw TotpError("secret tidak ada");
    var secret = base32decode(sec);
    if (secret.length < 10 || secret.length > 128) throw TotpError("panjang secret harus 10..128 byte");
    var algo = "SHA1", a = get("algorithm");
    if (a !== null) {
      algo = upperAscii(a);
      if (!knownAlgo(algo)) throw TotpError("algoritma tidak dikenal");
    }
    var d = get("digits"), digits;
    if (d === null || d === "6") digits = 6;
    else if (d === "7") digits = 7;
    else if (d === "8") digits = 8;
    else throw TotpError("digits harus 6, 7 atau 8");
    var p = get("period"), period = 30;
    if (p !== null) {
      if (!/^[0-9]{1,4}$/.test(p)) throw TotpError("period salah");
      period = parseInt(p, 10);
    }
    if (period < 10 || period > 300) throw TotpError("period harus 10..300");
    var iss = get("issuer");
    return { label: label, issuer: iss === null ? "" : iss, algo: algo, digits: digits, period: period, secret: secret };
  }

  function dash(s) { return s === "" ? "-" : s; }
  function describe(o) {
    return "ok:" + dash(hex(te.encode(o.label))) + ":" + dash(hex(te.encode(o.issuer))) + ":" + o.algo + ":" + o.digits + ":" + o.period + ":" + hex(o.secret);
  }

  // Daftar akun untuk disimpan lewat wadah AEGIS (JSON teks).
  function serializeList(list) {
    return JSON.stringify({
      aegis: "totp-list", v: 1,
      accounts: list.map(function (o) {
        return { label: o.label, issuer: o.issuer, algo: o.algo, digits: o.digits, period: o.period, secret: base32encode(o.secret) };
      }),
    });
  }
  function parseList(text) {
    var j;
    try { j = JSON.parse(text); } catch (e) { return null; }
    if (!j || j.aegis !== "totp-list" || j.v !== 1 || !Array.isArray(j.accounts) || j.accounts.length > 200) return null;
    return j.accounts.map(function (a) {
      if (!a || typeof a !== "object" || typeof a.label !== "string" || typeof a.issuer !== "string") throw TotpError("daftar rusak");
      var o = { label: a.label, issuer: a.issuer, algo: a.algo, digits: a.digits, period: a.period, secret: base32decode(String(a.secret)) };
      checkParams(o);
      return o;
    });
  }
  function checkParams(o) {
    if (!knownAlgo(o.algo)) throw TotpError("algoritma tidak dikenal");
    if (o.digits !== 6 && o.digits !== 7 && o.digits !== 8) throw TotpError("digits harus 6, 7 atau 8");
    if (!(o.period >= 10 && o.period <= 300) || Math.floor(o.period) !== o.period) throw TotpError("period harus 10..300");
    if (o.secret.length < 10 || o.secret.length > 128) throw TotpError("panjang secret harus 10..128 byte");
  }
  function randomSecret(len) {
    var u = new Uint8Array(len);
    root.crypto.getRandomValues(u);
    return u;
  }

  // Uji-diri: vektor resmi RFC 4226 dan RFC 6238, dijalankan di peramban ini.
  async function selfTest() {
    var out = [];
    async function chk(name, fn) {
      var ok = false;
      try { ok = await fn(); } catch (e) { ok = false; }
      out.push({ name: name, ok: ok });
    }
    var enc = function (t) { return te.encode(t); };
    var s1 = enc("12345678901234567890");
    var s256 = enc("12345678901234567890123456789012");
    var s512 = enc("1234567890123456789012345678901234567890123456789012345678901234");
    await chk("HOTP RFC 4226 (SHA-1)", async function () {
      return (await hotp(s1, "SHA1", 0, 6)) === "755224" && (await hotp(s1, "SHA1", 9, 6)) === "520489";
    });
    await chk("TOTP RFC 6238 SHA-1", async function () { return (await totp({ secret: s1, algo: "SHA1", digits: 8, period: 30 }, 1111111109)) === "07081804"; });
    await chk("TOTP RFC 6238 SHA-256", async function () { return (await totp({ secret: s256, algo: "SHA256", digits: 8, period: 30 }, 1111111109)) === "68084774"; });
    await chk("TOTP RFC 6238 SHA-512", async function () { return (await totp({ secret: s512, algo: "SHA512", digits: 8, period: 30 }, 1111111109)) === "25091201"; });
    await chk("Base32 dan URI otpauth", async function () {
      var o = parseOtpauth("otpauth://totp/A%3Ab?secret=MFRGGZDFMZTWQ2LK&algorithm=SHA512&digits=8");
      return hex(o.secret) === "6162636465666768696a" && o.algo === "SHA512" && base32encode(o.secret) === "MFRGGZDFMZTWQ2LK";
    });
    return out;
  }

  var api = {
    selfTest: selfTest, base32decode: base32decode, base32encode: base32encode, hotp: hotp, totp: totp,
    parseOtpauth: parseOtpauth, describe: describe,
    serializeList: serializeList, parseList: parseList, checkParams: checkParams,
    randomSecret: randomSecret, hex: hex, unhex: unhex, ALGOS: ALGOS, TotpError: TotpError,
  };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.AEGIS_TOTP = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
