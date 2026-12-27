"use strict";
// Tes pengesah TOTP (vault/totp.js) di Node. Vektor resmi RFC 4226 dan RFC 6238 plus kasus tepi.
const path = require("path");
const T = require(process.env.AEGIS_TOTP_JS || path.join(__dirname, "..", "vault", "totp.js"));
const te = new TextEncoder();
let fail = 0;
async function t(name, fn) {
  try { await fn(); console.log("LULUS  " + name); } catch (e) { fail++; console.log("GAGAL  " + name + "  | " + (e && e.message)); }
}
const eq = (a, b, m) => { if (a !== b) throw new Error((m || "tidak sama") + ": " + a + " != " + b); };
const throws = (fn, m) => { try { fn(); } catch (e) { if (e && e.name === "TotpError") return; throw new Error("galat bukan TotpError: " + e); } throw new Error("diterima: " + m); };

(async () => {
  await t("uji-diri bawaan lulus semua", async () => { (await T.selfTest()).forEach((x) => { if (!x.ok) throw new Error(x.name); }); });
  await t("RFC 4226: 10 kode HOTP", async () => {
    const want = ["755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"];
    for (let i = 0; i < 10; i++) eq(await T.hotp(te.encode("12345678901234567890"), "SHA1", i, 6), want[i], "counter " + i);
  });
  await t("RFC 6238: 6 waktu x 3 hash", async () => {
    const s1 = te.encode("12345678901234567890"), s256 = te.encode("12345678901234567890123456789012"), s512 = te.encode("1234567890123456789012345678901234567890123456789012345678901234");
    const rows = [[59, "94287082", "46119246", "90693936"], [1111111109, "07081804", "68084774", "25091201"], [1111111111, "14050471", "67062674", "99943326"],
      [1234567890, "89005924", "91819424", "93441116"], [2000000000, "69279037", "90698825", "38618901"], [20000000000, "65353130", "77737706", "47863826"]];
    for (const [u, a, b, c] of rows) {
      eq(await T.totp({ secret: s1, algo: "SHA1", digits: 8, period: 30 }, u), a, "SHA1 " + u);
      eq(await T.totp({ secret: s256, algo: "SHA256", digits: 8, period: 30 }, u), b, "SHA256 " + u);
      eq(await T.totp({ secret: s512, algo: "SHA512", digits: 8, period: 30 }, u), c, "SHA512 " + u);
    }
  });
  await t("kode berganti tepat di batas periode; angka nol di depan dipertahankan", async () => {
    const o = { secret: te.encode("12345678901234567890"), algo: "SHA1", digits: 8, period: 30 };
    eq(await T.totp(o, 30), await T.totp(o, 59));
    if ((await T.totp(o, 29)) === (await T.totp(o, 30))) throw new Error("tidak berganti");
    eq((await T.totp(o, 1111111109)).length, 8);
  });
  await t("base32: vektor RFC 4648, kelonggaran masukan, penolakan", () => {
    for (const [e, d] of [["MY======", "f"], ["MZXQ====", "fo"], ["MZXW6===", "foo"], ["MZXW6YQ=", "foob"], ["MZXW6YTB", "fooba"], ["MZXW6YTBOI======", "foobar"]]) eq(new TextDecoder().decode(T.base32decode(e)), d);
    eq(new TextDecoder().decode(T.base32decode("mzxw 6ytb-oi")), "foobar");
    for (const [e, h] of [["77777777", "ffffffffff"], ["66666666", "f7bdef7bde"], ["AAAAAAAA", "0000000000"], ["ZZZZZZZZ", "ce739ce739"], ["22222222", "d6b5ad6b5a"]]) eq(T.hex(T.base32decode(e)), h, e);
    for (const bad of ["", "=", "A", "AAA", "AAAAAA", "AAAAAAA1", "AAAA AAA!", "jbsw\u017f3dp", "\u0131"]) throws(() => T.base32decode(bad), bad);
    for (let n = 1; n < 80; n++) { const u = Uint8Array.from({ length: n }, (_, i) => (i * 37 + n) & 255); eq(T.hex(T.base32decode(T.base32encode(u))), T.hex(u), "panjang " + n); }
  });
  await t("otpauth: nilai bawaan, parameter, label persen, penerbit", () => {
    const o = T.parseOtpauth("otpauth://totp/Contoh%3Aalice%40mail.com?secret=JBSWY3DPEHPK3PXP&issuer=Contoh&algorithm=sha512&digits=8&period=60");
    eq(o.label, "Contoh:alice@mail.com"); eq(o.issuer, "Contoh"); eq(o.algo, "SHA512"); eq(o.digits, 8); eq(o.period, 60); eq(o.secret.length, 10);
    const d = T.parseOtpauth("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP");
    eq(d.algo, "SHA1"); eq(d.digits, 6); eq(d.period, 30);
    eq(T.parseOtpauth("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&secret=GEZDGNBVGY3TQOJQ").secret.length, 10, "yang pertama dipakai");
  });
  await t("otpauth: bentuk salah semuanya ditolak", () => {
    const base = "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP";
    for (const bad of ["", "https://x", "OTPAUTH://totp/x?secret=JBSWY3DPEHPK3PXP", "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP", "otpauth://totp", "otpauth://totp/x",
      "otpauth://totp/x?secret=", "otpauth://totp/x?secret=JBSWY3DPE", base + "&algorithm=MD5", base + "&digits=5", base + "&digits=9", base + "&digits=",
      base + "&period=9", base + "&period=301", base + "&period=3x", base + "&period=", "otpauth://totp/a%?secret=JBSWY3DPEHPK3PXP", "otpauth://totp/a%zz?secret=JBSWY3DPEHPK3PXP",
      "otpauth://totp/%ff?secret=JBSWY3DPEHPK3PXP", base + "&issuer=%ED%A0%80", base + "&issuer=%C0%80", "otpauth://totp/x?secret=" + "A".repeat(208)]) throws(() => T.parseOtpauth(bad), bad);
    eq(T.parseOtpauth("otpauth://totp/x?secret=" + "A".repeat(205)).secret.length, 128, "batas atas 128");
    eq(T.parseOtpauth("otpauth://totp/x?secret=" + "A".repeat(16)).secret.length, 10, "batas bawah 10");
  });
  await t("daftar akun: bolak-balik, bukan daftar -> null, rusak -> galat", () => {
    const l = [{ label: "a", issuer: "I", algo: "SHA512", digits: 8, period: 45, secret: te.encode("abcdefghij") }, { label: "é日", issuer: "", algo: "SHA1", digits: 6, period: 30, secret: te.encode("0123456789abcdef") }];
    const back = T.parseList(T.serializeList(l));
    eq(JSON.stringify(back.map(T.describe)), JSON.stringify(l.map(T.describe)));
    eq(T.parseList("halo biasa"), null); eq(T.parseList("123"), null); eq(T.parseList("null"), null); eq(T.parseList('{"aegis":"lain","v":1,"accounts":[]}'), null);
    throws(() => T.parseList('{"aegis":"totp-list","v":1,"accounts":[null]}'), "null");
    throws(() => T.parseList('{"aegis":"totp-list","v":1,"accounts":[{"label":"x","issuer":"","algo":"MD5","digits":6,"period":30,"secret":"JBSWY3DPEHPK3PXP"}]}'), "MD5");
    throws(() => T.parseList('{"aegis":"totp-list","v":1,"accounts":[{"label":"x","issuer":"","algo":"SHA1","digits":6,"period":3,"secret":"JBSWY3DPEHPK3PXP"}]}'), "period");
    for (const bad of ['"constructor"', '"__proto__"', '"toString"', '["SHA1"]', '1', 'null', '"sha1"', '{"a":1}']) {
      throws(() => T.parseList('{"aegis":"totp-list","v":1,"accounts":[{"label":"x","issuer":"","algo":' + bad + ',"digits":6,"period":30,"secret":"JBSWY3DPEHPK3PXP"}]}'), "algo " + bad);
    }
    for (const bad of ['"6"', '6.5', '9', 'null', '[6]']) {
      throws(() => T.parseList('{"aegis":"totp-list","v":1,"accounts":[{"label":"x","issuer":"","algo":"SHA1","digits":' + bad + ',"period":30,"secret":"JBSWY3DPEHPK3PXP"}]}'), "digits " + bad);
    }
    for (const bad of ['"30"', '30.5', '0', 'null', '[30]']) {
      throws(() => T.parseList('{"aegis":"totp-list","v":1,"accounts":[{"label":"x","issuer":"","algo":"SHA1","digits":6,"period":' + bad + ',"secret":"JBSWY3DPEHPK3PXP"}]}'), "period " + bad);
    }
  });
  console.log(fail ? "\n" + fail + " GAGAL" : "\nSemua tes pengesah lulus");
  process.exit(fail ? 1 : 0);
})();
