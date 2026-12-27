"use strict";
// Tes kode Vault (vault/aegis.js) di Node. Keluar dengan kode 1 jika ada yang gagal.
const fs = require("fs");
const path = require("path");
const A = require(process.env.AEGIS_JS || path.join(__dirname, "..", "vault", "aegis.js"));
const te = new TextEncoder();
let fail = 0;
async function t(name, fn) {
  try { await fn(); console.log("LULUS  " + name); } catch (e) { fail++; console.log("GAGAL  " + name + "  | " + (e && e.message)); }
}
const eq = (a, b, m) => { if (a !== b) throw new Error((m || "tidak sama") + ": " + a + " != " + b); };
async function code(p) { try { await p; } catch (e) { if (e && e.name === "AegisError") return e.code; throw new Error("galat bukan AegisError: " + (e && e.stack)); } return "ok"; }
const T = (s) => ({ kind: "text", content: te.encode(s) });
function xs(seed) { let a = seed >>> 0; return () => { a = (Math.imul(a, 1664525) + 1013904223) >>> 0; return a; }; }

(async () => {
  await t("uji-diri bawaan lulus semua", async () => { const r = await A.selfTest(); r.forEach((x) => { if (!x.ok) throw new Error(x.name); }); });
  await t("KAT di aegis.js sama dengan spec/kat.txt", () => {
    const k = fs.readFileSync(path.join(__dirname, "..", "spec", "kat.txt"), "utf8").split("\n").filter(Boolean);
    eq(JSON.stringify(k), JSON.stringify(A.KAT));
  });
  await t("GF(256): hukum medan dan kebalikan", () => {
    for (let a = 1; a < 256; a++) eq(A.gmul(a, A.ginv(a)), 1, "inv " + a);
    for (let a = 0; a < 256; a++) for (let b = 0; b < 256; b++) eq(A.gmul(a, b), A.gmul(b, a));
  });
  await t("base64url: bolak-balik dan menolak bentuk tak kanonik", () => {
    for (let n = 0; n < 100; n++) { const u = new Uint8Array(n).map((_, i) => (i * 31 + n) & 255); eq(A.hex(A.b64dec(A.b64enc(u))), A.hex(u)); }
    for (const bad of ["AB", "A", "AA==", "AA+/", "AAé"]) { let threw = false; try { A.b64dec(bad); } catch (e) { threw = e.code === "FORMAT"; } if (!threw) throw new Error("diterima: " + bad); }
  });
  await t("PADME: monoton, tidak memotong, tambahan <= ~12%", () => {
    let prev = 0;
    for (let l = 1; l < 70000; l++) { const p = A.padLen(l); if (p < l || p < prev) throw new Error("padLen " + l); if (l > 64 && (p - l) * 100 > l * 12 + 100) throw new Error("terlalu banyak " + l); prev = p; }
  });
  await t("semua (k,n) kecil: setiap himpunan bagian k membuka, k-1 ditolak", async () => {
    for (let n = 2; n <= 6; n++) for (let k = 2; k <= n; k++) {
      const l = await A.lock({ ...T("rahasia"), k, n });
      for (let m = 0; m < 1 << n; m++) {
        const pick = []; for (let i = 0; i < n; i++) if ((m >> i) & 1) pick.push(l.shards[i]);
        if (pick.length !== k) continue;
        eq(new TextDecoder().decode((await A.unlock(l.container, pick, "")).content), "rahasia");
      }
      if (k > 2) eq(await code(A.unlock(l.container, l.shards.slice(0, k - 1), "")), "FEW");
    }
  });
  await t("kerahasiaan sempurna k=2 dan k=3 (enumerasi semua koefisien di GF(256))", () => {
    for (let x = 1; x < 256; x++) for (const s of [0, 1, 0x5a, 0xff]) { const seen = new Set(); for (let c = 0; c < 256; c++) seen.add(s ^ A.gmul(c, x)); eq(seen.size, 256); }
    for (const [x1, x2, y1, y2] of [[1, 2, 0x11, 0xc3], [7, 200, 0xfe, 0x01]]) for (let s = 0; s < 256; s += 17) {
      let hits = 0;
      for (let c1 = 0; c1 < 256; c1++) for (let c2 = 0; c2 < 256; c2++) { const f = (x) => s ^ A.gmul(c1, x) ^ A.gmul(c2, A.gmul(x, x)); if (f(x1) === y1 && f(x2) === y2) hits++; }
      eq(hits, 1, "s=" + s);
    }
  });
  await t("setiap pembalikan satu bit pada wadah ditolak (tanpa dan dengan sandi)", async () => {
    for (const pass of ["", "sandi"]) {
      const l = await A.lock({ ...T("x"), k: 2, n: 3, pass, iters: 2 });
      eq(l.container.length, 192);
      for (let bit = 0; bit < 192 * 8; bit++) {
        const m = l.container.slice(); m[bit >> 3] ^= 1 << (bit & 7);
        const c = await code(A.unlock(m, l.shards.slice(0, 2), pass));
        if (c === "ok") throw new Error("bit " + bit + " lolos");
      }
    }
  });
  await t("setiap perubahan satu karakter pada shard ditolak", async () => {
    const l = await A.lock({ ...T("x"), k: 2, n: 3 });
    const s = l.shards[0];
    for (let i = 0; i < s.length; i++) for (const ch of "0123456789abcdefg:A") {
      if (s[i].toLowerCase() === ch.toLowerCase()) continue;
      const m = s.slice(0, i) + ch + s.slice(i + 1);
      let ok = true; try { A.parseShard(m); } catch (e) { ok = false; }
      if (ok) throw new Error("posisi " + i + " -> " + ch);
    }
  });
  await t("fuzz: 3000 mutasi wadah dan teks acak tidak pernah diterima dan tidak pernah melempar galat aneh", async () => {
    const l = await A.lock({ ...T("fuzz"), k: 3, n: 4 });
    const sh = l.shards.slice(0, 3), r = xs(42);
    for (let i = 0; i < 3000; i++) {
      let m = l.container.slice();
      const w = r() % 5;
      if (w === 0) m[r() % m.length] = r() & 255;
      else if (w === 1) m = m.slice(0, r() % m.length);
      else if (w === 2) m = A.concat(m, new Uint8Array(1 + (r() % 8)).fill(r() & 255));
      else if (w === 3) { const a = r() % m.length, b = r() % m.length; const tmp = m[a]; m[a] = m[b]; m[b] = tmp; }
      else m = new Uint8Array(r() % 300).map(() => r() & 255);
      if (A.hex(m) !== A.hex(l.container)) { const c = await code(A.unlock(m, sh, "")); if (c === "ok") throw new Error("mutasi diterima"); }
      let junk = ""; for (let j = r() % 60; j > 0; j--) junk += String.fromCharCode(32 + (r() % 200));
      await code(A.unlock(junk, sh, "")); await code(Promise.resolve().then(() => A.parseShard(junk)));
    }
  });
  await t("batas parameter ditolak dengan jelas", async () => {
    const c = te.encode("x");
    for (const [k, n, pass, iters, want] of [[1, 3, "", 0, "PARAMS"], [3, 2, "", 0, "PARAMS"], [2, 256, "", 0, "PARAMS"], [2, 3, "p", 0, "PARAMS"], [2, 3, "p", 10000001, "PARAMS"], [2.5, 3, "", 0, "PARAMS"]])
      eq(await code(A.lock({ kind: "text", content: c, k, n, pass, iters })), want, "k=" + k + " n=" + n);
    eq(await code(A.lock({ kind: "file", name: "n".repeat(256), content: c, k: 2, n: 3 })), "PARAMS");
    eq(await code(A.lock({ kind: "text", content: "bukan bytes", k: 2, n: 3 })), "PARAMS");
    eq(await code(A.lock({ ...T("x"), k: 255, n: 255 })), "ok");
  });
  await t("pita acak harus pas: kurang satu byte ditolak", async () => {
    eq(await code(A.lock({ ...T("a"), k: 2, n: 3 }, A.tapeRng(new Uint8Array(99)))), "PARAMS");
    eq(await code(A.lock({ ...T("a"), k: 2, n: 3 }, A.tapeRng(new Uint8Array(100)))), "ok");
  });
  await t("sandi: NFKC (NFD dan lebar-penuh sama), sandi salah/hilang/berlebih", async () => {
    const l = await A.lock({ ...T("kopi"), k: 2, n: 2, pass: "ＡＢＣ１２３ café", iters: 5 });
    eq(await code(A.unlock(l.container, l.shards, "ABC123 cafe\u0301")), "ok");
    eq(await code(A.unlock(l.container, l.shards, "abc123 café")), "AUTH");
    eq(await code(A.unlock(l.container, l.shards, "")), "PASS");
    const n = await A.lock({ ...T("kopi"), k: 2, n: 2 });
    eq(await code(A.unlock(n.container, n.shards, "x")), "PARAMS");
  });
  await t("sandi bawaan memakai 1.000.000 iterasi", async () => {
    const d = await A.lock({ ...T("x"), k: 2, n: 2, pass: "sandi" });
    eq(A.inspect(d.container).iters, 1000000);
    eq(await code(A.unlock(d.container, d.shards, "sandi")), "ok");
  });
  await t("acak berbeda tiap kali; nama berkas UTF-8 dan data 3 MB utuh", async () => {
    const a = await A.lock({ ...T("sama"), k: 2, n: 3 }), b = await A.lock({ ...T("sama"), k: 2, n: 3 });
    if (A.hex(a.container) === A.hex(b.container)) throw new Error("wadah sama");
    const big = new Uint8Array(3000000).map((_, i) => (i * 2654435761) >>> 24);
    const l = await A.lock({ kind: "file", name: "ünï-日本.bin", content: big, k: 3, n: 5 });
    const o = await A.unlock(A.containerText(l.container), l.shards.slice(1, 4), "");
    eq(o.name, "ünï-日本.bin"); eq(o.kind, "file"); eq(A.hex(o.content.slice(0, 64)), A.hex(big.slice(0, 64))); eq(o.content.length, big.length);
  });
  await t("urutan galat sesuai spec: SHARD, MISMATCH, DUP, FEW, PASS/PARAMS", async () => {
    const l = await A.lock({ ...T("x"), k: 3, n: 4 }), o = await A.lock({ ...T("y"), k: 3, n: 4 });
    eq(await code(A.unlock(l.container, [l.shards[0], "halo"], "")), "SHARD");
    eq(await code(A.unlock(l.container, [l.shards[0], o.shards[1]], "")), "MISMATCH");
    eq(await code(A.unlock(l.container, [l.shards[0], l.shards[0]], "")), "DUP");
    eq(await code(A.unlock(l.container, [l.shards[0], l.shards[1]], "")), "FEW");
    eq(await code(A.unlock("AEGIS3:!!", l.shards, "")), "FORMAT");
    eq(await code(A.unlock("  " + A.containerText(l.container).replace(/A/g, "A \t\n") + "\n", l.shards, "")), "ok");
  });
  console.log(fail ? "\n" + fail + " GAGAL" : "\nSEMUA LULUS (Vault JavaScript)");
  process.exit(fail ? 1 : 0);
})();
