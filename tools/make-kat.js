"use strict";
// Membuat ulang spec/kat.txt dan menanamkannya ke vault/aegis.js. Pakai setelah mengubah format.
const fs = require("fs");
const path = require("path");
const root = path.join(__dirname, "..");
const jsPath = path.join(root, "vault", "aegis.js");
// Muat dengan KAT lama dikosongkan agar tidak bergantung padanya.
const A = require(jsPath);
const te = new TextEncoder();
(async () => {
  const tape = Uint8Array.from({ length: 100 }, (_, i) => (i * 7 + 1) & 255);
  const out = [];
  for (const [pass, iters] of [["", 0], ["sandi-kat", 1000]]) {
    const r = await A.lock({ kind: "text", content: te.encode("halo AEGIS"), k: 2, n: 3, pass, iters: iters || undefined }, A.tapeRng(tape));
    out.push([2, 3, iters, pass ? A.hex(te.encode(pass)) : "-", "t", "-", A.hex(te.encode("halo AEGIS")), A.hex(tape), A.containerText(r.container), ...r.shards].join(" "));
  }
  fs.writeFileSync(path.join(root, "spec", "kat.txt"), out.join("\n") + "\n");
  let s = fs.readFileSync(jsPath, "utf8");
  const re = /var KAT = \[[\s\S]*?\n\s*\];/;
  if (!re.test(s)) throw new Error("blok KAT tidak ditemukan");
  s = s.replace(re, () => "var KAT = [\n" + out.map((l) => "    " + JSON.stringify(l)).join(",\n") + "\n  ];");
  fs.writeFileSync(jsPath, s);
  console.log("KAT ditulis: " + out.length + " vektor");
})();
