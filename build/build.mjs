// Membangun satu berkas HTML mandiri: dist/index.html + dist/SHA512SUMS.
// CSP memakai hash SHA-512 skrip dan gaya, jadi tidak ada skrip lain yang bisa jalan.
// Deterministik: dua kali build menghasilkan byte yang sama.
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { createHash } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const rd = (p) => readFileSync(join(root, p), "utf8");
const sha = (s, enc) => createHash("sha512").update(s, "utf8").digest(enc);
const VERSION = "3.2.0";

const css = rd("vault/style.css").trim();
const js = (rd("vault/aegis.js").trim() + "\n" + rd("vault/totp.js").trim() + "\n" + rd("vault/app.js").trim()).replace(/\r\n/g, "\n");
if (/<\/script/i.test(js) || /<\/style/i.test(css)) throw new Error("Tag penutup di dalam sumber");
const codeHash = sha(css + "\n" + js, "hex").slice(0, 24);

if (/__(CSP|CSS|JS|VERSION|CODEHASH)__/.test(css + js)) throw new Error("Penanda templat muncul di dalam sumber");

const csp = [
  "default-src 'none'",
  `script-src 'sha512-${sha(js, "base64")}'`,
  `style-src 'sha512-${sha(css, "base64")}'`,
  "img-src data:",
  "connect-src 'none'",
  "frame-src 'none'",
  "worker-src 'none'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
  "require-trusted-types-for 'script'",
  "trusted-types 'none'",
].join("; ");

// Satu putaran: isi yang disisipkan tidak dipindai ulang (mencegah penggantian ganda dan pola $& di isi).
const vals = { CSP: csp, CSS: css, JS: js, VERSION, CODEHASH: codeHash };
const html = rd("vault/index.html").replace(/__(CSP|CSS|JS|VERSION|CODEHASH)__/g, (_, k) => vals[k]);

mkdirSync(join(root, "dist"), { recursive: true });
writeFileSync(join(root, "dist", "index.html"), html);
writeFileSync(join(root, "dist", "SHA512SUMS"), `${sha(html, "hex")}  index.html\n`);
console.log(`dist/index.html ${html.length} byte, SHA-512 ${sha(html, "hex")}`);
