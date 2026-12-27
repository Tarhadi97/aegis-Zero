use aegis_engine::container::{self, LockInput};
use aegis_engine::util::OsRng;
use aegis_engine::{gf, totp, vectors};
use std::fs;
use std::io::{Read, Write};
use std::process::exit;
use zeroize::Zeroizing;

/// Batas baca (byte): isi data (spec: 2^26), teks wadah (2^27 + 128 byte dalam base64url), shard, berkas sandi.
const MAX_DATA: u64 = 1 << 26;
const MAX_CONTAINER_TEXT: u64 = 192 << 20;
const MAX_SHARDS: u64 = 1 << 20;
const MAX_PASS: u64 = 1 << 16;

const USAGE: &str = "pakai:
  aegis lock  --in BERKAS | --text TEKS  --out WADAH.aegis  [--k 3] [--n 5] [--pass-file BERKAS] [--iters N] [--force]
      (shard dicetak ke layar, satu per baris; --text terlihat di daftar proses, lebih baik pakai --in)
  aegis unlock --in WADAH.aegis --shards BERKAS [--pass-file BERKAS] [--out BERKAS] [--force]
      (berkas keluaran dibuat baru dengan izin 0600; menimpa hanya dengan --force)
  aegis info  --in WADAH.aegis
  aegis vectors gen N SEED | verify BERKAS | cases-gen SEED | cases-verify BERKAS | shards-gen SEED | shards-verify BERKAS
  aegis totp  --uri 'otpauth://...' | --secret BASE32 [--algo sha512] [--digits 8] [--period 30] [--at UNIX]
  aegis totp-vectors gen N SEED | verify BERKAS | uri-gen | uri-verify BERKAS
  aegis table";

fn die(m: &str) -> ! {
    eprintln!("GAGAL: {m}");
    exit(1)
}

fn opt(a: &[String], name: &str) -> Option<String> {
    a.iter()
        .position(|x| x == name)
        .and_then(|i| a.get(i + 1))
        .cloned()
}

fn flag(a: &[String], name: &str) -> bool {
    a.iter().any(|x| x == name)
}

/// Membaca berkas paling banyak `max` byte; lebih dari itu ditolak (mencegah kehabisan memori).
fn read_capped(path: &str, max: u64) -> Vec<u8> {
    let f = fs::File::open(path).unwrap_or_else(|e| die(&format!("baca {path}: {e}")));
    let mut buf = Vec::new();
    f.take(max + 1)
        .read_to_end(&mut buf)
        .unwrap_or_else(|e| die(&format!("baca {path}: {e}")));
    if buf.len() as u64 > max {
        die(&format!("{path} lebih besar dari {max} byte"));
    }
    buf
}

fn read_text(path: &str, max: u64) -> String {
    String::from_utf8(read_capped(path, max))
        .unwrap_or_else(|_| die(&format!("{path} bukan UTF-8")))
}

/// Menulis berkas baru. Tanpa `force`: gagal jika sudah ada (juga tidak mengikuti symlink).
/// Rahasia dibuat dengan izin 0600 di Unix.
fn write_new(path: &str, data: &[u8], force: bool, secret: bool) {
    let mut o = fs::OpenOptions::new();
    o.write(true);
    if force {
        o.create(true).truncate(true);
    } else {
        o.create_new(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if secret {
            o.mode(0o600);
        }
    }
    #[cfg(not(unix))]
    let _ = secret;
    o.open(path)
        .and_then(|mut f| f.write_all(data))
        .unwrap_or_else(|e| die(&format!("tulis {path}: {e} (pakai --force untuk menimpa)")));
}

fn read_pass(a: &[String]) -> Option<Zeroizing<String>> {
    opt(a, "--pass-file").map(|f| {
        let raw = Zeroizing::new(read_capped(&f, MAX_PASS));
        let s = std::str::from_utf8(&raw).unwrap_or_else(|_| die("sandi bukan UTF-8"));
        Zeroizing::new(s.trim_end_matches(['\n', '\r']).to_string())
    })
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    match a.first().map(String::as_str) {
        Some("lock") => {
            let (is_file, name, content) = match (opt(&a, "--in"), opt(&a, "--text")) {
                (Some(f), None) => {
                    let c = read_capped(&f, MAX_DATA);
                    let base = f.rsplit(['/', '\\']).next().unwrap_or("berkas").to_string();
                    (true, base, c)
                }
                (None, Some(t)) => {
                    eprintln!(
                        "PERINGATAN: --text terlihat oleh proses lain dan riwayat shell; untuk rahasia pakai --in."
                    );
                    (false, String::new(), t.into_bytes())
                }
                _ => die("beri tepat satu dari --in atau --text"),
            };
            let out = opt(&a, "--out").unwrap_or_else(|| die("--out wajib"));
            let k = opt(&a, "--k").map_or(3, |v| v.parse().unwrap_or_else(|_| die("--k")));
            let n = opt(&a, "--n").map_or(5, |v| v.parse().unwrap_or_else(|_| die("--n")));
            let iters = opt(&a, "--iters").map(|v| v.parse().unwrap_or_else(|_| die("--iters")));
            let pass = read_pass(&a);
            let content = Zeroizing::new(content);
            let inp = LockInput {
                is_file,
                name: &name,
                content: &content,
                k,
                n,
                pass: pass.as_ref().map(|p| p.as_str()),
                iters,
            };
            let r = container::lock(&inp, &mut OsRng).unwrap_or_else(|e| die(&e.to_string()));
            write_new(
                &out,
                container::container_text(&r.container).as_bytes(),
                flag(&a, "--force"),
                false,
            );
            for s in r.shards {
                println!("{s}");
            }
            eprintln!("Wadah ditulis ke {out}. Simpan tiap shard di tempat berbeda.");
        }
        Some("unlock") => {
            let inf = opt(&a, "--in").unwrap_or_else(|| die("--in wajib"));
            let sf = opt(&a, "--shards").unwrap_or_else(|| die("--shards wajib"));
            let text = read_text(&inf, MAX_CONTAINER_TEXT);
            let st = Zeroizing::new(read_text(&sf, MAX_SHARDS));
            let shards: Vec<String> = st.split_ascii_whitespace().map(String::from).collect();
            let pass = read_pass(&a).unwrap_or_else(|| Zeroizing::new(String::new()));
            let o = container::unlock_text(&text, &shards, &pass)
                .unwrap_or_else(|e| die(&e.to_string()));
            match opt(&a, "--out") {
                Some(f) => {
                    write_new(&f, &o.content, flag(&a, "--force"), true);
                    eprintln!("OK: {} byte ditulis ke {f}", o.content.len());
                }
                None if !o.is_file => print!("{}", String::from_utf8_lossy(&o.content)),
                None => die(&format!(
                    "data berupa berkas \"{}\"; beri --out",
                    o.name.escape_default()
                )),
            }
        }
        Some("info") => {
            let inf = opt(&a, "--in").unwrap_or_else(|| die("--in wajib"));
            let text = read_text(&inf, MAX_CONTAINER_TEXT);
            let bytes =
                container::container_from_text(&text).unwrap_or_else(|e| die(&e.to_string()));
            let i = container::inspect(&bytes).unwrap_or_else(|e| die(&e.to_string()));
            println!(
                "butuh {} dari {} shard; sandi: {}; iterasi: {}; ukuran: {} byte",
                i.k,
                i.n,
                if i.has_pass { "ya" } else { "tidak" },
                i.iters,
                i.size
            );
        }
        Some("totp") => {
            let at = opt(&a, "--at").map_or_else(
                || {
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs())
                },
                |v| v.parse().unwrap_or_else(|_| die("--at")),
            );
            let o = match (opt(&a, "--uri"), opt(&a, "--secret")) {
                (Some(u), None) => totp::parse_otpauth(&u).unwrap_or_else(|e| die(&e.to_string())),
                (None, Some(sec)) => totp::Otp {
                    label: String::new(),
                    issuer: String::new(),
                    algo: opt(&a, "--algo").map_or(totp::Algo::Sha1, |v| {
                        totp::Algo::parse(&v).unwrap_or_else(|| die("--algo"))
                    }),
                    digits: opt(&a, "--digits")
                        .map_or(6, |v| v.parse().unwrap_or_else(|_| die("--digits"))),
                    period: opt(&a, "--period")
                        .map_or(30, |v| v.parse().unwrap_or_else(|_| die("--period"))),
                    secret: totp::base32_decode(&sec).unwrap_or_else(|e| die(&e.to_string())),
                },
                _ => die("beri tepat satu dari --uri atau --secret"),
            };
            if !(6..=8).contains(&o.digits)
                || !(10..=300).contains(&o.period)
                || o.secret.len() < 10
            {
                die("parameter di luar batas (digits 6-8, period 10-300, secret >= 10 byte)");
            }
            println!(
                "{} ({} detik lagi)",
                totp::totp(&o, at),
                o.period - at % o.period
            );
        }
        Some("totp-vectors") => totp::run_cli(&a[1..]).unwrap_or_else(|e| die(&e)),
        Some("table") => gf::table_rows().iter().for_each(|r| println!("{r}")),
        Some("vectors") => vectors::run_cli(&a[1..]).unwrap_or_else(|e| die(&e)),
        _ => {
            eprintln!("{USAGE}");
            exit(2)
        }
    }
}
