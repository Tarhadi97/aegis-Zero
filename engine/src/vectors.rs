//! Pembuat dan pemeriksa vektor uji silang. Format berkas ada di `spec/FORMAT.md` dan tools/.
use crate::container::{self, LockInput};
use crate::payload::Opened;
use crate::shard::{self, Shard};
use crate::util::{Rng, SplitMix, TapeRng, crc32, hex, unhex};
use std::fs;

type R<T> = std::result::Result<T, String>;

fn dash(s: &str) -> String {
    if s.is_empty() { "-".into() } else { s.into() }
}
fn undash(s: &str) -> &str {
    if s == "-" { "" } else { s }
}
fn hex_str(s: &str) -> R<String> {
    let b = unhex(undash(s)).map_err(|e| e.to_string())?;
    String::from_utf8(b).map_err(|_| "UTF-8 salah".to_string())
}

const NAMES: [&str; 4] = ["", "catatan.txt", "ünï-çødé.bin", "NAMA255"];
const PASSES: [&str; 6] = [
    "sandi",
    "café",
    "cafe\u{301}",
    "ＡＢＣ１２３",
    "pässwörd-日本語-🔐",
    "panjang-sekali-0123456789-abcdefghijklmnopqrstuvwxyz-ABCDEFGHIJKLMNOPQRSTUVWXYZ",
];
const GLYPHS: [char; 14] = [
    'a', 'b', 'Z', ' ', '\n', 'é', 'ñ', '日', '本', '🙂', 'ß', '0', '9', '-',
];

fn tape_len(k: usize) -> usize {
    32 + 32 * (k - 1) + 36
}

fn pick_len(r: &mut SplitMix) -> usize {
    const L: [usize; 14] = [0, 1, 2, 31, 32, 57, 58, 59, 64, 65, 127, 128, 200, 1000];
    if r.below(4) == 0 {
        r.below(5000) as usize
    } else {
        L[r.below(14) as usize]
    }
}

pub struct Spec {
    pub k: usize,
    pub n: usize,
    pub iters: u32,
    pub pass: Option<String>,
    pub is_file: bool,
    pub name: String,
    pub content: Vec<u8>,
    pub tape: Vec<u8>,
}

fn random_spec(r: &mut SplitMix) -> Spec {
    let k = 2 + r.below(5) as usize;
    let n = k + r.below(4) as usize;
    let is_file = r.below(2) == 1;
    let name = if is_file {
        let s = NAMES[r.below(4) as usize];
        if s == "NAMA255" {
            "n".repeat(255)
        } else {
            s.to_string()
        }
    } else {
        String::new()
    };
    let len = pick_len(r);
    let content = if is_file {
        r.bytes(len)
    } else {
        (0..len.min(400))
            .map(|_| GLYPHS[r.below(14) as usize])
            .collect::<String>()
            .into_bytes()
    };
    let (pass, iters) = if r.below(2) == 1 {
        (
            Some(PASSES[r.below(6) as usize].to_string()),
            1 + r.below(3000) as u32,
        )
    } else {
        (None, 0)
    };
    Spec {
        k,
        n,
        iters,
        pass,
        is_file,
        name,
        content,
        tape: r.bytes(tape_len(k)),
    }
}

pub fn lock_spec(s: &Spec) -> R<(String, Vec<String>)> {
    let mut t = TapeRng::new(s.tape.clone());
    let inp = LockInput {
        is_file: s.is_file,
        name: &s.name,
        content: &s.content,
        k: s.k,
        n: s.n,
        pass: s.pass.as_deref(),
        iters: (s.iters > 0).then_some(s.iters),
    };
    let r = container::lock(&inp, &mut t).map_err(|e| e.to_string())?;
    if t.consumed() != s.tape.len() {
        return Err("pita tidak habis terpakai".into());
    }
    Ok((container::container_text(&r.container), r.shards))
}

fn line_of(s: &Spec, c: &str, shards: &[String]) -> String {
    let pass = s.pass.as_deref().unwrap_or("");
    let mut f = vec![
        s.k.to_string(),
        s.n.to_string(),
        s.iters.to_string(),
        dash(&hex(pass.as_bytes())),
        (if s.is_file { "f" } else { "t" }).to_string(),
        dash(&hex(s.name.as_bytes())),
        dash(&hex(&s.content)),
        hex(&s.tape),
        c.to_string(),
    ];
    f.extend(shards.iter().cloned());
    f.join(" ")
}

fn check_open(o: &Opened, s: &Spec) -> R<()> {
    if o.is_file != s.is_file || o.name != s.name || o.content != s.content {
        return Err("isi hasil buka berbeda".into());
    }
    Ok(())
}

fn verify_line(line: &str) -> R<()> {
    let f: Vec<&str> = line.split(' ').collect();
    if f.len() < 10 {
        return Err("baris terlalu pendek".into());
    }
    let num = |i: usize| f[i].parse::<usize>().map_err(|_| "angka salah".to_string());
    let (k, n, iters) = (num(0)?, num(1)?, num(2)? as u32);
    let pass_s = hex_str(f[3])?;
    let is_file = f[4] == "f";
    let spec = Spec {
        k,
        n,
        iters,
        pass: (iters > 0).then_some(pass_s.clone()),
        is_file,
        name: hex_str(f[5])?,
        content: unhex(undash(f[6])).map_err(|e| e.to_string())?,
        tape: unhex(f[7]).map_err(|e| e.to_string())?,
    };
    if f.len() != 9 + n {
        return Err("jumlah shard salah".into());
    }
    let (c, shards) = lock_spec(&spec)?;
    if c != f[8] {
        return Err("wadah berbeda".into());
    }
    for (i, s) in shards.iter().enumerate() {
        if s != f[9 + i] {
            return Err(format!("shard {} berbeda", i + 1));
        }
    }
    let ps = pass_s.as_str();
    let given: Vec<String> = f[9..].iter().map(|s| s.to_string()).collect();
    for sub in [given[..k].to_vec(), given[n - k..].to_vec(), given.clone()] {
        let o = container::unlock_text(f[8], &sub, if iters > 0 { ps } else { "" })
            .map_err(|e| e.to_string())?;
        check_open(&o, &spec)?;
    }
    Ok(())
}

// ---------- kasus unlock ----------
struct Case {
    name: String,
    container: String,
    shards: Vec<String>,
    pass: String,
    want: Option<&'static str>, // kode yang dituntut spec, jika spec menentukannya
}

fn outcome(c: &Case) -> String {
    match container::unlock_text(&c.container, &c.shards, &c.pass) {
        Ok(o) => format!("ok:{}", dash(&hex(&o.content))),
        Err(e) => format!("err:{}", e.code.name()),
    }
}

fn mutate_shard(s: &str, f: impl Fn(&mut Shard)) -> String {
    let mut sh = shard::parse(s).expect("shard valid");
    f(&mut sh);
    shard::format(&sh)
}

fn flip_hex_char(s: &str, at: usize) -> String {
    let mut b = s.as_bytes().to_vec();
    b[at] = if b[at] == b'0' { b'1' } else { b'0' };
    String::from_utf8(b).unwrap_or_default()
}

fn bases() -> Vec<Spec> {
    let mut r = SplitMix(7);
    let mk = |r: &mut SplitMix,
              k: usize,
              n: usize,
              pass: Option<&str>,
              iters: u32,
              is_file: bool,
              name: &str,
              len: usize| Spec {
        k,
        n,
        iters,
        pass: pass.map(String::from),
        is_file,
        name: name.to_string(),
        content: if is_file {
            r.bytes(len)
        } else {
            "halo dunia é 日本".repeat(len).into_bytes()
        },
        tape: r.bytes(tape_len(k)),
    };
    vec![
        mk(&mut r, 2, 3, None, 0, false, "", 1),
        mk(&mut r, 3, 5, None, 0, true, "a.bin", 300),
        mk(&mut r, 2, 2, Some("kata-sandi"), 7, false, "", 3),
        mk(&mut r, 4, 6, Some("pässwörd"), 3, true, "ü.dat", 100),
        mk(&mut r, 5, 5, None, 0, false, "", 20),
    ]
}

pub fn gen_cases(seed: u64) -> R<Vec<String>> {
    let mut rng = SplitMix(seed);
    let bs = bases();
    let locked: Vec<(String, Vec<String>)> = bs.iter().map(lock_spec).collect::<R<_>>()?;
    let mut out = Vec::new();
    for (bi, b) in bs.iter().enumerate() {
        let (c, sh) = &locked[bi];
        let (oc, osh) = &locked[(bi + 1) % bs.len()];
        let pw = b.pass.clone().unwrap_or_default();
        let mut cases: Vec<Case> = Vec::new();
        let mut add = |name: &str,
                       container: &str,
                       shards: Vec<String>,
                       pass: &str,
                       want: Option<&'static str>| {
            cases.push(Case {
                name: format!("b{bi}-{name}"),
                container: container.to_string(),
                shards,
                pass: pass.to_string(),
                want,
            });
        };
        let (k, n) = (b.k, b.n);
        add("ok-first-k", c, sh[..k].to_vec(), &pw, Some("ok"));
        add("ok-last-k", c, sh[n - k..].to_vec(), &pw, Some("ok"));
        add("ok-all", c, sh.clone(), &pw, Some("ok"));
        add("few", c, sh[..k - 1].to_vec(), &pw, Some("err:FEW"));
        add("dup", c, vec![sh[0].clone(); k], &pw, Some("err:DUP"));
        add(
            "bad-crc",
            c,
            [vec![flip_hex_char(&sh[0], 30)], sh[1..k].to_vec()].concat(),
            &pw,
            Some("err:SHARD"),
        );
        add(
            "forged-data",
            c,
            [
                vec![mutate_shard(&sh[0], |s| s.data[0] ^= 1)],
                sh[1..k].to_vec(),
            ]
            .concat(),
            &pw,
            Some("err:AUTH"),
        );
        add(
            "foreign",
            c,
            [vec![osh[0].clone()], sh[1..k].to_vec()].concat(),
            &pw,
            Some("err:MISMATCH"),
        );
        add(
            "wrong-k",
            c,
            [vec![mutate_shard(&sh[0], |s| s.k += 1)], sh[1..k].to_vec()].concat(),
            &pw,
            Some("err:MISMATCH"),
        );
        add(
            "junk-shard",
            c,
            vec!["halo".to_string(); k],
            &pw,
            Some("err:SHARD"),
        );
        add(
            "extra-bad",
            c,
            [sh[..k].to_vec(), vec![flip_hex_char(&sh[0], 30)]].concat(),
            &pw,
            Some("err:SHARD"),
        );
        add(
            "shard-from-other-container-only",
            oc,
            sh[..k].to_vec(),
            &pw,
            Some("err:MISMATCH"),
        );
        if b.pass.is_some() {
            add("wrong-pass", c, sh[..k].to_vec(), "salah", Some("err:AUTH"));
            add("no-pass", c, sh[..k].to_vec(), "", Some("err:PASS"));
        } else {
            add(
                "unneeded-pass",
                c,
                sh[..k].to_vec(),
                "x",
                Some("err:PARAMS"),
            );
        }
        let bytes = container::container_from_text(c).map_err(|e| e.to_string())?;
        let last = bytes.len() - 1;
        for off in [
            0usize, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 19, 20, 35, 36, 47, 48, 79, 80, 111, 112, last,
        ] {
            let mut m = bytes.clone();
            m[off] ^= 1;
            let want = match off {
                0..=5 => Some("err:FORMAT"),
                12..=19 => Some("err:MISMATCH"),
                20..=111 => Some("err:AUTH"),
                o if o >= 112 => Some("err:AUTH"),
                _ => None,
            };
            add(
                &format!("flip-{off}"),
                &container::container_text(&m),
                sh[..k].to_vec(),
                &pw,
                want,
            );
        }
        let mut m = bytes.clone();
        m[5] ^= 8;
        add(
            "reserved-flag",
            &container::container_text(&m),
            sh[..k].to_vec(),
            &pw,
            Some("err:FORMAT"),
        );
        add(
            "trunc-1",
            &container::container_text(&bytes[..last]),
            sh[..k].to_vec(),
            &pw,
            Some(if last >= 192 {
                "err:AUTH"
            } else {
                "err:FORMAT"
            }),
        );
        add(
            "trunc-100",
            &container::container_text(&bytes[..100]),
            sh[..k].to_vec(),
            &pw,
            Some("err:FORMAT"),
        );
        let mut e = bytes.clone();
        e.push(0);
        add(
            "extend-1",
            &container::container_text(&e),
            sh[..k].to_vec(),
            &pw,
            Some("err:AUTH"),
        );
        add(
            "no-prefix",
            &c[7..],
            sh[..k].to_vec(),
            &pw,
            Some("err:FORMAT"),
        );
        add(
            "bad-b64",
            "AEGIS3:!!!!",
            sh[..k].to_vec(),
            &pw,
            Some("err:FORMAT"),
        );
        add(
            "spaces-ok",
            &format!("  {} ", c.replace("A", "A \t")),
            sh[..k].to_vec(),
            &pw,
            Some("ok"),
        );
        let cut = c.len() - 1 - (rng.below(3) as usize);
        let mut alt = c.clone().into_bytes();
        alt[cut] = if alt[cut] == b'A' { b'B' } else { b'A' };
        add(
            "tail-char",
            &String::from_utf8(alt).unwrap_or_default(),
            sh[..k].to_vec(),
            &pw,
            None,
        );
        for case in cases {
            let got = outcome(&case);
            if let Some(w) = case.want {
                let okw = if w == "ok" {
                    got.starts_with("ok:")
                } else {
                    got == w
                };
                if !okw {
                    return Err(format!(
                        "{}: spec menuntut {w}, Rust memberi {got}",
                        case.name
                    ));
                }
            }
            let sh_s = case.shards.join(",");
            let pass = dash(&hex(case.pass.as_bytes()));
            out.push(format!(
                "{}|{}|{}|{}|{}",
                case.name, case.container, sh_s, pass, got
            ));
        }
    }
    Ok(out)
}

fn verify_cases(text: &str) -> R<usize> {
    let mut n = 0;
    for line in text.lines().filter(|l| !l.is_empty()) {
        let f: Vec<&str> = line.split('|').collect();
        if f.len() != 5 {
            return Err(format!("baris rusak: {line:.40}"));
        }
        let case = Case {
            name: f[0].to_string(),
            container: f[1].to_string(),
            shards: f[2].split(',').map(String::from).collect(),
            pass: hex_str(f[3])?,
            want: None,
        };
        let got = outcome(&case);
        if got != f[4] {
            return Err(format!("{}: diharapkan {}, didapat {}", f[0], f[4], got));
        }
        n += 1;
    }
    Ok(n)
}

// ---------- kasus shard ----------
fn raw_shard(k: &str, x: &str, kb: u8, xb: u8, id: &[u8], data: &[u8]) -> String {
    let mut body = vec![kb, xb];
    body.extend_from_slice(id);
    body.extend_from_slice(data);
    format!(
        "AEGIS3S:{k}:{x}:{}:{}:{}",
        hex(id),
        hex(data),
        hex(&crc32(&body).to_be_bytes())
    )
}

pub fn gen_shard_cases(seed: u64) -> Vec<String> {
    let mut r = SplitMix(seed);
    let mut out = Vec::new();
    for _ in 0..40 {
        let k = 2 + r.below(254) as u8;
        let x = 1 + r.below(255) as u8;
        let (id, data) = (r.bytes(8), r.bytes(32));
        let s = Shard {
            k,
            x,
            id: id.clone().try_into().unwrap_or([0; 8]),
            data: data.clone().try_into().unwrap_or([0; 32]),
        };
        let good = shard::format(&s);
        out.push(format!("ok {good}"));
        out.push(format!("ok AEGIS3S{}", good[7..].to_uppercase()));
        out.push(format!("bad {}", good.replace("AEGIS3S", "aegis3s")));
        out.push(format!("bad {good}:00"));
        out.push(format!("bad {}", good.rsplitn(2, ':').last().unwrap_or("")));
        out.push(format!("bad {}", good.replacen(':', ";", 1)));
        for at in [10usize, good.len() / 2, good.len() - 1] {
            out.push(format!(
                "bad {}",
                flip_hex_char(&good, at.min(good.len() - 1))
            ));
        }
        let kx = |ks: &str, xs: &str, kb: u8, xb: u8| raw_shard(ks, xs, kb, xb, &id, &data);
        out.push(format!("bad {}", kx("1", "1", 1, 1)));
        out.push(format!("bad {}", kx("0", "1", 0, 1)));
        out.push(format!("bad {}", kx("256", "1", 0, 1)));
        out.push(format!("bad {}", kx("3", "0", 3, 0)));
        out.push(format!("bad {}", kx("3", "256", 3, 0)));
        out.push(format!("bad {}", kx("03", "1", 3, 1)));
        out.push(format!("bad {}", kx("+3", "1", 3, 1)));
        out.push(format!("bad {}", kx("3", "٣", 3, 3)));
        out.push(format!("bad {}", kx("3.0", "1", 3, 1)));
        out.push(format!("ok {}", kx("255", "255", 255, 255)));
        out.push(format!("ok {}", kx("2", "1", 2, 1)));
    }
    out.push("bad ".to_string());
    out.push("bad halo".to_string());
    out.push("bad AEGIS1S:3:1:ab".to_string());
    out
}

fn verify_shard_cases(text: &str) -> R<usize> {
    let mut n = 0;
    for line in text.lines() {
        let (tag, s) = line.split_once(' ').ok_or("baris rusak")?;
        let got = shard::parse(s).is_ok();
        if got != (tag == "ok") {
            return Err(format!("shard {:.60}: diharapkan {tag}", s));
        }
        n += 1;
    }
    Ok(n)
}

pub fn run_cli(a: &[String]) -> R<()> {
    let num = |i: usize| {
        a.get(i)
            .and_then(|v| v.parse::<u64>().ok())
            .ok_or("angka kurang".to_string())
    };
    let file = |i: usize| -> R<String> {
        let p = a.get(i).ok_or("berkas kurang")?;
        fs::read_to_string(p).map_err(|e| format!("{p}: {e}"))
    };
    match a.first().map(String::as_str) {
        Some("gen") => {
            let mut r = SplitMix(num(2)?);
            for _ in 0..num(1)? {
                let s = random_spec(&mut r);
                let (c, sh) = lock_spec(&s)?;
                println!("{}", line_of(&s, &c, &sh));
            }
        }
        Some("verify") => {
            let t = file(1)?;
            let mut n = 0;
            for (i, l) in t.lines().enumerate() {
                verify_line(l).map_err(|e| format!("baris {}: {e}", i + 1))?;
                n += 1;
            }
            println!("OK: {n} vektor cocok (Rust)");
        }
        Some("cases-gen") => gen_cases(num(1)?)?.iter().for_each(|l| println!("{l}")),
        Some("cases-verify") => {
            println!("OK: {} kasus buka cocok (Rust)", verify_cases(&file(1)?)?)
        }
        Some("shards-gen") => gen_shard_cases(num(1)?)
            .iter()
            .for_each(|l| println!("{l}")),
        Some("shards-verify") => println!(
            "OK: {} kasus shard cocok (Rust)",
            verify_shard_cases(&file(1)?)?
        ),
        _ => return Err("perintah vectors tidak dikenal".into()),
    }
    Ok(())
}

#[allow(dead_code)]
fn _use(_: &mut dyn Rng) {}
