//! Pengesah TOTP (RFC 6238 / HOTP RFC 4226) dan pengurai URI otpauth. Spesifikasi: spec/TOTP.md.
use crate::util::{SplitMix, hex, unhex};
use crate::{Code, Result, err};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use std::fs;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algo {
    Sha1,
    Sha256,
    Sha512,
}

impl Algo {
    pub fn name(self) -> &'static str {
        match self {
            Algo::Sha1 => "SHA1",
            Algo::Sha256 => "SHA256",
            Algo::Sha512 => "SHA512",
        }
    }
    pub fn parse(s: &str) -> Option<Algo> {
        match s.to_ascii_uppercase().as_str() {
            "SHA1" => Some(Algo::Sha1),
            "SHA256" => Some(Algo::Sha256),
            "SHA512" => Some(Algo::Sha512),
            _ => None,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Otp {
    pub label: String,
    pub issuer: String,
    pub algo: Algo,
    pub digits: u32,
    pub period: u64,
    pub secret: Vec<u8>,
}

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Base32 longgar untuk masukan pengguna: abaikan spasi, tab, CR, LF, '-' dan '=' di ujung; huruf kecil boleh.
pub fn base32_decode(s: &str) -> Result<Vec<u8>> {
    let cleaned: String = s
        .chars()
        .filter(|c| !matches!(c, ' ' | '\t' | '\r' | '\n' | '-'))
        .collect();
    let body = cleaned.trim_end_matches('=').to_ascii_uppercase();
    if body.is_empty() || matches!(body.len() % 8, 1 | 3 | 6) {
        return err(Code::Format, "panjang base32 salah");
    }
    let (mut acc, mut bits, mut out) = (0u32, 0u32, Vec::new());
    for c in body.bytes() {
        let v = match B32.iter().position(|&x| x == c) {
            Some(v) => v as u32,
            None => return err(Code::Format, "karakter base32 salah"),
        };
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Ok(out)
}

fn mac(algo: Algo, key: &[u8], msg: &[u8]) -> Vec<u8> {
    macro_rules! run {
        ($h:ty) => {{
            let mut m =
                <Hmac<$h> as Mac>::new_from_slice(key).expect("HMAC menerima kunci apa pun");
            m.update(msg);
            m.finalize().into_bytes().to_vec()
        }};
    }
    match algo {
        Algo::Sha1 => run!(Sha1),
        Algo::Sha256 => run!(Sha256),
        Algo::Sha512 => run!(Sha512),
    }
}

pub fn hotp(secret: &[u8], algo: Algo, counter: u64, digits: u32) -> String {
    let m = mac(algo, secret, &counter.to_be_bytes());
    let off = (m[m.len() - 1] & 15) as usize;
    let bin = u32::from_be_bytes([m[off] & 0x7f, m[off + 1], m[off + 2], m[off + 3]]);
    let digits = digits.clamp(1, 9);
    let code = bin % 10u32.pow(digits);
    format!("{code:0width$}", width = digits as usize)
}

pub fn totp(o: &Otp, unix: u64) -> String {
    hotp(&o.secret, o.algo, unix / o.period.max(1), o.digits)
}

fn pct(s: &str) -> Result<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            if i + 3 > b.len() {
                return err(Code::Format, "persen tidak lengkap");
            }
            let h = std::str::from_utf8(&b[i + 1..i + 3])
                .map_err(|_| crate::Error::new(Code::Format, "persen"))?;
            if !h.bytes().all(|c| c.is_ascii_hexdigit()) {
                return err(Code::Format, "persen salah");
            }
            out.push(
                u8::from_str_radix(h, 16).map_err(|_| crate::Error::new(Code::Format, "persen"))?,
            );
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).or_else(|_| err(Code::Format, "UTF-8 tidak valid"))
}

pub fn parse_otpauth(uri: &str) -> Result<Otp> {
    let rest = match uri.strip_prefix("otpauth://") {
        Some(r) => r,
        None => return err(Code::Format, "bukan URI otpauth://"),
    };
    let rest = rest.split('#').next().unwrap_or("");
    let (typ, tail) = match rest.split_once('/') {
        Some(x) => x,
        None => return err(Code::Format, "URI tidak lengkap"),
    };
    if typ != "totp" {
        return err(Code::Format, "hanya TOTP yang didukung");
    }
    let (label_raw, query) = tail.split_once('?').unwrap_or((tail, ""));
    let label = pct(label_raw)?;
    let mut params: Vec<(String, String)> = Vec::new();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        params.push((pct(k)?, pct(v)?));
    }
    let get = |name: &str| {
        params
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };
    let secret = match get("secret") {
        Some(s) => base32_decode(s)?,
        None => return err(Code::Format, "secret tidak ada"),
    };
    if secret.len() < 10 || secret.len() > 128 {
        return err(Code::Format, "panjang secret harus 10..128 byte");
    }
    let algo = match get("algorithm") {
        Some(a) => Algo::parse(a)
            .ok_or_else(|| crate::Error::new(Code::Format, "algoritma tidak dikenal"))?,
        None => Algo::Sha1,
    };
    let digits = match get("digits") {
        Some("6") | None => 6,
        Some("7") => 7,
        Some("8") => 8,
        Some(_) => return err(Code::Format, "digits harus 6, 7 atau 8"),
    };
    let period = match get("period") {
        None => 30,
        Some(p) if !p.is_empty() && p.len() <= 4 && p.bytes().all(|c| c.is_ascii_digit()) => {
            p.parse::<u64>().unwrap_or(0)
        }
        Some(_) => return err(Code::Format, "period salah"),
    };
    if !(10..=300).contains(&period) {
        return err(Code::Format, "period harus 10..300");
    }
    Ok(Otp {
        label,
        issuer: get("issuer").unwrap_or("").to_string(),
        algo,
        digits,
        period,
        secret,
    })
}

fn dash(s: &str) -> String {
    if s.is_empty() { "-".into() } else { s.into() }
}

pub fn describe(o: &Otp) -> String {
    format!(
        "ok:{}:{}:{}:{}:{}:{}",
        dash(&hex(o.label.as_bytes())),
        dash(&hex(o.issuer.as_bytes())),
        o.algo.name(),
        o.digits,
        o.period,
        hex(&o.secret)
    )
}

const URI_CASES: &[&str] = &[
    "otpauth://totp/Contoh:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Contoh",
    "otpauth://totp/alice?secret=jbsw y3dp-ehpk3pxp",
    "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP%3D%3D%3D%3D%3D%3D",
    "otpauth://totp/Contoh%3Aalice%40google.com?secret=JBSWY3DPEHPK3PXP&algorithm=SHA512&digits=8&period=60",
    "otpauth://totp/%C3%A9t%C3%A9?secret=JBSWY3DPEHPK3PXP&issuer=Caf%C3%A9",
    "otpauth://totp/?secret=JBSWY3DPEHPK3PXP",
    "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&secret=GEZDGNBVGY3TQOJQ",
    "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&algorithm=sha256&digits=7&period=45&foo=bar",
    "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP#frag",
    "otpauth://totp/a?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&period=30&digits=6&issuer=",
    "otpauth://hotp/a?secret=JBSWY3DPEHPK3PXP&counter=1",
    "otpauth://totp/a",
    "otpauth://totp/a?secret=",
    "otpauth://totp/a?secret=JBSWY3DPEHPK3PX1",
    "otpauth://totp/a?secret=JBSWY3DPEH",
    "otpauth://totp/a?secret=JBSWY3DPE",
    "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&algorithm=MD5",
    "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&digits=5",
    "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&digits=9",
    "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&period=0",
    "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&period=9",
    "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&period=301",
    "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&period=3x",
    "otpauth://totp/a%?secret=JBSWY3DPEHPK3PXP",
    "otpauth://totp/a%zz?secret=JBSWY3DPEHPK3PXP",
    "otpauth://totp/%ff?secret=JBSWY3DPEHPK3PXP",
    "OTPAUTH://totp/a?secret=JBSWY3DPEHPK3PXP",
    "otpauth-migration://offline?data=abc",
    "https://example.com/?secret=JBSWY3DPEHPK3PXP",
    "otpauth://totp",
    "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&digits=",
    "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&issuer=A%20B+C",
    "",
];

pub fn gen_uri_cases() -> Vec<String> {
    URI_CASES
        .iter()
        .map(|u| match parse_otpauth(u) {
            Ok(o) => format!("{u}|{}", describe(&o)),
            Err(_) => format!("{u}|err"),
        })
        .collect()
}

pub fn verify_uri_cases(text: &str) -> std::result::Result<usize, String> {
    let mut n = 0;
    for line in text.lines() {
        let (uri, want) = line.rsplit_once('|').ok_or("baris rusak")?;
        let got = match parse_otpauth(uri) {
            Ok(o) => describe(&o),
            Err(_) => "err".to_string(),
        };
        if got != want {
            return Err(format!(
                "{uri:.70}: diharapkan {want:.60}, didapat {got:.60}"
            ));
        }
        n += 1;
    }
    Ok(n)
}

pub fn gen_totp_lines(n: u64, seed: u64) -> Vec<String> {
    let mut r = SplitMix(seed);
    let times: [u64; 9] = [
        0,
        29,
        30,
        59,
        60,
        1_111_111_109,
        4_102_444_800,
        (1 << 32) + 5,
        253_402_300_799,
    ];
    let periods = [30u64, 60, 15, 10, 300, 45];
    (0..n)
        .map(|_| {
            let algo = [Algo::Sha1, Algo::Sha256, Algo::Sha512][r.below(3) as usize];
            let digits = 6 + r.below(3) as u32;
            let period = periods[r.below(6) as usize];
            let slen = 10 + r.below(55) as usize;
            let secret = r.bytes(slen);
            let unix = if r.below(3) == 0 {
                times[r.below(9) as usize]
            } else {
                r.below(5_000_000_000)
            };
            let o = Otp {
                label: String::new(),
                issuer: String::new(),
                algo,
                digits,
                period,
                secret,
            };
            format!(
                "{} {} {} {} {} {}",
                algo.name(),
                digits,
                period,
                hex(&o.secret),
                unix,
                totp(&o, unix)
            )
        })
        .collect()
}

pub fn verify_totp_lines(text: &str) -> std::result::Result<usize, String> {
    let mut n = 0;
    for line in text.lines().filter(|l| !l.is_empty()) {
        let f: Vec<&str> = line.split(' ').collect();
        if f.len() != 6 {
            return Err("baris rusak".into());
        }
        let algo = Algo::parse(f[0]).ok_or("algoritma")?;
        let o = Otp {
            label: String::new(),
            issuer: String::new(),
            algo,
            digits: f[1].parse().map_err(|_| "digits")?,
            period: f[2].parse().map_err(|_| "period")?,
            secret: unhex(f[3]).map_err(|e| e.to_string())?,
        };
        let unix: u64 = f[4].parse().map_err(|_| "unix")?;
        if totp(&o, unix) != f[5] {
            return Err(format!("baris {}: kode berbeda", n + 1));
        }
        n += 1;
    }
    Ok(n)
}

pub fn run_cli(a: &[String]) -> std::result::Result<(), String> {
    let file = |i: usize| -> std::result::Result<String, String> {
        let p = a.get(i).ok_or("berkas kurang")?;
        fs::read_to_string(p).map_err(|e| format!("{p}: {e}"))
    };
    let num = |i: usize| {
        a.get(i)
            .and_then(|v| v.parse::<u64>().ok())
            .ok_or("angka kurang".to_string())
    };
    match a.first().map(String::as_str) {
        Some("gen") => gen_totp_lines(num(1)?, num(2)?)
            .iter()
            .for_each(|l| println!("{l}")),
        Some("verify") => println!(
            "OK: {} kode TOTP cocok (Rust)",
            verify_totp_lines(&file(1)?)?
        ),
        Some("uri-gen") => gen_uri_cases().iter().for_each(|l| println!("{l}")),
        Some("uri-verify") => println!(
            "OK: {} kasus URI otpauth cocok (Rust)",
            verify_uri_cases(&file(1)?)?
        ),
        _ => return Err("perintah totp-vectors tidak dikenal".into()),
    }
    Ok(())
}
