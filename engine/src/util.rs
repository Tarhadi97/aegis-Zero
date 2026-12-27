//! Hex, base64url kanonik, CRC-32, dan sumber acak (OS atau pita).
use crate::{Code, Result, err};

pub fn hex(b: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(D[(x >> 4) as usize] as char);
        s.push(D[(x & 15) as usize] as char);
    }
    s
}

fn nib(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

pub fn unhex(s: &str) -> Result<Vec<u8>> {
    let b = s.as_bytes();
    if b.len() % 2 == 1 {
        return err(Code::Format, "hex ganjil");
    }
    let mut out = Vec::with_capacity(b.len() / 2);
    for p in b.chunks(2) {
        match (nib(p[0]), nib(p[1])) {
            (Some(h), Some(l)) => out.push(h << 4 | l),
            _ => return err(Code::Format, "hex tidak valid"),
        }
    }
    Ok(out)
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn b64enc(u: &[u8]) -> String {
    let mut s = String::with_capacity(u.len().div_ceil(3) * 4);
    for c in u.chunks(3) {
        let (a, b, d) = (c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0));
        s.push(B64[(a >> 2) as usize] as char);
        s.push(B64[(((a & 3) << 4) | (b >> 4)) as usize] as char);
        if c.len() > 1 {
            s.push(B64[(((b & 15) << 2) | (d >> 6)) as usize] as char);
        }
        if c.len() > 2 {
            s.push(B64[(d & 63) as usize] as char);
        }
    }
    s
}

pub fn b64dec(s: &str) -> Result<Vec<u8>> {
    let bytes = s.as_bytes();
    if bytes.len() % 4 == 1 {
        return err(Code::Format, "base64 tidak valid");
    }
    let mut v = Vec::with_capacity(bytes.len());
    for &c in bytes {
        match B64.iter().position(|&x| x == c) {
            Some(p) if c < 128 => v.push(p as u8),
            _ => return err(Code::Format, "karakter tidak valid"),
        }
    }
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for q in v.chunks(4) {
        out.push((q[0] << 2) | (q[1] >> 4));
        if q.len() >= 3 {
            out.push(((q[1] & 15) << 4) | (q[2] >> 2));
        }
        if q.len() == 4 {
            out.push(((q[2] & 3) << 6) | q[3]);
        }
    }
    if b64enc(&out) != s {
        return err(Code::Format, "base64 tidak kanonik");
    }
    Ok(out)
}

pub fn crc32(u: &[u8]) -> u32 {
    let mut c = 0xffff_ffffu32;
    for &b in u {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 == 1 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
    }
    !c
}

pub fn is_ws(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

/// Sumber byte acak. Produksi: OS. Uji: pita tetap.
pub trait Rng {
    fn fill(&mut self, buf: &mut [u8]) -> Result<()>;
}

pub struct OsRng;

impl Rng for OsRng {
    fn fill(&mut self, buf: &mut [u8]) -> Result<()> {
        getrandom::getrandom(buf).or_else(|_| err(Code::Params, "sumber acak OS gagal"))
    }
}

pub struct TapeRng {
    tape: Vec<u8>,
    pos: usize,
}

impl TapeRng {
    pub fn new(tape: Vec<u8>) -> Self {
        TapeRng { tape, pos: 0 }
    }
    pub fn consumed(&self) -> usize {
        self.pos
    }
}

impl Rng for TapeRng {
    fn fill(&mut self, buf: &mut [u8]) -> Result<()> {
        if self.pos + buf.len() > self.tape.len() {
            return err(Code::Params, "pita acak habis");
        }
        buf.copy_from_slice(&self.tape[self.pos..self.pos + buf.len()]);
        self.pos += buf.len();
        Ok(())
    }
}

/// splitmix64, hanya untuk membuat vektor dan fuzz (bukan keamanan).
pub struct SplitMix(pub u64);

impl SplitMix {
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }
    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next_u64() as u8).collect()
    }
}
