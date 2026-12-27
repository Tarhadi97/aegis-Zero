//! Wadah AEGIS3 (spec bagian 6-7): lock dan unlock.
use crate::payload::{self, Opened};
use crate::shamir;
use crate::shard::{self, Shard};
use crate::util::{Rng, b64dec, b64enc, is_ws};
use crate::{Code, Result, err};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha512;
use subtle::ConstantTimeEq;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

pub const DEFAULT_ITERS: u32 = 1_000_000;
pub const MAX_ITERS: u32 = 10_000_000;
const MAX_CT: usize = (1 << 27) + 16;

pub struct LockInput<'a> {
    pub is_file: bool,
    pub name: &'a str,
    pub content: &'a [u8],
    pub k: usize,
    pub n: usize,
    pub pass: Option<&'a str>,
    pub iters: Option<u32>,
}

pub struct Locked {
    pub container: Vec<u8>,
    pub shards: Vec<String>,
}

#[derive(Debug)]
pub struct Info {
    pub k: u8,
    pub n: u8,
    pub has_pass: bool,
    pub iters: u32,
    pub size: usize,
}

struct Keys {
    ek: Zeroizing<[u8; 32]>,
    commit: [u8; 64],
}

fn derive(s: &[u8; 32], pass: Option<&str>, salt: &[u8], iters: u32, h: &[u8]) -> Result<Keys> {
    let mut ikm = Zeroizing::new(s.to_vec());
    if let Some(p) = pass {
        let norm: Zeroizing<String> = Zeroizing::new(p.nfkc().collect());
        let mut pk = Zeroizing::new([0u8; 64]);
        pbkdf2::pbkdf2_hmac::<Sha512>(norm.as_bytes(), salt, iters, &mut *pk);
        ikm.extend_from_slice(&*pk);
    }
    let hk = Hkdf::<Sha512>::new(Some(salt), &ikm);
    let mut ek = Zeroizing::new([0u8; 32]);
    let mut ck = Zeroizing::new([0u8; 64]);
    let info = |label: &[u8]| [label, h].concat();
    hk.expand(&info(b"AEGIS3v2/enc"), &mut *ek)
        .or_else(|_| err(Code::Params, "hkdf"))?;
    hk.expand(&info(b"AEGIS3v2/commit"), &mut *ck)
        .or_else(|_| err(Code::Params, "hkdf"))?;
    let mut mac =
        <Hmac<Sha512> as Mac>::new_from_slice(&*ck).or_else(|_| err(Code::Params, "hmac"))?;
    mac.update(h);
    let commit: [u8; 64] = mac.finalize().into_bytes().into();
    Ok(Keys { ek, commit })
}

pub fn lock(inp: &LockInput, rng: &mut dyn Rng) -> Result<Locked> {
    let (k, n) = (inp.k, inp.n);
    if k < 2 || n < k || n > 255 {
        return err(Code::Params, "syarat 2 <= k <= n <= 255");
    }
    let pass = inp.pass.filter(|p| !p.is_empty());
    let iters = match pass {
        Some(_) => inp.iters.unwrap_or(DEFAULT_ITERS),
        None => 0,
    };
    if pass.is_some() && !(1..=MAX_ITERS).contains(&iters) {
        return err(Code::Params, "iterasi tidak valid");
    }
    let pl = Zeroizing::new(payload::build(inp.is_file, inp.name, inp.content)?);
    let mut s = Zeroizing::new([0u8; 32]);
    rng.fill(&mut *s)?;
    let ys = shamir::split(&s, k, n, rng)?;
    // Buffer awal nol langsung diisi rng (OsRng di CLI, getRandomValues di JS): bukan nilai tetap.
    // Dijaga tes id_salt_nonce_selalu_acak_dan_tidak_nol.
    let (mut id, mut salt, mut nonce) = ([0u8; 8], [0u8; 16], [0u8; 12]);
    rng.fill(&mut id)?;
    rng.fill(&mut salt)?;
    rng.fill(&mut nonce)?;
    let mut h = [0u8; 48];
    h[0..4].copy_from_slice(b"AEG3");
    h[4] = 2;
    h[5] = pass.is_some() as u8;
    h[6] = k as u8;
    h[7] = n as u8;
    h[8..12].copy_from_slice(&iters.to_be_bytes());
    h[12..20].copy_from_slice(&id);
    h[20..36].copy_from_slice(&salt);
    h[36..48].copy_from_slice(&nonce);
    let keys = derive(&s, pass, &salt, iters, &h)?;
    let cipher = Aes256Gcm::new_from_slice(&*keys.ek).or_else(|_| err(Code::Params, "kunci"))?;
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: pl.as_slice(),
                aad: &h,
            },
        )
        .or_else(|_| err(Code::Params, "enkripsi gagal"))?;
    let mut container = Vec::with_capacity(112 + ct.len());
    container.extend_from_slice(&h);
    container.extend_from_slice(&keys.commit);
    container.extend_from_slice(&ct);
    let shards = ys
        .iter()
        .enumerate()
        .map(|(i, y)| {
            shard::format(&Shard {
                k: k as u8,
                x: (i + 1) as u8,
                id,
                data: *y,
            })
        })
        .collect();
    Ok(Locked { container, shards })
}

struct Parsed<'a> {
    h: &'a [u8],
    k: u8,
    n: u8,
    iters: u32,
    has_pass: bool,
    id: [u8; 8],
    salt: [u8; 16],
    nonce: [u8; 12],
    commit: [u8; 64],
    ct: &'a [u8],
}

fn parse_container(u: &[u8]) -> Result<Parsed<'_>> {
    if u.len() < 192 || u.len() > MAX_CT + 112 {
        return err(Code::Format, "panjang wadah");
    }
    if &u[0..4] != b"AEG3" || u[4] != 2 || (u[5] & 254) != 0 {
        return err(Code::Format, "magic atau versi");
    }
    let (k, n) = (u[6], u[7]);
    let iters = u32::from_be_bytes([u[8], u[9], u[10], u[11]]);
    let has_pass = u[5] & 1 == 1;
    if k < 2 || n < k {
        return err(Code::Format, "k atau n");
    }
    let ok_iters = if has_pass {
        (1..=MAX_ITERS).contains(&iters)
    } else {
        iters == 0
    };
    if !ok_iters {
        return err(Code::Format, "iterasi");
    }
    Ok(Parsed {
        h: &u[0..48],
        k,
        n,
        iters,
        has_pass,
        id: u[12..20].try_into().unwrap_or([0; 8]),
        salt: u[20..36].try_into().unwrap_or([0; 16]),
        nonce: u[36..48].try_into().unwrap_or([0; 12]),
        commit: u[48..112].try_into().unwrap_or([0; 64]),
        ct: &u[112..],
    })
}

pub fn inspect(u: &[u8]) -> Result<Info> {
    let p = parse_container(u)?;
    Ok(Info {
        k: p.k,
        n: p.n,
        has_pass: p.has_pass,
        iters: p.iters,
        size: u.len(),
    })
}

pub fn container_text(u: &[u8]) -> String {
    format!("AEGIS3:{}", b64enc(u))
}

pub fn container_from_text(t: &str) -> Result<Vec<u8>> {
    let s: String = t.chars().filter(|&c| !is_ws(c)).collect();
    match s.strip_prefix("AEGIS3:") {
        Some(rest) => b64dec(rest),
        None => err(Code::Format, "awalan AEGIS3: tidak ada"),
    }
}

pub fn unlock_text(t: &str, shards: &[String], pass: &str) -> Result<Opened> {
    unlock(&container_from_text(t)?, shards, pass)
}

pub fn unlock(u: &[u8], shards: &[String], pass: &str) -> Result<Opened> {
    let c = parse_container(u)?;
    let sh: Vec<Shard> = shards
        .iter()
        .map(|s| shard::parse(s))
        .collect::<Result<_>>()?;
    if sh
        .iter()
        .any(|s| s.k != c.k || !bool::from(s.id.ct_eq(&c.id)))
    {
        return err(Code::Mismatch, "shard bukan milik data ini");
    }
    let mut seen = [false; 256];
    for s in &sh {
        if seen[s.x as usize] {
            return err(Code::Dup, "shard ganda");
        }
        seen[s.x as usize] = true;
    }
    if sh.len() < c.k as usize {
        return err(Code::Few, "shard kurang");
    }
    if c.has_pass && pass.is_empty() {
        return err(Code::Pass, "perlu sandi");
    }
    if !c.has_pass && !pass.is_empty() {
        return err(Code::Params, "data ini tidak memakai sandi");
    }
    let pts: Vec<(u8, [u8; 32])> = sh
        .iter()
        .take(c.k as usize)
        .map(|s| (s.x, s.data))
        .collect();
    let s = Zeroizing::new(shamir::combine(&pts));
    let keys = derive(&s, c.has_pass.then_some(pass), &c.salt, c.iters, c.h)?;
    if !bool::from(keys.commit.ct_eq(&c.commit)) {
        return err(Code::Auth, "gagal membuka");
    }
    let cipher =
        Aes256Gcm::new_from_slice(&*keys.ek).or_else(|_| err(Code::Auth, "gagal membuka"))?;
    let pt = cipher
        .decrypt(
            Nonce::from_slice(&c.nonce),
            Payload {
                msg: c.ct,
                aad: c.h,
            },
        )
        .or_else(|_| err(Code::Auth, "gagal membuka"))?;
    let pt = Zeroizing::new(pt);
    payload::parse(&pt)
}
