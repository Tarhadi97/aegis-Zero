//! Muatan sebelum enkripsi (spec bagian 5), dengan pengisi PADME.
use crate::{Code, Result, err};

pub const MAX_PAYLOAD: usize = 1 << 26;

#[derive(Debug, PartialEq, Eq)]
pub struct Opened {
    pub is_file: bool,
    pub name: String,
    pub content: Vec<u8>,
}

fn ilog2(mut n: usize) -> u32 {
    let mut e = 0;
    while n > 1 {
        n /= 2;
        e += 1;
    }
    e
}

pub fn pad_len(l: usize) -> usize {
    if l <= 64 {
        return 64;
    }
    let e = ilog2(l);
    let s = ilog2(e as usize) + 1;
    let m = (1usize << (e - s)) - 1;
    (l + m) & !m
}

pub fn build(is_file: bool, name: &str, content: &[u8]) -> Result<Vec<u8>> {
    let nb: &[u8] = if is_file { name.as_bytes() } else { b"" };
    if nb.len() > 255 {
        return err(Code::Params, "nama terlalu panjang");
    }
    let l = 7 + nb.len() + content.len();
    if l > MAX_PAYLOAD {
        return err(Code::Limit, "data terlalu besar");
    }
    let mut out = vec![0u8; pad_len(l)];
    out[0] = is_file as u8;
    out[1] = (nb.len() >> 8) as u8;
    out[2] = (nb.len() & 255) as u8;
    out[3..3 + nb.len()].copy_from_slice(nb);
    out[3 + nb.len()..7 + nb.len()].copy_from_slice(&(content.len() as u32).to_be_bytes());
    out[7 + nb.len()..l].copy_from_slice(content);
    Ok(out)
}

pub fn parse(u: &[u8]) -> Result<Opened> {
    if u.len() < 64 || u.len() > MAX_PAYLOAD * 2 {
        return err(Code::Format, "panjang muatan");
    }
    let kind = u[0];
    if kind > 1 {
        return err(Code::Format, "jenis");
    }
    let nl = ((u[1] as usize) << 8) | u[2] as usize;
    if nl > 255 || (kind == 0 && nl != 0) || 7 + nl > u.len() {
        return err(Code::Format, "panjang nama");
    }
    let cl = u32::from_be_bytes([u[3 + nl], u[4 + nl], u[5 + nl], u[6 + nl]]) as usize;
    let l = 7 + nl + cl;
    if l > MAX_PAYLOAD || l > u.len() || u.len() != pad_len(l) {
        return err(Code::Format, "panjang isi");
    }
    if u[l..].iter().any(|&b| b != 0) {
        return err(Code::Format, "pengisi bukan nol");
    }
    let name = match std::str::from_utf8(&u[3..3 + nl]) {
        Ok(s) => s.to_string(),
        Err(_) => return err(Code::Format, "UTF-8 tidak valid"),
    };
    let content = u[7 + nl..l].to_vec();
    if kind == 0 && std::str::from_utf8(&content).is_err() {
        return err(Code::Format, "UTF-8 tidak valid");
    }
    Ok(Opened {
        is_file: kind == 1,
        name,
        content,
    })
}
