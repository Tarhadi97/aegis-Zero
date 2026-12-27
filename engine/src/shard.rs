//! Format shard teks (spec bagian 4).
use crate::util::{crc32, hex, is_ws, unhex};
use crate::{Code, Result, err};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shard {
    pub k: u8,
    pub x: u8,
    pub id: [u8; 8],
    pub data: [u8; 32],
}

fn body(k: u8, x: u8, id: &[u8; 8], data: &[u8; 32]) -> Vec<u8> {
    let mut v = vec![k, x];
    v.extend_from_slice(id);
    v.extend_from_slice(data);
    v
}

pub fn format(s: &Shard) -> String {
    let crc = crc32(&body(s.k, s.x, &s.id, &s.data));
    format!(
        "AEGIS3S:{}:{}:{}:{}:{}",
        s.k,
        s.x,
        hex(&s.id),
        hex(&s.data),
        hex(&crc.to_be_bytes())
    )
}

fn num(s: &str) -> Option<u32> {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 3 || b[0] == b'0' || !b.iter().all(u8::is_ascii_digit) {
        return None;
    }
    s.parse().ok()
}

fn hexn(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|c| c.is_ascii_hexdigit())
}

pub fn parse(text: &str) -> Result<Shard> {
    let t = text.trim_matches(is_ws);
    let p: Vec<&str> = t.split(':').collect();
    if p.len() != 6 || p[0] != "AEGIS3S" {
        return err(Code::Shard, "bentuk shard salah");
    }
    let (k, x) = match (num(p[1]), num(p[2])) {
        (Some(k), Some(x)) if (2..=255).contains(&k) && (1..=255).contains(&x) => {
            (k as u8, x as u8)
        }
        _ => return err(Code::Shard, "k atau x salah"),
    };
    if !hexn(p[3], 16) || !hexn(p[4], 64) || !hexn(p[5], 8) {
        return err(Code::Shard, "hex salah");
    }
    let id: [u8; 8] = unhex(p[3])?
        .try_into()
        .map_err(|_| crate::Error::new(Code::Shard, "id"))?;
    let data: [u8; 32] = unhex(p[4])?
        .try_into()
        .map_err(|_| crate::Error::new(Code::Shard, "data"))?;
    let crc = u32::from_be_bytes(
        unhex(p[5])?
            .try_into()
            .map_err(|_| crate::Error::new(Code::Shard, "crc"))?,
    );
    if crc != crc32(&body(k, x, &id, &data)) {
        return err(Code::Shard, "ringkasan shard salah");
    }
    Ok(Shard { k, x, id, data })
}
