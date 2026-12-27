//! GF(256) dengan polinomial 0x11b. Tanpa cabang yang bergantung pada data.
use crate::util::hex;

pub fn mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        p ^= a & 0u8.wrapping_sub(b & 1);
        let hi = a >> 7;
        a = (a << 1) ^ (0x1b & 0u8.wrapping_sub(hi));
        b >>= 1;
    }
    p
}

/// a^254 (0 memetakan ke 0).
pub fn inv(a: u8) -> u8 {
    let (mut r, mut base, mut e) = (1u8, a, 254u32);
    while e > 0 {
        if e & 1 == 1 {
            r = mul(r, base);
        }
        base = mul(base, base);
        e >>= 1;
    }
    r
}

/// 256 baris perkalian lalu 1 baris kebalikan, hex rapat. Dibandingkan antarbahasa.
pub fn table_rows() -> Vec<String> {
    let mut rows = Vec::with_capacity(257);
    for a in 0..=255u8 {
        let r: Vec<u8> = (0..=255u8).map(|b| mul(a, b)).collect();
        rows.push(hex(&r));
    }
    let r: Vec<u8> = (0..=255u8).map(inv).collect();
    rows.push(hex(&r));
    rows
}
