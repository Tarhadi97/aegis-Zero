//! Pemisahan rahasia Shamir atas GF(256), urutan koefisien sesuai spec bagian 2-3.
use crate::Result;
use crate::gf::{inv, mul};
use crate::util::Rng;
use zeroize::Zeroizing;

pub fn split(s: &[u8; 32], k: usize, n: usize, rng: &mut dyn Rng) -> Result<Vec<[u8; 32]>> {
    let mut coef = Zeroizing::new(vec![0u8; 32 * (k - 1)]);
    rng.fill(coef.as_mut_slice())?;
    let mut out = Vec::with_capacity(n);
    for x in 1..=n {
        let mut y = [0u8; 32];
        for b in 0..32 {
            let mut acc = 0u8;
            for d in (1..k).rev() {
                acc = mul(acc ^ coef[b * (k - 1) + d - 1], x as u8);
            }
            y[b] = acc ^ s[b];
        }
        out.push(y);
    }
    Ok(out)
}

/// Interpolasi Lagrange di x = 0. `pts` harus berisi x berbeda dan bukan nol.
pub fn combine(pts: &[(u8, [u8; 32])]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (j, (xj, yj)) in pts.iter().enumerate() {
        let (mut num, mut den) = (1u8, 1u8);
        for (m, (xm, _)) in pts.iter().enumerate() {
            if m != j {
                num = mul(num, *xm);
                den = mul(den, xj ^ xm);
            }
        }
        let w = mul(num, inv(den));
        for b in 0..32 {
            out[b] ^= mul(yj[b], w);
        }
    }
    out
}
