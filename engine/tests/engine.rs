use aegis_engine::container::{self, LockInput, container_from_text, container_text, lock, unlock};
use aegis_engine::payload::{self, pad_len};
use aegis_engine::shard;
use aegis_engine::util::{OsRng, Rng, SplitMix, TapeRng, b64dec, b64enc, crc32, hex};
use aegis_engine::{Code, gf};

fn input<'a>(
    content: &'a [u8],
    k: usize,
    n: usize,
    pass: Option<&'a str>,
    iters: Option<u32>,
) -> LockInput<'a> {
    LockInput {
        is_file: false,
        name: "",
        content,
        k,
        n,
        pass,
        iters,
    }
}
fn code<T>(r: aegis_engine::Result<T>) -> Code {
    match r {
        Err(e) => e.code,
        Ok(_) => panic!("seharusnya gagal"),
    }
}

#[test]
fn gf_known_answers_and_laws() {
    assert_eq!(gf::mul(0x57, 0x83), 0xc1);
    assert_eq!(gf::mul(0x57, 0x13), 0xfe);
    assert_eq!(gf::mul(0x53, 0xca), 1);
    assert_eq!(gf::inv(0x53), 0xca);
    for a in 1..=255u8 {
        assert_eq!(gf::mul(a, gf::inv(a)), 1);
    }
    for a in 0..=255u8 {
        for b in 0..=255u8 {
            assert_eq!(gf::mul(a, b), gf::mul(b, a));
        }
    }
}

#[test]
fn crc_and_base64() {
    assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    let mut r = SplitMix(1);
    for n in 0..200 {
        let b = r.bytes(n);
        assert_eq!(b64dec(&b64enc(&b)).unwrap(), b);
    }
    assert!(b64dec("AB").is_err(), "bit sisa tidak nol harus ditolak");
    assert!(b64dec("A").is_err());
    assert!(b64dec("AA==").is_err());
    assert!(b64dec("AA+/").is_err());
    assert!(b64dec("AAé").is_err());
}

#[test]
fn padme_properties() {
    assert_eq!(pad_len(0), 64);
    assert_eq!(pad_len(64), 64);
    assert_eq!(pad_len(65), 72);
    assert_eq!(pad_len(1000), 1024);
    let mut prev = 0;
    for l in 1..70000 {
        let p = pad_len(l);
        assert!(p >= l && p >= prev, "monoton dan tidak memotong");
        if l > 64 {
            assert!(
                (p - l) * 100 <= l * 12 + 100,
                "tambahan <= ~12%: {l} -> {p}"
            );
        }
        prev = p;
    }
}

#[test]
fn payload_rejects_noncanonical() {
    let good = payload::build(true, "a.txt", b"isi").unwrap();
    assert!(payload::parse(&good).is_ok());
    let mut bad = good.clone();
    *bad.last_mut().unwrap() = 1;
    assert_eq!(
        code(payload::parse(&bad)),
        Code::Format,
        "pengisi harus nol"
    );
    let mut bad = good.clone();
    bad[0] = 2;
    assert_eq!(code(payload::parse(&bad)), Code::Format);
    let mut bad = good.clone();
    bad.extend_from_slice(&[0; 8]);
    assert_eq!(code(payload::parse(&bad)), Code::Format, "pengisi berlebih");
    let mut bad = good.clone();
    bad[1] = 1; // panjang nama 256+
    assert_eq!(code(payload::parse(&bad)), Code::Format);
    let mut txt = payload::build(false, "", b"ab").unwrap();
    txt[1] = 0;
    txt[2] = 1; // jenis teks tidak boleh punya nama
    assert_eq!(code(payload::parse(&txt)), Code::Format);
    let badutf = payload::build(false, "", &[0xff, 0xfe]).unwrap();
    assert_eq!(
        code(payload::parse(&badutf)),
        Code::Format,
        "teks harus UTF-8"
    );
    let mut over = good.clone();
    over[3 + 5] = 0xff; // panjang isi melebihi
    assert_eq!(code(payload::parse(&over)), Code::Format);
}

#[test]
fn roundtrip_all_small_params_and_subsets() {
    let mut os = OsRng;
    let _ = os.fill(&mut [0u8; 4]);
    for n in 2..=6usize {
        for k in 2..=n {
            let l = lock(&input(b"rahasia", k, n, None, None), &mut OsRng).unwrap();
            let mut count = 0;
            for mask in 0u32..(1 << n) {
                if mask.count_ones() as usize != k {
                    continue;
                }
                let pick: Vec<String> = (0..n)
                    .filter(|i| mask >> i & 1 == 1)
                    .map(|i| l.shards[i].clone())
                    .collect();
                let o = unlock(&l.container, &pick, "").unwrap();
                assert_eq!(o.content, b"rahasia");
                count += 1;
            }
            assert!(count >= 1);
            if k > 2 {
                assert_eq!(
                    code(unlock(&l.container, &l.shards[..k - 1], "")),
                    Code::Few
                );
            }
        }
    }
}

#[test]
fn information_theoretic_hiding_k2() {
    // Satu shard (x tetap) memuat satu byte y = s ^ c*x. Untuk setiap s, y menjalani semua 256 nilai.
    for x in 1..=255u8 {
        for s in [0u8, 1, 0x5a, 0xff] {
            let mut seen = [false; 256];
            for c in 0..=255u8 {
                seen[(s ^ gf::mul(c, x)) as usize] = true;
            }
            assert!(seen.iter().all(|&v| v), "x={x} s={s}");
        }
    }
}

#[test]
fn information_theoretic_hiding_k3() {
    // Dua shard (x1, x2, y1, y2) pada k=3: untuk setiap rahasia s tepat satu pasangan (c1, c2) konsisten.
    for &(x1, x2, y1, y2) in &[
        (1u8, 2u8, 0x11u8, 0xc3u8),
        (7, 200, 0xfe, 0x01),
        (255, 3, 0, 0x80),
    ] {
        for s in 0..=255u8 {
            let mut hits = 0u32;
            for c1 in 0..=255u8 {
                for c2 in 0..=255u8 {
                    let f = |x: u8| s ^ gf::mul(c1, x) ^ gf::mul(c2, gf::mul(x, x));
                    if f(x1) == y1 && f(x2) == y2 {
                        hits += 1;
                    }
                }
            }
            assert_eq!(hits, 1, "s={s}");
        }
    }
}

#[test]
fn every_single_bit_flip_is_rejected() {
    for pass in [None, Some("sandi")] {
        let l = lock(&input(b"x", 2, 3, pass, Some(2)), &mut OsRng).unwrap();
        let sh = &l.shards[..2];
        let p = pass.unwrap_or("");
        assert!(unlock(&l.container, sh, p).is_ok());
        for bit in 0..l.container.len() * 8 {
            let mut m = l.container.clone();
            m[bit / 8] ^= 1 << (bit % 8);
            assert!(unlock(&m, sh, p).is_err(), "bit {bit} lolos");
        }
    }
}

#[test]
fn every_single_char_change_in_shard_is_rejected() {
    let l = lock(&input(b"x", 2, 3, None, None), &mut OsRng).unwrap();
    let s = &l.shards[0];
    for i in 0..s.len() {
        for ch in "0123456789abcdefg:A".chars() {
            let mut b: Vec<char> = s.chars().collect();
            if b[i].eq_ignore_ascii_case(&ch) {
                continue;
            }
            b[i] = ch;
            let m: String = b.into_iter().collect();
            assert!(shard::parse(&m).is_err(), "posisi {i} -> {ch}: {m}");
        }
    }
}

#[test]
fn fuzz_mutations_never_panic_never_accept() {
    let mut r = SplitMix(99);
    let l = lock(&input(b"fuzz target", 3, 4, None, None), &mut OsRng).unwrap();
    let sh = &l.shards[..3];
    for _ in 0..20000 {
        let mut m = l.container.clone();
        match r.below(5) {
            0 => {
                let i = r.below(m.len() as u64) as usize;
                m[i] = r.next_u64() as u8;
            }
            1 => m.truncate(r.below(m.len() as u64) as usize),
            2 => {
                let n = 1 + r.below(8) as usize;
                m.extend(r.bytes(n))
            }
            3 => {
                let (a, b) = (
                    r.below(m.len() as u64) as usize,
                    r.below(m.len() as u64) as usize,
                );
                m.swap(a, b);
            }
            _ => {
                let n = r.below(300) as usize;
                m = r.bytes(n)
            }
        }
        if m != l.container {
            assert!(unlock(&m, sh, "").is_err());
        }
        // teks acak sebagai wadah dan shard juga tidak boleh membuat panik
        let jl = r.below(60);
        let junk: String = (0..jl)
            .map(|_| char::from_u32(32 + r.below(200) as u32).unwrap_or('x'))
            .collect();
        let _ = container::unlock_text(&junk, sh, "");
        let _ = shard::parse(&junk);
    }
}

#[test]
fn parameter_limits() {
    let c = b"x";
    assert_eq!(
        code(lock(&input(c, 1, 3, None, None), &mut OsRng)),
        Code::Params
    );
    assert_eq!(
        code(lock(&input(c, 3, 2, None, None), &mut OsRng)),
        Code::Params
    );
    assert_eq!(
        code(lock(&input(c, 2, 256, None, None), &mut OsRng)),
        Code::Params
    );
    assert_eq!(
        code(lock(&input(c, 2, 3, Some("p"), Some(0)), &mut OsRng)),
        Code::Params
    );
    assert_eq!(
        code(lock(
            &input(c, 2, 3, Some("p"), Some(10_000_001)),
            &mut OsRng
        )),
        Code::Params
    );
    let long = "n".repeat(256);
    let f = LockInput {
        is_file: true,
        name: &long,
        content: c,
        k: 2,
        n: 3,
        pass: None,
        iters: None,
    };
    assert_eq!(code(lock(&f, &mut OsRng)), Code::Params);
    assert!(lock(&input(c, 255, 255, None, None), &mut OsRng).is_ok());
}

#[test]
fn tape_must_match_exactly() {
    let need = 32 + 32 + 36;
    let mut t = TapeRng::new(vec![7; need]);
    assert!(lock(&input(b"a", 2, 3, None, None), &mut t).is_ok());
    assert_eq!(t.consumed(), need);
    let mut short = TapeRng::new(vec![7; need - 1]);
    assert_eq!(
        code(lock(&input(b"a", 2, 3, None, None), &mut short)),
        Code::Params
    );
}

#[test]
fn passphrase_normalization_and_default_iterations() {
    let l = lock(
        &input(b"kopi", 2, 2, Some("ＡＢＣ１２３ café"), Some(5)),
        &mut OsRng,
    )
    .unwrap();
    assert!(
        unlock(&l.container, &l.shards, "ABC123 cafe\u{301}").is_ok(),
        "NFKC: lebar-penuh dan NFD sama"
    );
    assert_eq!(
        code(unlock(&l.container, &l.shards, "abc123 café")),
        Code::Auth
    );
    let d = lock(&input(b"x", 2, 2, Some("sandi"), None), &mut OsRng).unwrap();
    let info = container::inspect(&d.container).unwrap();
    assert_eq!(info.iters, 1_000_000);
    assert!(unlock(&d.container, &d.shards, "sandi").is_ok());
}

#[test]
fn randomness_differs_and_large_data_roundtrips() {
    let a = lock(&input(b"sama", 2, 3, None, None), &mut OsRng).unwrap();
    let b = lock(&input(b"sama", 2, 3, None, None), &mut OsRng).unwrap();
    assert_ne!(a.container, b.container);
    let big = SplitMix(5).bytes(3_000_000);
    let f = LockInput {
        is_file: true,
        name: "besar.bin",
        content: &big,
        k: 3,
        n: 5,
        pass: None,
        iters: None,
    };
    let l = lock(&f, &mut OsRng).unwrap();
    let t = container_text(&l.container);
    assert_eq!(container_from_text(&t).unwrap(), l.container);
    let o = unlock(&l.container, &l.shards[1..4], "").unwrap();
    assert_eq!(o.content, big);
    assert_eq!(o.name, "besar.bin");
    assert!(hex(&l.container[..4]) == "41454733");
}

#[test]
fn id_salt_nonce_selalu_acak_dan_tidak_nol() {
    // Penjaga regresi: salt, nonce, dan id wadah harus berasal dari rng, tidak boleh tersisa nol
    // atau berulang. (Di container::lock buffer-nya dimulai dari nol lalu langsung diisi rng.fill;
    // tes ini membuktikannya pada keluaran nyata dengan OsRng.)
    let mut ids = std::collections::HashSet::new();
    let mut salts = std::collections::HashSet::new();
    let mut nonces = std::collections::HashSet::new();
    for _ in 0..64 {
        let c = lock(&input(b"x", 2, 3, None, None), &mut OsRng)
            .unwrap()
            .container;
        let (id, salt, nonce) = (c[12..20].to_vec(), c[20..36].to_vec(), c[36..48].to_vec());
        assert!(id.iter().any(|&b| b != 0), "id nol");
        assert!(salt.iter().any(|&b| b != 0), "salt nol");
        assert!(nonce.iter().any(|&b| b != 0), "nonce nol");
        assert!(ids.insert(id), "id berulang");
        assert!(salts.insert(salt), "salt berulang");
        assert!(nonces.insert(nonce), "nonce berulang");
    }
}
