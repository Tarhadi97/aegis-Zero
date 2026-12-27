use aegis_engine::totp::{Algo, Otp, base32_decode, hotp, parse_otpauth, totp};

fn otp(algo: Algo, digits: u32, secret: &[u8]) -> Otp {
    Otp {
        label: String::new(),
        issuer: String::new(),
        algo,
        digits,
        period: 30,
        secret: secret.to_vec(),
    }
}

#[test]
fn rfc4226_hotp_vectors() {
    let want = [
        "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871",
        "520489",
    ];
    for (i, w) in want.iter().enumerate() {
        assert_eq!(hotp(b"12345678901234567890", Algo::Sha1, i as u64, 6), *w);
    }
}

#[test]
fn rfc6238_totp_vectors_all_three_hashes() {
    let s1 = b"12345678901234567890".to_vec();
    let s256 = b"12345678901234567890123456789012".to_vec();
    let s512 = b"1234567890123456789012345678901234567890123456789012345678901234".to_vec();
    let rows: [(u64, &str, &str, &str); 6] = [
        (59, "94287082", "46119246", "90693936"),
        (1_111_111_109, "07081804", "68084774", "25091201"),
        (1_111_111_111, "14050471", "67062674", "99943326"),
        (1_234_567_890, "89005924", "91819424", "93441116"),
        (2_000_000_000, "69279037", "90698825", "38618901"),
        (20_000_000_000, "65353130", "77737706", "47863826"),
    ];
    for (t, a, b, c) in rows {
        assert_eq!(totp(&otp(Algo::Sha1, 8, &s1), t), a, "SHA1 t={t}");
        assert_eq!(totp(&otp(Algo::Sha256, 8, &s256), t), b, "SHA256 t={t}");
        assert_eq!(totp(&otp(Algo::Sha512, 8, &s512), t), c, "SHA512 t={t}");
    }
}

#[test]
fn base32_rfc4648_and_leniency() {
    for (enc, dec) in [
        ("MY======", "f"),
        ("MZXQ====", "fo"),
        ("MZXW6===", "foo"),
        ("MZXW6YQ=", "foob"),
        ("MZXW6YTB", "fooba"),
        ("MZXW6YTBOI======", "foobar"),
    ] {
        assert_eq!(base32_decode(enc).unwrap(), dec.as_bytes());
    }
    assert_eq!(base32_decode("mzxw 6ytb-oi").unwrap(), b"foobar");
    // Semua 32 simbol, termasuk 2..7, harus bernilai benar.
    assert_eq!(base32_decode("77777777").unwrap(), vec![0xff; 5]);
    assert_eq!(
        base32_decode("66666666").unwrap(),
        vec![0xf7, 0xbd, 0xef, 0x7b, 0xde]
    );
    assert_eq!(base32_decode("AAAAAAAA").unwrap(), vec![0; 5]);
    assert_eq!(
        base32_decode("ZZZZZZZZ").unwrap(),
        vec![0xce, 0x73, 0x9c, 0xe7, 0x39]
    );
    assert_eq!(
        base32_decode("22222222").unwrap(),
        vec![0xd6, 0xb5, 0xad, 0x6b, 0x5a]
    );
    for bad in ["", "=", "A", "AAA", "AAAAAA", "AAAAAAA1", "AAAA AAA!"] {
        assert!(base32_decode(bad).is_err(), "{bad}");
    }
}

#[test]
fn otpauth_parsing() {
    let o = parse_otpauth("otpauth://totp/Contoh%3Aalice%40mail.com?secret=JBSWY3DPEHPK3PXP&issuer=Contoh&algorithm=SHA512&digits=8&period=60").unwrap();
    assert_eq!(
        (
            o.label.as_str(),
            o.issuer.as_str(),
            o.algo,
            o.digits,
            o.period
        ),
        ("Contoh:alice@mail.com", "Contoh", Algo::Sha512, 8, 60)
    );
    assert_eq!(o.secret.len(), 10);
    let d = parse_otpauth("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP").unwrap();
    assert_eq!((d.algo, d.digits, d.period), (Algo::Sha1, 6, 30));
    for bad in [
        "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP",
        "otpauth://totp/x",
        "otpauth://totp/x?secret=JBSWY3DPE",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=9",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=5",
        "http://x",
    ] {
        assert!(parse_otpauth(bad).is_err(), "{bad}");
    }
}

#[test]
fn code_changes_exactly_at_period_boundary() {
    let o = otp(
        Algo::Sha512,
        8,
        b"1234567890123456789012345678901234567890123456789012345678901234",
    );
    assert_eq!(totp(&o, 30), totp(&o, 59));
    assert_ne!(totp(&o, 29), totp(&o, 30));
}
