//! With certificates that are made here, under a root that only these tests know.
use super::*;
use rsa::{
    Generate, PrivateKey,
    pkcs1::EncodeRsaPublicKey,
    signature::{SignatureEncoding, hazmat::PrehashSigner},
    traits::PublicKeyParts,
};
use std::sync::OnceLock;

/// 2024-01-01, a day, and a year.
const Y2024: u64 = 1_704_067_200;
const DAY: u64 = 86_400;
const YEAR: u64 = 365 * DAY;

fn tlv(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let n: usize = parts.iter().map(|p| p.len()).sum();
    let mut out = vec![tag];
    match n {
        0..0x80 => out.push(n as u8),
        _ => {
            let len = n.to_be_bytes();
            let len = &len[len.iter().position(|b| *b != 0).unwrap()..];
            out.push(0x80 | len.len() as u8);
            out.extend(len);
        }
    }
    out.extend(parts.concat());
    out
}
fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, parts)
}
fn set(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x31, parts)
}
fn id(o: Oid) -> Vec<u8> {
    tlv(6, &[o.as_bytes()])
}
fn algo(o: Oid) -> Vec<u8> {
    seq(&[&id(o), &[5, 0]])
}
fn octets(b: &[u8]) -> Vec<u8> {
    tlv(4, &[b])
}
fn number(n: u8) -> Vec<u8> {
    tlv(2, &[&[n]])
}
fn time(t: u64) -> Vec<u8> {
    use x509_cert::der::{Encode, asn1::GeneralizedTime};
    GeneralizedTime::from_unix_duration(std::time::Duration::from_secs(t)).unwrap().to_der().unwrap()
}

/// The keys: of the root, of who issues, of who signs, and of somebody else.
#[derive(Clone, Copy, PartialEq)]
enum Key {
    Root,
    Issuer,
    Signer,
    Other,
}
fn key(k: Key) -> &'static PrivateKey {
    static KEYS: [OnceLock<PrivateKey>; 4] = [const { OnceLock::new() }; 4];
    KEYS[k as usize].get_or_init(PrivateKey::generate)
}
fn sign(k: Key, data: &[u8]) -> Vec<u8> {
    let s = pkcs1v15::SigningKey::<Sha256>::new(key(k).clone());
    s.sign_prehash(&Hash::Sha256.sum([data])).unwrap().to_vec()
}
/// Only what these tests trust.
fn anchors() -> Vec<Anchor> {
    static MODULUS: OnceLock<Vec<u8>> = OnceLock::new();
    vec![Anchor { name: "Root", modulus: MODULUS.get_or_init(|| key(Key::Root).n().to_be_bytes().to_vec()) }]
}

fn name(n: &str) -> Vec<u8> {
    seq(&[&set(&[&seq(&[&id(oid::COMMON_NAME), &tlv(12, &[n.as_bytes()])])])])
}

#[derive(Clone)]
struct Cert {
    name: &'static str,
    key: Key,
    by: (&'static str, Key),
    from: u64,
    to: u64,
    ca: Option<Option<u8>>,
    usages: Vec<Oid>,
    extra: Option<Oid>,
}
impl Cert {
    fn signer(usages: &[Oid]) -> Cert {
        let usages = usages.to_vec();
        Cert { name: "Signer", key: Key::Signer, by: ("Issuer", Key::Issuer), from: Y2024, to: Y2024 + YEAR, ca: None, usages, extra: None }
    }
    fn issuer() -> Cert {
        let by = ("Root", Key::Root);
        Cert { name: "Issuer", key: Key::Issuer, by, from: Y2024 - YEAR, to: Y2024 + 9 * YEAR, ca: Some(Some(0)), usages: vec![], extra: None }
    }
    fn stamper() -> Cert {
        Cert { name: "Stamper", to: Y2024 + 9 * YEAR, key: Key::Other, ..Cert::signer(&[oid::TIME_STAMPING]) }
    }
    fn der(&self) -> Vec<u8> {
        let extension = |o: Oid, v: &[u8]| seq(&[&id(o), &[1, 1, 0xFF], &octets(v)]);
        let mut all = vec![];
        if let Some(length) = self.ca {
            let length = length.map(number).unwrap_or_default();
            all.extend(extension(oid::BASIC_CONSTRAINTS, &seq(&[&[1, 1, 0xFF], &length])));
            // keyCertSign
            all.extend(extension(oid::KEY_USAGE, &[3, 2, 2, 4]));
        } else {
            // digitalSignature
            all.extend(extension(oid::KEY_USAGE, &[3, 2, 7, 0x80]));
        }
        if !self.usages.is_empty() {
            let usages: Vec<u8> = self.usages.iter().flat_map(|u| id(*u)).collect();
            all.extend(extension(oid::EXTENDED_USAGE, &seq(&[&usages])));
        }
        if let Some(o) = self.extra {
            all.extend(extension(o, &[5, 0]));
        }
        let public = key(self.key).to_public_key().to_pkcs1_der().unwrap();
        let body = seq(&[
            &tlv(0xA0, &[&number(2)]),
            &number(7),
            &algo(oid::RSA_SHA256),
            &name(self.by.0),
            &seq(&[&time(self.from), &time(self.to)]),
            &name(self.name),
            &seq(&[&algo(oid::RSA), &tlv(3, &[&[0], public.as_bytes()])]),
            &tlv(0xA3, &[&seq(&[&all])]),
        ]);
        seq(&[&body, &algo(oid::RSA_SHA256), &tlv(3, &[&[0], &sign(self.by.1, &body)])])
    }
}

/// Something signed by the first of the certificates.
fn signed(kind: Oid, content: &[u8], certs: &[Cert], unsigned: impl Fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
    let inner = Items(content).one().unwrap().value;
    let attributes = [
        seq(&[&id(oid::CONTENT_TYPE), &set(&[&id(kind)])]),
        seq(&[&id(oid::MESSAGE_DIGEST), &set(&[&octets(&Hash::Sha256.sum([inner]))])]),
    ]
    .concat();
    let signature = sign(certs[0].key, &set(&[&attributes]));
    let more = unsigned(&signature);
    let more = if more.is_empty() { more } else { tlv(0xA1, &[&more]) };
    let signer = seq(&[
        &number(1),
        &seq(&[&name(certs[0].by.0), &number(7)]),
        &algo(oid::SHA256),
        &tlv(0xA0, &[&attributes]),
        &algo(oid::RSA),
        &octets(&signature),
        &more,
    ]);
    let certs: Vec<u8> = certs.iter().flat_map(Cert::der).collect();
    let data = seq(&[
        &number(1),
        &set(&[&algo(oid::SHA256)]),
        &seq(&[&id(kind), &tlv(0xA0, &[content])]),
        &tlv(0xA0, &[&certs]),
        &set(&[&signer]),
    ]);
    seq(&[&id(oid::SIGNED_DATA), &tlv(0xA0, &[&data])])
}
/// The attribute with what somebody says about when a signature was there.
fn stamp(signature: &[u8], at: u64, by: Cert) -> Vec<u8> {
    let imprint = seq(&[&algo(oid::SHA256), &octets(&Hash::Sha256.sum([signature]))]);
    let info = seq(&[&number(1), &id(oid::SHA256), &imprint, &number(1), &time(at)]);
    let token = signed(oid::TIMESTAMP_INFO, &octets(&info), &[by, Cert::issuer()], |_| vec![]);
    seq(&[&id(oid::TIMESTAMP), &set(&[&token])])
}

const ENTRY: usize = 0x40 + 24 + 112 + 4 * 8;
/// An executable file without a signature, whose length is no multiple of eight.
fn program() -> Vec<u8> {
    let mut f = vec![0u8; 0x405];
    let mut put = |at: usize, b: &[u8]| f[at..at + b.len()].copy_from_slice(b);
    put(0, b"MZ");
    put(0x3C, &[0x40]);
    put(0x40, b"PE");
    put(0x54, &[0xF0]);
    put(0x58, &[0x0B, 2]);
    put(0x58 + 108, &[16]);
    put(0x300, b"what it does");
    f
}
fn indirect(hash: Oid, sum: &[u8]) -> Vec<u8> {
    seq(&[&seq(&[&id(oid::PE_IMAGE)]), &seq(&[&algo(hash), &octets(sum)])])
}
fn content() -> Vec<u8> {
    indirect(oid::SHA256, &pe::Pe::parse(&program()).unwrap().sum(Hash::Sha256))
}
fn attach(signature: &[u8]) -> Vec<u8> {
    let mut f = program();
    f.resize(f.len().next_multiple_of(8), 0);
    let at = f.len() as u32;
    let len = 8 + signature.len();
    f.extend((len as u32).to_le_bytes());
    f.extend([0, 2, 2, 0]);
    f.extend(signature);
    f.resize(f.len().next_multiple_of(8), 0);
    let size = f.len() as u32 - at;
    f[ENTRY..ENTRY + 4].copy_from_slice(&at.to_le_bytes());
    f[ENTRY + 4..ENTRY + 8].copy_from_slice(&size.to_le_bytes());
    f
}
fn with(signer: Cert, issuer: Cert, unsigned: impl Fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
    attach(&signed(oid::INDIRECT_DATA, &content(), &[signer, issuer], unsigned))
}
fn good() -> Vec<u8> {
    with(Cert::signer(&[oid::CODE_SIGNING, oid::WINDOWS]), Cert::issuer(), |_| vec![])
}
fn look(file: &[u8], now: u64) -> Result<u8> {
    image(file, &anchors(), now).map(|v| v.level)
}
const NOW: u64 = Y2024 + DAY;

#[test]
fn a_good_signature_counts_for_what_its_certificate_is_for() {
    let v = image(&good(), &anchors(), NOW).unwrap();
    assert_eq!((v.level, v.signer.as_str()), (level::WINDOWS, "Signer"));
    for (usages, level) in [
        (&[][..], level::AUTHENTICODE),
        (&[oid::MICROSOFT], level::MICROSOFT),
        (&[oid::STORE], level::STORE),
        (&[oid::WINDOWS, oid::WINDOWS_TCB], level::WINDOWS_TCB),
        // Tested by Microsoft, but made by others.
        (&[oid::WINDOWS, oid::HARDWARE], level::AUTHENTICODE),
    ] {
        let f = with(Cert::signer(&[&[oid::CODE_SIGNING], usages].concat()), Cert::issuer(), |_| vec![]);
        assert_eq!(look(&f, NOW), Ok(level));
    }
    // Not for code, or for nothing in particular.
    for usages in [&[oid::WINDOWS][..], &[oid::ANY_USAGE], &[]] {
        assert_eq!(look(&with(Cert::signer(usages), Cert::issuer(), |_| vec![]), NOW), Err(Untrusted));
    }
}

#[test]
fn a_changed_file_is_not_what_was_signed() {
    let f = good();
    assert_eq!(look(&program(), NOW), Err(Unsigned));
    for at in [2, 0x59 + 20, 0x305, 0x404] {
        let mut f = f.clone();
        f[at] ^= 1;
        assert_eq!(look(&f, NOW), Err(Changed), "{at:#x}");
    }
    // The sum in the header is not signed.
    let mut sum = f.clone();
    sum[0x58 + 64] ^= 1;
    assert_eq!(look(&sum, NOW), Ok(level::WINDOWS));
    // Nothing may follow the signature or be hidden between it and the file.
    assert_eq!(look(&[&f[..], &[0; 8]].concat(), NOW), Err(Broken));
    let mut more = [&f[..], &[0; 8]].concat();
    more[ENTRY] += 8;
    assert!(look(&more, NOW).is_err());
}

#[test]
fn only_a_chain_to_the_root_counts() {
    let signer = Cert::signer(&[oid::CODE_SIGNING, oid::WINDOWS]);
    let look = |s: &Cert, i: Cert| look(&with(s.clone(), i, |_| vec![]), NOW);
    let issuer = Cert::issuer();
    assert_eq!(look(&signer, issuer.clone()), Ok(level::WINDOWS));
    // Who has the name of the root but not its key, and who has the name of the issuer.
    assert_eq!(look(&signer, Cert { by: ("Root", Key::Other), ..issuer.clone() }), Err(Untrusted));
    assert_eq!(look(&Cert { by: ("Issuer", Key::Other), ..signer.clone() }, issuer.clone()), Err(Untrusted));
    assert_eq!(look(&signer, Cert { by: ("Issuer", Key::Issuer), ..issuer.clone() }), Err(Untrusted));
    // Who may not issue, or only for something else, or says what is not understood.
    assert_eq!(look(&signer, Cert { ca: None, ..issuer.clone() }), Err(Untrusted));
    assert_eq!(look(&signer, Cert { usages: vec![oid::TIME_STAMPING], ..issuer.clone() }), Err(Untrusted));
    assert_eq!(look(&signer, Cert { extra: Some(oid::NESTED), ..issuer.clone() }), Err(Untrusted));
    assert_eq!(look(&signer, Cert { to: Y2024, ..issuer.clone() }), Err(Expired));
    // No more than it says may be between.
    let middle = Cert { name: "Middle", key: Key::Other, by: ("Issuer", Key::Issuer), ..issuer.clone() };
    let last = Cert { by: ("Middle", Key::Other), ..signer.clone() };
    for (length, want) in [(Some(0), Err(Untrusted)), (Some(1), Ok(level::WINDOWS)), (None, Ok(level::WINDOWS))] {
        let all = [last.clone(), middle.clone(), Cert { ca: Some(length), ..issuer.clone() }];
        let f = attach(&signed(oid::INDIRECT_DATA, &content(), &all, |_| vec![]));
        assert_eq!(super::image(&f, &anchors(), NOW).map(|v| v.level), want);
    }
    // Microsoft did not sign it.
    assert_eq!(super::image(&good(), roots::MICROSOFT, NOW), Err(Untrusted));
}

#[test]
fn a_timestamp_outlives_the_certificate() {
    let usages = [oid::CODE_SIGNING, oid::WINDOWS];
    let later = Y2024 + 3 * YEAR;
    assert_eq!(look(&good(), later), Err(Expired));
    assert_eq!(look(&good(), Y2024 - 1), Err(Expired));
    let at = |t, by: Cert| with(Cert::signer(&usages), Cert::issuer(), move |s| stamp(s, t, by.clone()));
    assert_eq!(look(&at(NOW, Cert::stamper()), later), Ok(level::WINDOWS));
    assert_eq!(look(&at(later - DAY, Cert::stamper()), later), Err(Expired));
    // One from the future, one by who may not, one of something else.
    assert_eq!(look(&at(later + DAY, Cert::stamper()), later), Err(Untrusted));
    let no = Cert { usages: vec![oid::CODE_SIGNING], ..Cert::stamper() };
    assert_eq!(look(&at(NOW, no), later), Err(Untrusted));
    let other = with(Cert::signer(&usages), Cert::issuer(), |_| stamp(b"another", NOW, Cert::stamper()));
    assert_eq!(look(&other, later), Err(Changed));
    // Some certificates do not want that.
    let short = Cert::signer(&[oid::CODE_SIGNING, oid::LIFETIME]);
    let f = with(short, Cert::issuer(), |s| stamp(s, NOW, Cert::stamper()));
    assert_eq!((look(&f, NOW + DAY), look(&f, later)), (Ok(level::AUTHENTICODE), Err(Expired)));
}

#[test]
fn the_best_of_several_signatures_counts() {
    let inner = signed(oid::INDIRECT_DATA, &content(), &[Cert::signer(&[oid::CODE_SIGNING, oid::WINDOWS]), Cert::issuer()], |_| vec![]);
    let nest = |n: usize| seq(&[&id(oid::NESTED), &set(&[&inner.repeat(n)])]);
    // SHA-1, which is not enough by itself.
    let old = indirect(Oid::new_unwrap("1.3.14.3.2.26"), &[0; 20]);
    let certs = [Cert::signer(&[oid::CODE_SIGNING]), Cert::issuer()];
    let old = |n: usize| attach(&signed(oid::INDIRECT_DATA, &old, &certs, |_| if n == 0 { vec![] } else { nest(n) }));
    assert_eq!(look(&old(0), NOW), Err(Algorithm));
    assert_eq!(look(&old(1), NOW), Ok(level::WINDOWS));
    assert_eq!(look(&old(100), NOW), Ok(level::WINDOWS));
    let mut changed = old(1);
    changed[0x300] ^= 1;
    assert!(look(&changed, NOW).is_err());
}

/// Whatever is wrong with a file, it ends in an answer, and never in a better one.
#[test]
fn broken_files_are_answered() {
    let f = with(Cert::signer(&[oid::CODE_SIGNING, oid::MICROSOFT]), Cert::issuer(), |s| stamp(s, NOW, Cert::stamper()));
    let start = program().len().next_multiple_of(8);
    assert_eq!(look(&f, NOW), Ok(level::MICROSOFT));
    for at in (0..0x200).chain(start..f.len()) {
        let mut f = f.clone();
        f[at] ^= if at % 2 == 0 { 1 } else { 0x80 };
        assert!(look(&f, NOW).unwrap_or(level::MICROSOFT) == level::MICROSOFT, "{at:#x}");
    }
    let end = start + u32::from_le_bytes(f[start..][..4].try_into().unwrap()) as usize;
    // Cut off, with and without a header that knows.
    for len in 0..f.len() {
        let mut f = f[..len].to_vec();
        assert!(look(&f, NOW).is_err());
        if len > start {
            f[ENTRY + 4..ENTRY + 8].copy_from_slice(&((len - start) as u32).to_le_bytes());
            assert!(look(&f, NOW).is_err() || len >= end, "{len:#x}");
        }
    }
    // Numbers that are too large for the file, and things in things in things.
    for at in [0x3C, 0x40 + 20, 0x58 + 108, ENTRY, ENTRY + 4, start] {
        for v in [0u32, 7, 8, 9, 0x7FFF_FFFF, 0xFFFF_FFF8, 0xFFFF_FFFF] {
            let mut f = f.clone();
            f[at..at + 4].copy_from_slice(&v.to_le_bytes());
            _ = look(&f, NOW);
        }
    }
    let deep = (0..5000).fold(vec![5, 0], |d, _| seq(&[&d]));
    assert_eq!(look(&attach(&deep), NOW), Err(Broken));
    assert_eq!(look(&attach(&[0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF]), NOW), Err(Broken));
    assert_eq!(look(&attach(&[]), NOW), Err(Broken));
}
#[test]
fn times_are_read() {
    assert_eq!(generalized(b"20240101000000Z"), Ok(Y2024));
    assert_eq!(generalized(b"20240101000000.123Z"), Ok(Y2024));
    for t in [&b""[..], b"20240101000000", b"20241301000000Z", b"2024010100000\xFFZ", b"20240101000000+01Z"] {
        assert_eq!(generalized(t), Err(Broken));
    }
}
