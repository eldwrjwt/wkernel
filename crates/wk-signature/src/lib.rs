//! Signatures of executable files, as the published description of Authenticode and RFC 5652, 5280 and
//! 3161 have them: whether a file is what somebody signed, whether that was whom a root certificate
//! stands for, and for what. It only reads what it is given, all of which may be forged or broken.
//! What is missing makes a file count for less, never for more: signatures that are kept in catalogues
//! and not in the file, keys other than RSA, SHA-1, timestamps of the kind before RFC 3161. Lists of
//! certificates that were revoked are not looked at, which is the one thing that can make it count for
//! too much.
use rsa::{PublicKey, pkcs1::DecodeRsaPublicKey, pkcs1v15, pkcs1v15::Signature, signature::hazmat::PrehashVerifier};
use sha2::{Sha256, Sha384, Sha512};
use x509_cert::{
    Certificate,
    der::{AnyRef, Decode, Reader, SliceReader, Tag, TagNumber, Tagged, asn1::ObjectIdentifier as Oid},
    ext::pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage},
};

pub mod pe;
pub mod roots;

/// The signing levels of winnt.h, those that are told apart here.
pub mod level {
    pub const UNSIGNED: u8 = 1;
    pub const AUTHENTICODE: u8 = 4;
    pub const STORE: u8 = 6;
    pub const MICROSOFT: u8 = 8;
    pub const WINDOWS: u8 = 12;
    pub const WINDOWS_TCB: u8 = 14;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// It is not built as it has to be.
    Broken,
    /// There is none.
    Unsigned,
    /// The file is not what was signed.
    Changed,
    /// An algorithm that is too weak, or that is not known here.
    Algorithm,
    /// The signature is not by that key.
    Forged,
    /// No way leads to a root that is trusted, or none that may be used for this.
    Untrusted,
    /// A certificate was not valid at the time of the signature.
    Expired,
}
use Error::*;
type Result<T> = std::result::Result<T, Error>;
impl From<x509_cert::der::Error> for Error {
    fn from(_: x509_cert::der::Error) -> Self {
        Broken
    }
}

/// A root certificate. The exponent of its key is 65537.
pub struct Anchor {
    /// The common name.
    pub name: &'static str,
    pub modulus: &'static [u8],
}

/// What is known for sure about what was signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub level: u8,
    /// The common name of who signed.
    pub signer: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hash {
    Sha256,
    Sha384,
    Sha512,
}
impl Hash {
    fn of(id: Oid) -> Result<Self> {
        match id {
            oid::SHA256 | oid::RSA_SHA256 => Ok(Hash::Sha256),
            oid::SHA384 | oid::RSA_SHA384 => Ok(Hash::Sha384),
            oid::SHA512 | oid::RSA_SHA512 => Ok(Hash::Sha512),
            _ => Err(Algorithm),
        }
    }
    pub fn sum<'a>(self, parts: impl IntoIterator<Item = &'a [u8]>) -> Vec<u8> {
        fn all<'a, D: sha2::Digest>(parts: impl IntoIterator<Item = &'a [u8]>) -> Vec<u8> {
            parts.into_iter().fold(D::new(), |d, p| d.chain_update(p)).finalize().to_vec()
        }
        match self {
            Hash::Sha256 => all::<Sha256>(parts),
            Hash::Sha384 => all::<Sha384>(parts),
            Hash::Sha512 => all::<Sha512>(parts),
        }
    }
}

mod oid {
    use super::Oid;
    const fn of(s: &str) -> Oid {
        Oid::new_unwrap(s)
    }
    pub const SHA256: Oid = of("2.16.840.1.101.3.4.2.1");
    pub const SHA384: Oid = of("2.16.840.1.101.3.4.2.2");
    pub const SHA512: Oid = of("2.16.840.1.101.3.4.2.3");
    pub const RSA: Oid = of("1.2.840.113549.1.1.1");
    pub const RSA_SHA256: Oid = of("1.2.840.113549.1.1.11");
    pub const RSA_SHA384: Oid = of("1.2.840.113549.1.1.12");
    pub const RSA_SHA512: Oid = of("1.2.840.113549.1.1.13");
    pub const SIGNED_DATA: Oid = of("1.2.840.113549.1.7.2");
    pub const CONTENT_TYPE: Oid = of("1.2.840.113549.1.9.3");
    pub const MESSAGE_DIGEST: Oid = of("1.2.840.113549.1.9.4");
    pub const TIMESTAMP_INFO: Oid = of("1.2.840.113549.1.9.16.1.4");
    /// The names in wintrust.h and wincrypt.h: SPC_INDIRECT_DATA, SPC_PE_IMAGE_DATA,
    /// SPC_NESTED_SIGNATURE, RFC3161_counterSign.
    pub const INDIRECT_DATA: Oid = of("1.3.6.1.4.1.311.2.1.4");
    pub const PE_IMAGE: Oid = of("1.3.6.1.4.1.311.2.1.15");
    pub const NESTED: Oid = of("1.3.6.1.4.1.311.2.4.1");
    pub const TIMESTAMP: Oid = of("1.3.6.1.4.1.311.3.3.1");

    pub const BASIC_CONSTRAINTS: Oid = of("2.5.29.19");
    pub const KEY_USAGE: Oid = of("2.5.29.15");
    pub const EXTENDED_USAGE: Oid = of("2.5.29.37");
    pub const COMMON_NAME: Oid = of("2.5.4.3");
    pub const ANY_USAGE: Oid = of("2.5.29.37.0");
    pub const CODE_SIGNING: Oid = of("1.3.6.1.5.5.7.3.3");
    pub const TIME_STAMPING: Oid = of("1.3.6.1.5.5.7.3.8");
    /// wincrypt.h: LIFETIME_SIGNING, which is only good for as long as the certificate is, whenever it
    /// was used.
    pub const LIFETIME: Oid = of("1.3.6.1.4.1.311.10.3.13");
    /// wincrypt.h: WHQL_CRYPTO, NT5_CRYPTO, WINDOWS_TCB_SIGNER, WINDOWS_THIRD_PARTY_COMPONENT,
    /// WINDOWS_STORE_SIGNER; and the one of Microsoft as a publisher, from the documentation of App
    /// Control for Business.
    pub const HARDWARE: Oid = of("1.3.6.1.4.1.311.10.3.5");
    pub const WINDOWS: Oid = of("1.3.6.1.4.1.311.10.3.6");
    pub const WINDOWS_TCB: Oid = of("1.3.6.1.4.1.311.10.3.23");
    pub const THIRD_PARTY: Oid = of("1.3.6.1.4.1.311.10.3.25");
    pub const STORE: Oid = of("1.3.6.1.4.1.311.76.3.1");
    pub const MICROSOFT: Oid = of("1.3.6.1.4.1.311.76.8.1");
}

/// The level that goes with the usages in a signer's certificate, if all else is right. What others
/// made is not Windows, even if it was tested for it.
fn level_of(usages: &[Oid]) -> u8 {
    let has = |u| usages.contains(&u);
    match () {
        _ if has(oid::HARDWARE) || has(oid::THIRD_PARTY) => level::AUTHENTICODE,
        _ if has(oid::STORE) => level::STORE,
        _ if has(oid::WINDOWS_TCB) => level::WINDOWS_TCB,
        _ if has(oid::WINDOWS) => level::WINDOWS,
        _ if has(oid::MICROSOFT) => level::MICROSOFT,
        _ => level::AUTHENTICODE,
    }
}

/// One element: its tag, what is in it, and all of it.
#[derive(Clone, Copy)]
struct Item<'a> {
    tag: Tag,
    value: &'a [u8],
    whole: &'a [u8],
}
impl<'a> Item<'a> {
    fn is(self, tag: Tag) -> Result<Self> {
        if self.tag == tag { Ok(self) } else { Err(Broken) }
    }
    /// What is in a sequence or a set.
    fn items(self) -> Items<'a> {
        Items(self.value)
    }
    fn oid(self) -> Result<Oid> {
        self.is(Tag::ObjectIdentifier)?;
        Oid::from_bytes(self.value).map_err(|_| Broken)
    }
    fn is_part(self, n: u32) -> bool {
        self.tag.is_context_specific() && self.tag.number() == TagNumber(n)
    }
}
/// The elements that follow one another.
#[derive(Clone)]
struct Items<'a>(&'a [u8]);
impl<'a> Items<'a> {
    fn one(&mut self) -> Result<Item<'a>> {
        self.next().ok_or(Broken)?
    }
    fn seq(&mut self) -> Result<Items<'a>> {
        Ok(self.one()?.is(Tag::Sequence)?.items())
    }
    fn set(&mut self) -> Result<Items<'a>> {
        Ok(self.one()?.is(Tag::Set)?.items())
    }
    /// The next one if it is the part with this number, which may be left out.
    fn part(&mut self, n: u32) -> Result<Option<Item<'a>>> {
        match self.clone().next() {
            Some(i) if i?.is_part(n) => self.one().map(Some),
            _ => Ok(None),
        }
    }
    fn end(mut self) -> Result<()> {
        if self.next().is_none() { Ok(()) } else { Err(Broken) }
    }
}
impl<'a> Iterator for Items<'a> {
    type Item = Result<Item<'a>>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.0.is_empty() {
            return None;
        }
        let mut read = || {
            let mut r = SliceReader::new(self.0)?;
            let any = AnyRef::decode(&mut r)?;
            let n = usize::try_from(r.position()).map_err(|_| Broken)?;
            let (whole, rest) = self.0.split_at_checked(n).ok_or(Broken)?;
            self.0 = rest;
            Ok(Item { tag: any.tag(), value: any.value(), whole })
        };
        let r = read();
        if r.is_err() {
            self.0 = &[];
        }
        Some(r)
    }
}

/// An algorithm, whose parameters are none or NULL.
fn algorithm(mut i: Items) -> Result<Oid> {
    let id = i.one()?.oid()?;
    if let Some(p) = i.next() {
        p?.is(Tag::Null)?;
    }
    i.end()?;
    Ok(id)
}

/// Lists longer than this are no use to anybody but to keep us busy.
const CERTIFICATES: usize = 64;
const CHAIN: usize = 8;
const SIGNATURES: usize = 8;

struct Known<'a> {
    certificate: Certificate,
    /// What of it is signed, as it is written there.
    body: &'a [u8],
}
impl<'a> Known<'a> {
    fn parse(c: Item<'a>) -> Result<Self> {
        Ok(Known { certificate: Certificate::from_der(c.whole)?, body: c.items().one()?.whole })
    }
}
impl std::ops::Deref for Known<'_> {
    type Target = Certificate;
    fn deref(&self) -> &Certificate {
        &self.certificate
    }
}

/// Something signed, its certificates, and by whom.
struct Signed<'a> {
    kind: Oid,
    /// Without its own tag and length, which are not signed.
    content: &'a [u8],
    certificates: Vec<Known<'a>>,
    signer: Signer<'a>,
}
struct Signer<'a> {
    id: Item<'a>,
    hash: Hash,
    /// What the signature is of, if that is not the content itself.
    attributes: Option<Item<'a>>,
    signature: &'a [u8],
    unsigned: Option<Item<'a>>,
}

impl<'a> Signed<'a> {
    fn parse(data: &'a [u8]) -> Result<Self> {
        let mut info = Items(data).seq()?;
        if info.one()?.oid()? != oid::SIGNED_DATA {
            return Err(Broken);
        }
        let mut s = info.part(0)?.ok_or(Broken)?.items().seq()?;
        s.one()?.is(Tag::Integer)?;
        s.set()?;
        let mut content = s.seq()?;
        let kind = content.one()?.oid()?;
        let content = content.part(0)?.ok_or(Broken)?.items().one()?.value;
        let mut certificates = vec![];
        for c in s.part(0)?.into_iter().flat_map(Item::items).take(CERTIFICATES) {
            // What is in there besides is not for us.
            certificates.extend(Known::parse(c?));
        }
        s.part(1)?;
        let mut signers = s.set()?;
        let signer = Signer::parse(signers.seq()?)?;
        signers.end()?;
        s.end()?;
        Ok(Signed { kind, content, certificates, signer })
    }

    /// Whose signature it is: the index of the certificate. The content is what was signed then.
    fn signed_by(&self) -> Result<usize> {
        let s = &self.signer;
        let digest = s.hash.sum([self.content]);
        let digest = match s.attributes {
            None => digest,
            Some(all) => {
                let value = |id| attribute(all, id)?.ok_or(Broken);
                if value(oid::MESSAGE_DIGEST)?.is(Tag::OctetString)?.value != digest {
                    return Err(Changed);
                }
                if value(oid::CONTENT_TYPE)?.oid()? != self.kind {
                    return Err(Broken);
                }
                // As the set that they are, and not by the number that they have here.
                s.hash.sum([&[0x31], &all.whole[1..]])
            }
        };
        let i = self.certificates.iter().position(|c| s.is(c)).ok_or(Untrusted)?;
        check(&self.certificates[i], s.hash, &digest, s.signature)?;
        Ok(i)
    }

    /// What is known of it, if it may be used for `usage`.
    fn verify(&self, usage: Oid, anchors: &[Anchor], now: u64) -> Result<Verdict> {
        let by = self.signed_by()?;
        let signer = &self.certificates[by];
        let usages = usages(signer)?.ok_or(Untrusted)?;
        let time = match self.time(anchors, now)? {
            Some(t) if !usages.contains(&oid::LIFETIME) => t,
            _ => now,
        };
        // Any usage is not enough for code: who meant that says so.
        if !usages.contains(&usage) {
            return Err(Untrusted);
        }
        chain(signer, &self.certificates, usage, anchors, time)?;
        Ok(Verdict { level: level_of(&usages), signer: common_name(signer.tbs_certificate().subject()) })
    }

    /// When it was signed, if somebody who may say so does.
    fn time(&self, anchors: &[Anchor], now: u64) -> Result<Option<u64>> {
        let Some(all) = self.signer.unsigned else { return Ok(None) };
        let Some(token) = attribute(all, oid::TIMESTAMP)? else { return Ok(None) };
        let token = Signed::parse(token.whole)?;
        if token.kind != oid::TIMESTAMP_INFO {
            return Err(Broken);
        }
        let mut info = Items(token.content).seq()?;
        info.one()?.is(Tag::Integer)?;
        info.one()?.oid()?;
        let mut imprint = info.seq()?;
        let hash = Hash::of(algorithm(imprint.seq()?)?)?;
        if imprint.one()?.is(Tag::OctetString)?.value != hash.sum([self.signer.signature]) {
            return Err(Changed);
        }
        info.one()?.is(Tag::Integer)?;
        let time = generalized(info.one()?.is(Tag::GeneralizedTime)?.value)?;
        let signer = &token.certificates[token.signed_by()?];
        if time > now || !usages(signer)?.is_some_and(|u| u == [oid::TIME_STAMPING]) {
            return Err(Untrusted);
        }
        chain(signer, &token.certificates, oid::TIME_STAMPING, anchors, time)?;
        Ok(Some(time))
    }
}

impl<'a> Signer<'a> {
    fn parse(mut i: Items<'a>) -> Result<Self> {
        i.one()?.is(Tag::Integer)?;
        let id = i.one()?;
        let hash = Hash::of(algorithm(i.seq()?)?)?;
        let attributes = i.part(0)?;
        match algorithm(i.seq()?)? {
            oid::RSA => {}
            a if Hash::of(a)? == hash && a != oid::SHA256 && a != oid::SHA384 && a != oid::SHA512 => {}
            _ => return Err(Algorithm),
        }
        let signature = i.one()?.is(Tag::OctetString)?.value;
        let unsigned = i.part(1)?;
        i.end()?;
        Ok(Signer { id, hash, attributes, signature, unsigned })
    }
    /// Whether it says that it is this one: by its issuer and number, or by its key's identifier.
    fn is(&self, c: &Certificate) -> bool {
        use x509_cert::{der::Encode, ext::pkix::SubjectKeyIdentifier};
        let c = c.tbs_certificate();
        if self.id.is_part(0) {
            let id = c.get_extension::<SubjectKeyIdentifier>().ok().flatten();
            return id.is_some_and(|i| i.1.0.as_bytes() == self.id.value);
        }
        let mut i = self.id.items();
        let (Ok(issuer), Ok(number)) = (i.one(), i.one()) else { return false };
        self.id.tag == Tag::Sequence && number.tag == Tag::Integer && c.serial_number().as_bytes() == number.value
            && c.issuer().to_der().is_ok_and(|n| n == issuer.whole)
    }
}

/// The value of an attribute, which has to have just one.
fn attribute<'a>(all: Item<'a>, id: Oid) -> Result<Option<Item<'a>>> {
    let mut found = None;
    for a in all.items() {
        let mut a = a?.is(Tag::Sequence)?.items();
        if a.one()?.oid()? == id {
            let mut values = a.set()?;
            let v = values.one()?;
            values.end()?;
            if found.replace(v).is_some() {
                return Err(Broken);
            }
        }
    }
    Ok(found)
}

/// Whether a signature is by the key in a certificate.
fn check(by: &Certificate, hash: Hash, digest: &[u8], signature: &[u8]) -> Result<()> {
    let key = by.tbs_certificate().subject_public_key_info();
    if key.algorithm.oid != oid::RSA {
        return Err(Algorithm);
    }
    let key = PublicKey::from_pkcs1_der(key.subject_public_key.as_bytes().ok_or(Broken)?).map_err(|_| Broken)?;
    check_key(key, hash, digest, signature)
}
fn check_key(key: PublicKey, hash: Hash, digest: &[u8], signature: &[u8]) -> Result<()> {
    use rsa::traits::PublicKeyParts;
    if key.size() < 256 {
        return Err(Algorithm);
    }
    let s = Signature::try_from(signature).map_err(|_| Forged)?;
    match hash {
        Hash::Sha256 => pkcs1v15::VerifyingKey::<Sha256>::new(key).verify_prehash(digest, &s),
        Hash::Sha384 => pkcs1v15::VerifyingKey::<Sha384>::new(key).verify_prehash(digest, &s),
        Hash::Sha512 => pkcs1v15::VerifyingKey::<Sha512>::new(key).verify_prehash(digest, &s),
    }
    .map_err(|_| Forged)
}

/// The usages that a certificate is restricted to.
fn usages(c: &Certificate) -> Result<Option<Vec<Oid>>> {
    let e = c.tbs_certificate().get_extension::<ExtendedKeyUsage>().map_err(|_| Broken)?;
    Ok(e.map(|e| e.1.0))
}

/// Follows a certificate to a root. Each has to be valid at `time`, be allowed to issue the one
/// before, and not exclude the usage.
fn chain(leaf: &Known, others: &[Known], usage: Oid, anchors: &[Anchor], time: u64) -> Result<()> {
    let mut at = leaf;
    for depth in 0..CHAIN {
        let t = at.tbs_certificate();
        let (from, to) = (t.validity().not_before, t.validity().not_after);
        if !(from.to_unix_duration().as_secs()..=to.to_unix_duration().as_secs()).contains(&time) {
            return Err(Expired);
        }
        for e in t.extensions().into_iter().flatten() {
            if e.critical && ![oid::BASIC_CONSTRAINTS, oid::KEY_USAGE, oid::EXTENDED_USAGE].contains(&e.extn_id) {
                return Err(Untrusted);
            }
        }
        let key = t.get_extension::<KeyUsage>().map_err(|_| Broken)?.map(|e| e.1);
        if depth == 0 {
            if key.is_some_and(|k| !k.digital_signature()) {
                return Err(Untrusted);
            }
        } else {
            let limits = t.get_extension::<BasicConstraints>().map_err(|_| Broken)?.ok_or(Untrusted)?.1;
            if !limits.ca || limits.path_len_constraint.is_some_and(|n| depth - 1 > n.into()) {
                return Err(Untrusted);
            }
            if key.is_some_and(|k| !k.key_cert_sign()) || usages(at)?.is_some_and(|u| !u.contains(&usage) && !u.contains(&oid::ANY_USAGE)) {
                return Err(Untrusted);
            }
        }

        let (a, signature) = (at.signature_algorithm(), at.signature().as_bytes().ok_or(Broken)?);
        if a != t.signature() {
            return Err(Broken);
        }
        let hash = match a.oid {
            oid::RSA_SHA256 | oid::RSA_SHA384 | oid::RSA_SHA512 => Hash::of(a.oid)?,
            _ => return Err(Algorithm),
        };
        let digest = hash.sum([at.body]);
        let issuer = common_name(t.issuer());
        for a in anchors.iter().filter(|a| a.name == issuer) {
            let (n, e) = (rsa::BoxedUint::from_be_slice_vartime(a.modulus), rsa::BoxedUint::from(65537u32));
            if check_key(PublicKey::new(n, e).map_err(|_| Broken)?, hash, &digest, signature).is_ok() {
                return Ok(());
            }
        }
        // Several may have the name.
        let by = others.iter().filter(|c| c.tbs_certificate().subject() == t.issuer() && !std::ptr::eq(*c, at)).take(4);
        at = by.into_iter().find(|c| check(c, hash, &digest, signature).is_ok()).ok_or(Untrusted)?;
    }
    Err(Untrusted)
}

fn common_name(n: &x509_cert::name::Name) -> String {
    let of = |a: &x509_cert::attr::AttributeTypeAndValue| (a.oid == oid::COMMON_NAME).then(|| String::from_utf8_lossy(a.value.value()).into_owned());
    n.iter().find_map(of).unwrap_or_default()
}

/// Seconds since 1970 of `20240131235959Z`, maybe with a fraction.
fn generalized(t: &[u8]) -> Result<u64> {
    let whole = t.get(..14).ok_or(Broken)?;
    let fraction = t[14..].strip_suffix(b"Z").ok_or(Broken)?;
    if fraction.first().is_some_and(|c| *c != b'.') || fraction.iter().skip(1).any(|c| !c.is_ascii_digit()) {
        return Err(Broken);
    }
    let whole = [whole, b"Z"].concat();
    let t = x509_cert::der::asn1::GeneralizedTime::from_der(&[&[0x18, 15], &whole[..]].concat())?;
    Ok(t.to_unix_duration().as_secs())
}

/// Verifies the signature that an image has in its file. If it has several, the best counts; if none
/// is good, what is wrong with the first.
pub fn image(file: &[u8], anchors: &[Anchor], now: u64) -> Result<Verdict> {
    let pe = pe::Pe::parse(file)?;
    let mut best = Err(Unsigned);
    let mut take = |r: Result<Verdict>| {
        best = match (std::mem::replace(&mut best, Err(Unsigned)), r) {
            (Ok(a), Ok(b)) => Ok(if b.level > a.level { b } else { a }),
            (Ok(v), _) | (Err(_), Ok(v)) => Ok(v),
            (Err(Unsigned), e) | (e, _) => e,
        };
    };
    let mut left = SIGNATURES;
    for data in pe.signatures().take(SIGNATURES) {
        // Something may be behind it to fill up.
        let s = match data.and_then(|d| Items(d).one()).and_then(|i| Signed::parse(i.whole)) {
            Ok(s) => s,
            Err(e) => {
                take(Err(e));
                continue;
            }
        };
        take(of_image(&pe, &s, anchors, now));
        for n in s.signer.unsigned.into_iter().flat_map(nested) {
            left -= 1;
            if left == 0 {
                return best;
            }
            take(Signed::parse(n).and_then(|s| of_image(&pe, &s, anchors, now)));
        }
    }
    best
}
/// Signatures that are kept with another one, for those who do not know its hash.
fn nested<'a>(all: Item<'a>) -> Vec<&'a [u8]> {
    let of = |a: Item<'a>| -> Result<Option<Items<'a>>> {
        let mut i = a.items();
        (i.one()?.oid()? == oid::NESTED).then(|| i.set()).transpose()
    };
    all.items().flatten().filter_map(|a| of(a).ok().flatten()).flatten().flatten().map(|i| i.whole).collect()
}
fn of_image(pe: &pe::Pe, s: &Signed, anchors: &[Anchor], now: u64) -> Result<Verdict> {
    if s.kind != oid::INDIRECT_DATA {
        return Err(Broken);
    }
    // SpcIndirectDataContent: of what, and its hash.
    let mut i = Items(s.content);
    if i.seq()?.one()?.oid()? != oid::PE_IMAGE {
        return Err(Broken);
    }
    let mut digest = i.seq()?;
    i.end()?;
    let hash = Hash::of(algorithm(digest.seq()?)?)?;
    if pe.sum(hash) != digest.one()?.is(Tag::OctetString)?.value {
        return Err(Changed);
    }
    s.verify(oid::CODE_SIGNING, anchors, now)
}

#[cfg(test)]
mod tests;
