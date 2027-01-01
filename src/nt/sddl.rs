//! Security descriptors written as text, such as `O:SYD:P(A;;GA;;;BA)`.
use super::{
    security::{Descriptor, acl},
    token::{Sid, sid},
};
use crate::status::*;

type Ace = (u8, u8, Vec<u8>);

fn known(name: &str) -> Option<Sid> {
    let (authority, subs): (u8, &[u32]) = match name {
        "WD" => (1, &[0]),
        "CO" => (3, &[0]),
        "CG" => (3, &[1]),
        "OW" => (3, &[4]),
        "NU" => (5, &[2]),
        "IU" => (5, &[4]),
        "SU" => (5, &[6]),
        "AN" => (5, &[7]),
        "ED" => (5, &[9]),
        "PS" => (5, &[10]),
        "AU" => (5, &[11]),
        "RC" => (5, &[12]),
        "SY" => (5, &[18]),
        "LS" => (5, &[19]),
        "NS" => (5, &[20]),
        "WR" => (5, &[33]),
        "UD" => (5, &[84, 0, 0, 0, 0, 0]),
        "BA" => (5, &[32, 544]),
        "BU" => (5, &[32, 545]),
        "BG" => (5, &[32, 546]),
        "PU" => (5, &[32, 547]),
        "AO" => (5, &[32, 548]),
        "SO" => (5, &[32, 549]),
        "PO" => (5, &[32, 550]),
        "BO" => (5, &[32, 551]),
        "RE" => (5, &[32, 552]),
        "RU" => (5, &[32, 554]),
        "RD" => (5, &[32, 555]),
        "NO" => (5, &[32, 556]),
        "MU" => (5, &[32, 558]),
        "LU" => (5, &[32, 559]),
        "IS" => (5, &[32, 568]),
        "CY" => (5, &[32, 569]),
        "ER" => (5, &[32, 573]),
        "AC" => (15, &[2, 1]),
        "LW" => (16, &[0x1000]),
        "ME" => (16, &[0x2000]),
        "MP" => (16, &[0x2100]),
        "HI" => (16, &[0x3000]),
        "SI" => (16, &[0x4000]),
        _ => return None,
    };
    Some(sid(authority, subs))
}

fn number(s: &str) -> Option<u32> {
    match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(h) => u32::from_str_radix(h, 16).ok(),
        None => s.parse().ok(),
    }
}

/// A name of two letters or `S-1-...`.
pub fn identifier(s: &str) -> Option<Sid> {
    let Some(rest) = s.strip_prefix("S-1-") else { return known(s) };
    let mut parts = rest.split('-').map(number);
    let authority = u8::try_from(parts.next()??).ok()?;
    let subs: Vec<u32> = parts.collect::<Option<_>>()?;
    (1..=15).contains(&subs.len()).then(|| sid(authority, &subs))
}

/// Pairs of letters, each with a value.
fn letters(mut s: &str, table: &[(&str, u32)]) -> Option<u32> {
    let mut v = 0;
    while !s.is_empty() {
        let (name, bits) = table.iter().find(|t| s.starts_with(t.0))?;
        v |= bits;
        s = &s[name.len()..];
    }
    Some(v)
}

const RIGHTS: &[(&str, u32)] = &[
    ("GA", 1 << 28), ("GX", 1 << 29), ("GW", 1 << 30), ("GR", 1 << 31),
    ("RC", 1 << 17), ("SD", 1 << 16), ("WD", 1 << 18), ("WO", 1 << 19),
    ("RP", 0x10), ("WP", 0x20), ("CC", 1), ("DC", 2), ("LC", 4), ("SW", 8), ("LO", 0x80), ("DT", 0x40), ("CR", 0x100),
    ("FA", 0x1F_01FF), ("FR", 0x12_0089), ("FW", 0x12_0116), ("FX", 0x12_00A0),
    ("KA", 0xF_003F), ("KR", 0x2_0019), ("KW", 0x2_0006), ("KX", 0x2_0019),
    ("NW", 1), ("NR", 2), ("NX", 4),
];
const FLAGS: &[(&str, u32)] =
    &[("OI", 1), ("CI", 2), ("NP", 4), ("IO", 8), ("ID", 0x10), ("SA", 0x40), ("FA", 0x80), ("CR", 0x20)];

fn entry(s: &str) -> Option<Ace> {
    let f: Vec<&str> = s.split(';').map(str::trim).collect();
    let [kind, flags, rights, "", "", who] = f[..] else { return None };
    let kind = match kind {
        "A" => 0,
        "D" => 1,
        "AU" => 2,
        "AL" => 3,
        "ML" => 0x11,
        "TL" => 0x14,
        _ => return None,
    };
    let mask = number(rights).or_else(|| letters(rights, RIGHTS))?;
    let mut body = mask.to_le_bytes().to_vec();
    body.extend(identifier(who)?);
    Some((kind, letters(flags, FLAGS)? as u8, body))
}

/// Flags and entries of a list.
fn list(s: &str) -> Option<(u32, Option<Vec<u8>>)> {
    let (flags, mut rest) = s.split_at(s.find('(').unwrap_or(s.len()));
    if flags.trim() == "NO_ACCESS_CONTROL" {
        return Some((0, Some(vec![])));
    }
    let flags = letters(flags.trim(), &[("AR", 0x100), ("AI", 0x400), ("P", 0x1000)])?;
    let mut all = vec![];
    while let Some(r) = rest.trim_start().strip_prefix('(') {
        let end = r.find(')')?;
        all.push(entry(&r[..end])?);
        rest = &r[end + 1..];
    }
    rest.trim().is_empty().then(|| (flags, Some(acl(2, &all))))
}

pub fn parse(s: &str) -> Result<Descriptor> {
    let mut d = Descriptor::default();
    // A part begins with a letter before a colon, which is nowhere else.
    let mut marks: Vec<usize> = s.match_indices(':').filter_map(|(i, _)| i.checked_sub(1)).collect();
    if marks.first() != Some(&0) && !s.is_empty() {
        return Err(INVALID_PARAMETER);
    }
    marks.push(s.len());
    for w in marks.windows(2) {
        let (name, text) = (&s[w[0]..w[0] + 1], s[w[0] + 2..w[1]].trim());
        let ok = match name {
            "O" => identifier(text).map(|i| d.owner = i),
            "G" => identifier(text).map(|i| d.group = i),
            "D" => list(text).map(|(f, l)| {
                d.control |= f as u16;
                d.dacl = l;
            }),
            "S" => list(text).map(|(f, l)| {
                d.control |= (f << 1) as u16;
                d.sacl = l;
            }),
            _ => None,
        };
        ok.ok_or(INVALID_PARAMETER)?;
    }
    Ok(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_what_drivers_write() {
        let d = parse("D:(A;;GA;;;SY)(A;;0x001F0003;;;WD)(A;;0x001F0003;;;AC)").unwrap();
        let l = d.dacl.unwrap();
        assert_eq!((l[0], l[4], l.len()), (2, 3, 8 + 20 + 20 + 24));
        assert!(d.sacl.is_none() && d.owner.is_empty());
        let d = parse("O:BAG:SYD:PAI(D;OICI;GRGW;;;S-1-5-32-545)S:(ML;;NW;;;LW)").unwrap();
        assert_eq!((d.control, d.owner, d.group), (0x1400, sid(5, &[32, 544]), sid(5, &[18])));
        assert_eq!(d.dacl.unwrap()[8..16], [1, 3, 24, 0, 0, 0, 0, 0xC0]);
        assert_eq!(d.sacl.unwrap()[8], 0x11);
        assert!(parse("D:(A;;GA;;;??)").is_err() && parse("x").is_err());
    }
}
