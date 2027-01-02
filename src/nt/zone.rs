//! The time zone: as it is configured in the registry, and what of it holds at a given time.
use super::{Blob, registry, token};
use crate::{boot, status::*, vm};
use wk_registry::utf16;

const KEY: &str = r"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Control\TimeZoneInformation";
const MINUTE: i64 = 600_000_000;
const DAY: i64 = 1440 * MINUTE;
/// Days from 1601, where the time of NT begins, to 1970.
const EPOCH: i64 = 134_774;
/// Bytes of a name, and where the parts of RTL_DYNAMIC_TIME_ZONE_INFORMATION are.
const NAME: usize = 64;
const NAMED: [(&str, usize); 2] = [("StandardName", 4), ("DaylightName", 88)];
const STARTS: [(&str, usize); 2] = [("StandardStart", 68), ("DaylightStart", 152)];
const BIASES: [(&str, usize); 3] = [("Bias", 0), ("StandardBias", 84), ("DaylightBias", 168)];
const RULES: usize = 172;
const KEY_NAME: usize = 256;
const WHOLE: usize = RULES + KEY_NAME + 4;

/// RTL_TIME_ZONE_INFORMATION, as it is configured.
pub fn information() -> Blob {
    let mut b = Blob::default().zero(RULES);
    let mut put = |at: usize, max: usize, v: &[u8]| {
        let n = v.len().min(max);
        b.0[at..at + n].copy_from_slice(&v[..n]);
    };
    for (n, at) in NAMED {
        put(at, NAME, &Blob::default().wide(&registry::text(KEY, n).unwrap_or_default()).0);
    }
    for (n, at) in STARTS {
        put(at, 16, &registry::bytes(KEY, n).unwrap_or_default());
    }
    for (n, at) in BIASES {
        put(at, 4, &registry::number(KEY, n).unwrap_or(0).to_le_bytes());
    }
    b
}

/// RTL_DYNAMIC_TIME_ZONE_INFORMATION: with the name of the key that has the zone's rules.
pub fn dynamic() -> Blob {
    let mut b = information().wide(&registry::text(KEY, "TimeZoneKeyName").unwrap_or_default());
    b.0.resize(RULES + KEY_NAME, 0);
    b.d(registry::number(KEY, "DynamicDaylightTimeDisabled").unwrap_or(0))
}

/// Configures another time zone, which holds at once. The name of its key is only known from the
/// longer form.
pub fn set(data: u64, len: u32) -> Result<Status> {
    const TIME_ZONE_PRIVILEGE: u32 = 34;
    if !matches!(len as usize, RULES | WHOLE) {
        return Err(INFO_LENGTH_MISMATCH);
    }
    if !token::effective().has(TIME_ZONE_PRIVILEGE) {
        return Err(PRIVILEGE_NOT_HELD);
    }
    let b = unsafe { vm::elements::<u8>(data, len as usize) };
    let text = |at: usize, n: usize| {
        let end = b[at..at + n].chunks(2).position(|c| c == [0, 0]).map_or(at + n, |i| at + 2 * i);
        [&b[at..end], &[0, 0]].concat()
    };
    let mut values: Vec<(&str, u32, Vec<u8>)> = Vec::new();
    values.extend(NAMED.map(|(n, at)| (n, 1, text(at, NAME))));
    values.extend(STARTS.map(|(n, at)| (n, 3, b[at..at + 16].to_vec())));
    values.extend(BIASES.map(|(n, at)| (n, 4, b[at..at + 4].to_vec())));
    if b.len() == WHOLE {
        values.push(("TimeZoneKeyName", 1, text(RULES, KEY_NAME)));
        // A BOOLEAN with padding behind it.
        values.push(("DynamicDaylightTimeDisabled", 4, vec![b[RULES + KEY_NAME], 0, 0, 0]));
    }
    {
        let mut r = registry::registry();
        let k = r.open_key(None, &utf16(KEY), false).map_err(|_| OBJECT_NAME_NOT_FOUND)?;
        for (n, kind, v) in values {
            r.set_value(k, &utf16(n), kind, &v).map_err(|_| UNSUCCESSFUL)?;
        }
    }
    boot::set_zone(crate::fs::nt_time(std::time::SystemTime::now()));
    Ok(SUCCESS)
}

/// What holds from one change of the clocks to the next.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Zone {
    /// 0: no daylight saving time, 1: standard, 2: daylight saving time
    pub id: u32,
    /// What to add to the local time for UTC, in units of 100 ns.
    pub bias: i64,
    pub from: u64,
    pub until: u64,
}

/// The time zone at a time.
pub fn at(now: u64) -> Zone {
    let disabled = registry::number(KEY, "DynamicDaylightTimeDisabled").unwrap_or(0) != 0;
    find(&information().0, disabled, now)
}

fn find(b: &[u8], disabled: bool, now: u64) -> Zone {
    let bias = |i: usize| i64::from(i32::from_le_bytes(b[i..i + 4].try_into().unwrap())) * MINUTE;
    let rule = |at: usize| -> [i64; 8] {
        std::array::from_fn(|i| u16::from_le_bytes([b[at + 2 * i], b[at + 2 * i + 1]]).into())
    };
    let [all, standard, daylight] = BIASES.map(|(_, at)| bias(at));
    let [to_standard, to_daylight] = STARTS.map(|(_, at)| rule(at));
    let always = Zone { id: 0, bias: all, from: 0, until: u64::MAX };
    if disabled || to_standard[1] == 0 || to_daylight[1] == 0 {
        return always;
    }
    let year = date(now as i64 / DAY - EPOCH).0;
    // Each change is told in the local time that holds until then.
    let mut changes: Vec<(u64, u32, i64)> = (year - 1..=year + 1)
        .flat_map(|y| {
            let s = start(&to_standard, y).map(|t| ((t + all + daylight).max(0) as u64, 1, all + standard));
            let d = start(&to_daylight, y).map(|t| ((t + all + standard).max(0) as u64, 2, all + daylight));
            [s, d]
        })
        .flatten()
        .collect();
    changes.sort();
    let next = changes.partition_point(|c| c.0 <= now);
    let until = changes.get(next).map_or(u64::MAX, |c| c.0);
    match next.checked_sub(1) {
        Some(i) => Zone { id: changes[i].1, bias: changes[i].2, from: changes[i].0, until },
        None => Zone { until, ..always },
    }
}

/// When a TIME_FIELDS of a rule is in a year: year, month, day, hour, minute, second,
/// millisecond, weekday. Without a year the day is which one of these weekdays in the month, and
/// 5 the last.
fn start(rule: &[i64; 8], year: i64) -> Option<i64> {
    let [y, month, day, hour, minute, second, milli, weekday] = *rule;
    let day = if y != 0 {
        if y != year {
            return None;
        }
        days(year, month, day)
    } else {
        let first = days(year, month, 1);
        let end = if month == 12 { days(year + 1, 1, 1) } else { days(year, month + 1, 1) };
        // 1970 began on a Thursday.
        let d = first + (weekday - (first + 4)).rem_euclid(7) + 7 * (day - 1);
        if d >= end { d - 7 } else { d }
    };
    Some((day + EPOCH) * DAY + (hour * 60 + minute) * MINUTE + second * 10_000_000 + milli * 10_000)
}

/// Days since 1970 of a date. Years are counted from March, so that the leap day is at the end.
fn days(year: i64, month: i64, day: i64) -> i64 {
    let y = if month > 2 { year } else { year - 1 };
    let in_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    365 * y + y.div_euclid(4) - y.div_euclid(100) + y.div_euclid(400) + in_year - 719_468
}

/// The year, month and day, by days since 1970.
fn date(n: i64) -> (i64, i64, i64) {
    let mut year = 1970 + n.div_euclid(366);
    while days(year + 1, 1, 1) <= n {
        year += 1;
    }
    let month = (2..=12).rev().find(|m| days(year, *m, 1) <= n).unwrap_or(1);
    (year, month, n - days(year, month, 1) + 1)
}

/// The year, month and day of a time of NT.
pub fn day(time: u64) -> (i64, i64, i64) {
    date(time as i64 / DAY - EPOCH)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utc(y: i64, m: i64, d: i64, hour: i64) -> u64 {
        ((days(y, m, d) + EPOCH) * DAY + hour * 60 * MINUTE) as u64
    }

    fn rules(biases: [i32; 3], starts: [[u16; 8]; 2]) -> Vec<u8> {
        let mut b = vec![0; RULES];
        for ((_, at), v) in BIASES.iter().zip(biases) {
            b[*at..at + 4].copy_from_slice(&v.to_le_bytes());
        }
        for ((_, at), v) in STARTS.iter().zip(starts) {
            b[*at..at + 16].copy_from_slice(&v.map(u16::to_le_bytes).concat());
        }
        b
    }

    #[test]
    fn dates() {
        for n in [-134_774, -1, 0, 58, 59, 60, 10_956, 11_016, 20_454, 47_540] {
            let (y, m, d) = date(n);
            assert_eq!(days(y, m, d), n);
        }
        assert_eq!((days(1970, 1, 1), date(-EPOCH), date(11_016)), (0, (1601, 1, 1), (2000, 2, 29)));
    }

    #[test]
    fn north() {
        // The second Sunday of March and the first of November, at two.
        let b = rules([480, 0, -60], [[0, 11, 1, 2, 0, 0, 0, 0], [0, 3, 2, 2, 0, 0, 0, 0]]);
        let (spring, autumn) = (utc(2026, 3, 8, 10), utc(2026, 11, 1, 9));
        let winter = find(&b, false, spring - 1);
        assert_eq!((winter.id, winter.bias, winter.until), (1, 480 * MINUTE, spring));
        assert_eq!(find(&b, false, spring), Zone { id: 2, bias: 420 * MINUTE, from: spring, until: autumn });
        assert_eq!(find(&b, false, autumn).id, 1);
        assert_eq!(find(&b, true, spring), Zone { id: 0, bias: 480 * MINUTE, from: 0, until: u64::MAX });
    }

    #[test]
    fn south_and_east() {
        // The first Sunday of April at three, and the first of October at two: summer is at the
        // turn of the year, and the local date is ahead.
        let b = rules([-600, 0, -60], [[0, 4, 1, 3, 0, 0, 0, 0], [0, 10, 1, 2, 0, 0, 0, 0]]);
        let z = find(&b, false, utc(2027, 1, 1, 0));
        let (from, until) = (utc(2026, 10, 3, 16), utc(2027, 4, 3, 16));
        assert_eq!(z, Zone { id: 2, bias: -660 * MINUTE, from, until });
    }

    #[test]
    fn last_of_the_month() {
        // The last Sundays of October and March.
        let b = rules([-60, 0, -60], [[0, 10, 5, 3, 0, 0, 0, 0], [0, 3, 5, 2, 0, 0, 0, 0]]);
        let z = find(&b, false, utc(2026, 7, 1, 0));
        assert_eq!((z.from, z.until), (utc(2026, 3, 29, 1), utc(2026, 10, 25, 1)));
    }

    #[test]
    fn without_daylight_saving() {
        let b = rules([-540, 0, -60], [[0; 8]; 2]);
        assert_eq!(find(&b, false, 0), Zone { id: 0, bias: -540 * MINUTE, from: 0, until: u64::MAX });
    }
}
