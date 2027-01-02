//! The processor's caches, as the host describes them.
use std::{fs, path::Path, sync::OnceLock};

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Cache {
    pub level: u8,
    /// PROCESSOR_CACHE_TYPE: 0 for everything, 1 for instructions, 2 for data.
    pub kind: u32,
    pub size: u32,
    /// 0 if any line can be anywhere.
    pub ways: u32,
    pub line: u32,
    /// How many processors share it.
    pub shared: u32,
}

/// Numbers and ranges of them, with commas.
fn count(list: &str) -> Option<u32> {
    let n = |s: &str| s.parse::<u32>().ok();
    list.split(',').map(|r| match r.split_once('-') {
        Some((a, b)) => Some(n(b)?.checked_sub(n(a)?)? + 1),
        None => n(r).map(|_| 1),
    }).sum()
}

fn one(read: impl Fn(&str) -> Option<String>) -> Option<Cache> {
    let n = |name| read(name)?.parse::<u32>().ok();
    let kind = match read("type")?.as_str() {
        "Unified" => 0,
        "Instruction" => 1,
        "Data" => 2,
        _ => return None,
    };
    Some(Cache {
        level: n("level")? as u8,
        kind,
        size: read("size")?.strip_suffix('K')?.parse::<u32>().ok()? << 10,
        ways: n("ways_of_associativity").unwrap_or(0),
        line: n("coherency_line_size")?,
        shared: count(&read("shared_cpu_list")?)?.max(1),
    })
}

fn of_host() -> Vec<Cache> {
    let of = |i: u32| {
        let dir = format!("/sys/devices/system/cpu/cpu0/cache/index{i}");
        one(|name| Some(fs::read_to_string(Path::new(&dir).join(name)).ok()?.trim().into()))
    };
    let mut all: Vec<_> = (0..8).filter_map(of).filter(|c| (1..=3).contains(&c.level)).collect();
    if all.is_empty() {
        // The host does not say. Programs size what they do by this, so it is something usual.
        all.push(Cache { level: 2, kind: 0, size: 1 << 20, ways: 8, line: 64, shared: 1 });
    }
    all
}

pub fn all() -> &'static [Cache] {
    // Without memory from the heap, which outlives the process.
    static ALL: OnceLock<([Cache; 8], usize)> = OnceLock::new();
    let (all, n) = ALL.get_or_init(|| {
        let found = of_host();
        (std::array::from_fn(|i| found[i.min(found.len() - 1)]), found.len())
    });
    &all[..*n]
}

/// The processors, of `n`, that each of these caches serves.
pub fn groups(c: &Cache, n: u32) -> impl Iterator<Item = u64> {
    let of = |(from, to): (u32, u32)| u64::MAX >> (64 - (to - from)) << from;
    let shared = c.shared;
    (0..n).step_by(shared as usize).map(move |i| of((i, n.min(i + shared))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_the_words_of_the_host() {
        let text = |name: &str| {
            let v = [("type", "Unified"), ("level", "3"), ("size", "32768K"), ("ways_of_associativity", "16"), ("coherency_line_size", "64"), ("shared_cpu_list", "0-3,8-11")];
            v.iter().find(|p| p.0 == name).map(|p| p.1.to_string())
        };
        let c = one(text).unwrap();
        assert_eq!(c, Cache { level: 3, kind: 0, size: 32 << 20, ways: 16, line: 64, shared: 8 });
        assert_eq!(groups(&c, 10).collect::<Vec<_>>(), [0xFF, 0x300]);
        assert_eq!(groups(&c, 64).last(), Some(0xFF << 56));
        assert_eq!(one(|_| None), None);
        assert_eq!((count("5"), count("3-1"), count("")), (Some(1), None, None));
    }
}
