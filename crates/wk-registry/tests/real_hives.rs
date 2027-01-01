//! Checks against real Windows hives; skipped unless WK_WINROOT is set to a
//! directory holding `<arch>/Windows/System32/config`.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Instant;
use wk_registry::*;

fn roots() -> Vec<PathBuf> {
    let Some(root) = std::env::var_os("WK_WINROOT") else {
        eprintln!("WK_WINROOT unset, skipping");
        return vec![];
    };
    let found: Vec<_> = ["x64", "arm64"]
        .iter()
        .map(|a| PathBuf::from(&root).join(a))
        .filter(|p| p.exists())
        .collect();
    assert!(!found.is_empty());
    found
}

const HIVES: [(&str, &str); 6] = [
    (
        "Windows/System32/config/SYSTEM",
        r"\REGISTRY\MACHINE\SYSTEM",
    ),
    (
        "Windows/System32/config/SOFTWARE",
        r"\REGISTRY\MACHINE\SOFTWARE",
    ),
    ("Windows/System32/config/SAM", r"\REGISTRY\MACHINE\SAM"),
    (
        "Windows/System32/config/SECURITY",
        r"\REGISTRY\MACHINE\SECURITY",
    ),
    (
        "Windows/System32/config/DEFAULT",
        r"\REGISTRY\USER\.DEFAULT",
    ),
    (
        "Users/Default/NTUSER.DAT",
        r"\REGISTRY\USER\S-1-5-21-1-2-3-1001",
    ),
];

/// Counts allocated nk and vk cells by scanning bins, independent of the tree.
fn scan_cells(f: &[u8]) -> (usize, usize) {
    let u32_at = |o: usize| u32::from_le_bytes(f[o..o + 4].try_into().unwrap());
    let end = 4096 + u32_at(40) as usize;
    let (mut nk, mut vk, mut bin) = (0, 0, 4096);
    while bin < end {
        assert_eq!(&f[bin..bin + 4], b"hbin");
        let bin_end = bin + u32_at(bin + 8) as usize;
        let mut c = bin + 32;
        while c < bin_end {
            let size = u32_at(c) as i32;
            if size < 0 {
                nk += (&f[c + 4..c + 6] == b"nk") as usize;
                vk += (&f[c + 4..c + 6] == b"vk") as usize;
            }
            c += size.unsigned_abs() as usize;
        }
        bin = bin_end;
    }
    (nk, vk)
}

#[derive(Default, Debug)]
struct Stats {
    keys: usize,
    values: usize,
    data_bytes: usize,
    big_data: usize,
    classes: usize,
    links: usize,
    unsorted_subkey_lists: usize,
    unsorted_value_lists: usize,
    max_subkeys: usize,
}

fn walk_raw(h: &Hive) -> Stats {
    let mut s = Stats::default();
    let mut todo = vec![h.root()];
    while let Some(c) = todo.pop() {
        let k = h.key(c).unwrap();
        s.keys += 1;
        s.classes += !h.class(&k).unwrap().is_empty() as usize;
        s.links += (k.flags & regf::KEY_FLAG_SYMLINK != 0) as usize;
        assert!(h.security(&k).unwrap().len() >= 20);
        let subs = h.subkeys(&k).unwrap();
        s.max_subkeys = s.max_subkeys.max(subs.len());
        let names: Vec<_> = subs.iter().map(|&c| h.key(c).unwrap()).collect();
        assert!(names.iter().all(|n| n.parent == c));
        s.unsorted_subkey_lists +=
            !names.is_sorted_by(|a, b| a.name.cmp_ci(&b.name).is_lt()) as usize;
        let values: Vec<_> = h
            .values(&k)
            .unwrap()
            .iter()
            .map(|&v| h.value(v).unwrap())
            .collect();
        s.unsorted_value_lists +=
            !values.is_sorted_by(|a, b| a.name.cmp_ci(&b.name).is_lt()) as usize;
        for v in &values {
            let d = h.value_data(v).unwrap();
            assert_eq!(d.len(), v.data_len as usize);
            s.values += 1;
            s.data_bytes += d.len();
            s.big_data += matches!(d, std::borrow::Cow::Owned(_)) as usize;
        }
        todo.extend(subs);
    }
    s
}

type Tree = BTreeMap<Vec<u16>, (KeyInfo, Vec<u8>, Vec<(Vec<u16>, u32, Vec<u8>)>)>;

fn walk_registry(r: &mut Registry, top: KeyId) -> Tree {
    let mut out = Tree::new();
    let mut todo = vec![top];
    while let Some(k) = todo.pop() {
        let info = r.key_info(k).unwrap();
        for i in 0..info.subkeys {
            let name = r.enum_subkey(k, i).unwrap().name;
            todo.push(r.open_key(Some(k), &name, true).unwrap());
        }
        let values = (0..info.values)
            .map(|i| r.enum_value(k, i).unwrap())
            .map(|v| (v.name, v.ty, v.data.into_owned()))
            .collect();
        out.insert(
            r.key_path(k).unwrap(),
            (info, r.security(k).unwrap().to_vec(), values),
        );
    }
    out
}

#[test]
fn every_key_and_value_is_reachable() {
    for root in roots() {
        let extra = ["COMPONENTS", "DRIVERS", "BBI", "ELAM", "BCD-Template"].map(|f| {
            (
                format!("Windows/System32/config/{f}"),
                r"\REGISTRY\MACHINE\EXTRA",
            )
        });
        let all = HIVES
            .map(|(f, m)| (f.to_string(), m))
            .into_iter()
            .chain(extra);
        for (file, mount) in all {
            let bytes = std::fs::read(root.join(&file)).unwrap();
            let cells = scan_cells(&bytes);
            let hive = Hive::new(bytes).unwrap();
            let raw = walk_raw(&hive);
            println!(
                "{} {file}: scan nk/vk {cells:?} dirty={} v1.{} {raw:?}",
                root.file_name().unwrap().to_string_lossy(),
                hive.is_dirty(),
                hive.minor_version()
            );
            assert_eq!(cells, (raw.keys, raw.values));
            assert_eq!(raw.unsorted_subkey_lists, 0);
            let mut r = Registry::new();
            let k = r.load_hive(&utf16(mount), Some(hive), None).unwrap();
            let tree = walk_registry(&mut r, k);
            let real = || tree.values().filter(|e| !e.0.volatile);
            assert_eq!(real().count(), raw.keys);
            assert_eq!(real().map(|e| e.2.len()).sum::<usize>(), raw.values);
        }
    }
}

#[test]
fn upcase_matches_nt_table() {
    for root in roots() {
        let f = std::fs::read(root.join("Windows/System32/l_intl.nls")).unwrap();
        let w: Vec<u16> = Name::Utf16Le(&f).to_vec();
        let t = &w[2..];
        for c in 0..=u16::MAX {
            let i = c as usize;
            let row = t[t[i >> 8] as usize + (i >> 4 & 15)] as usize;
            assert_eq!(upcase(c), c.wrapping_add(t[row + (i & 15)]), "{c:#x}");
        }
    }
}

#[test]
fn well_known_data() {
    for root in roots() {
        let mut r = Registry::new();
        for (file, mount) in HIVES {
            let h = Hive::new(std::fs::read(root.join(file)).unwrap()).unwrap();
            r.load_hive(&utf16(mount), Some(h), None).unwrap();
        }
        let mut read = |path: &str, value: &str| {
            let k = r.open_key(None, &utf16(path), false).unwrap();
            let v = r.value(k, &utf16(value)).unwrap();
            let text = String::from_utf16_lossy(&Name::Utf16Le(&v.data).to_vec());
            (
                String::from_utf16_lossy(&r.key_path(k).unwrap()),
                text.trim_end_matches('\0').to_string(),
            )
        };
        let (_, build) = read(
            r"\Registry\Machine\Software\Microsoft\Windows NT\CurrentVersion",
            "CurrentBuild",
        );
        assert!(build.parse::<u32>().unwrap() >= 20000);
        let (path, acp) = read(
            r"\registry\machine\system\currentcontrolset\control\nls\codepage",
            "ACP",
        );
        assert!(path.starts_with(r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\"));
        assert!(acp.parse::<u32>().is_ok());
        println!("build {build}, ACP {acp} via {path}");
    }
}

#[test]
fn overlay_over_real_hives() {
    for root in roots() {
        for (file, mount) in HIVES {
            let load = || Hive::new(std::fs::read(root.join(file)).unwrap()).unwrap();
            let mut r = Registry::new();
            let top = r.load_hive(&utf16(mount), Some(load()), None).unwrap();
            let paths: Vec<_> = walk_registry(&mut r, top).into_keys().collect();
            // Touch every 7th key in one of several ways.
            for (i, p) in paths.iter().enumerate().skip(1).step_by(7) {
                let Ok(k) = r.open_key(None, p, true) else {
                    continue;
                };
                let info = r.key_info(k).unwrap();
                // Altering a control set itself would change which link is synthesized.
                if info.link || info.volatile || r.parent(k) == Ok(Some(top)) {
                    continue;
                }
                match i % 4 {
                    0 => r.set_value(k, &utf16("wk"), 3, &i.to_le_bytes()).unwrap(),
                    1 => {
                        let _ = r.delete_key(k);
                    }
                    2 => r.rename_key(k, &utf16(&format!("wk{i}"))).unwrap(),
                    _ => {
                        r.create_key(Some(k), &utf16("wk new"), &CreateOptions::default())
                            .unwrap();
                    }
                }
            }
            let expect = walk_registry(&mut r, top);
            let bytes = r.save_overlay(top).unwrap();
            let mut again = Registry::new();
            let top2 = again
                .load_hive(&utf16(mount), Some(load()), Some(&bytes))
                .unwrap();
            let mut got = walk_registry(&mut again, top2);
            for p in expect.keys().filter(|p| !got.contains_key(*p)).take(3) {
                println!("lost {}", String::from_utf16_lossy(p));
            }
            assert_eq!(got.len(), expect.len());
            for (path, mut e) in expect {
                let mut g = got.remove(&path).unwrap();
                if e.0.volatile {
                    // The synthesized link is made afresh on every load.
                    (e.0.last_write, g.0.last_write) = (0, 0);
                }
                assert!(g == e, "{}", String::from_utf16_lossy(&path));
            }
            assert!(again.save_overlay(top2).unwrap() == bytes);

            let tree = r.save_tree(top).unwrap();
            let mut copy = Registry::new();
            let top3 = copy.load_hive(&utf16(mount), None, Some(&tree)).unwrap();
            assert!(copy.save_tree(top3).unwrap() == tree);
            println!(
                "{file}: {} keys, overlay {} bytes, full tree {} bytes",
                paths.len(),
                bytes.len(),
                tree.len()
            );
        }
    }
}

#[test]
fn damaged_real_hives_never_panic() {
    let mut x = 0x1234_5678_9abc_def1u64;
    let mut rng = |n: usize| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x % n as u64) as usize
    };
    for root in roots() {
        for (file, mount) in HIVES {
            let good = std::fs::read(root.join(file)).unwrap();
            for _ in 0..10 {
                let mut f = good.clone();
                for _ in 0..f.len() / 2000 {
                    let at = 4096 + rng(f.len() - 4096);
                    f[at] = rng(256) as u8;
                }
                let Ok(h) = Hive::new(f) else { continue };
                let mut r = Registry::new();
                let Ok(k) = r.load_hive(&utf16(mount), Some(h), None) else {
                    continue;
                };
                let mut todo = vec![k];
                while let Some(k) = todo.pop() {
                    let _ = (r.key_info(k), r.security(k));
                    let mut i = 0;
                    while !matches!(r.enum_value(k, i), Err(Error::NoMoreEntries)) {
                        i += 1;
                    }
                    let mut i = 0;
                    loop {
                        match r.enum_subkey(k, i) {
                            Err(Error::NoMoreEntries) => break,
                            Err(_) => {}
                            // Damaged names may be empty, which reopens the key itself.
                            Ok(s) => {
                                if let Ok(c) = r.open_key(Some(k), &s.name, true) {
                                    if c > k {
                                        todo.push(c);
                                    }
                                }
                            }
                        }
                        i += 1;
                    }
                }
                let _ = (r.save_tree(k), r.save_overlay(k));
            }
        }
    }
}

#[test]
fn timing() {
    for root in roots() {
        let bytes = std::fs::read(root.join(HIVES[1].0)).unwrap();
        let mut r = Registry::new();
        let t = Instant::now();
        let k = r
            .load_hive(&utf16(HIVES[1].1), Some(Hive::new(bytes).unwrap()), None)
            .unwrap();
        let mount = t.elapsed();
        let path = utf16(r"Microsoft\Windows NT\CurrentVersion");
        let t = Instant::now();
        r.open_key(Some(k), &path, false).unwrap();
        let cold = t.elapsed();
        let t = Instant::now();
        for _ in 0..1000 {
            r.open_key(Some(k), &path, false).unwrap();
        }
        let warm = t.elapsed() / 1000;
        let t = Instant::now();
        let n = walk_registry(&mut r, k).len();
        println!("SOFTWARE: mount {mount:?}, open cold {cold:?} warm {warm:?}, full walk of {n} keys {:?}", t.elapsed());
    }
}
