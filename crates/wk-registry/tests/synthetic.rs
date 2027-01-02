use wk_registry::regf::base_block_checksum;
use wk_registry::*;

// ---- hive builder -----------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum List {
    Lf,
    Lh,
    Li,
    Ri,
}

struct Spec {
    name: Vec<u16>,
    wide: bool,
    flags: u16,
    class: &'static str,
    list: List,
    values: Vec<(&'static str, u32, Vec<u8>)>,
    children: Vec<Spec>,
}

fn key(name: &str) -> Spec {
    Spec {
        name: utf16(name),
        wide: !name.is_ascii(),
        flags: 0,
        class: "",
        list: List::Lh,
        values: vec![],
        children: vec![],
    }
}

impl Spec {
    fn val(mut self, name: &'static str, ty: u32, data: &[u8]) -> Self {
        self.values.push((name, ty, data.to_vec()));
        self
    }
    fn child(mut self, c: Spec) -> Self {
        self.children.push(c);
        self
    }
    fn list(mut self, l: List) -> Self {
        self.list = l;
        self
    }
}

const SD: &[u8] = &[
    1, 0, 4, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];
const STAMP: u64 = 0x01DA_0000_0000_0000;

#[derive(Default)]
struct Builder {
    bins: Vec<u8>,
}

impl Builder {
    fn alloc(&mut self, data: &[u8]) -> u32 {
        let off = self.bins.len() as u32;
        let size = (data.len() + 4).next_multiple_of(8);
        self.bins.extend((-(size as i32)).to_le_bytes());
        self.bins.extend(data);
        self.bins.resize(off as usize + size, 0);
        off
    }
    fn put(&mut self, cell: u32, at: usize, v: u32) {
        let p = cell as usize + 4 + at;
        self.bins[p..p + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn data(&mut self, d: &[u8]) -> u32 {
        if d.len() <= 16344 {
            return self.alloc(d);
        }
        let segments: Vec<u8> = d
            .chunks(16344)
            .flat_map(|c| self.alloc(c).to_le_bytes())
            .collect();
        let n = (segments.len() / 4) as u16;
        let list = self.alloc(&segments);
        self.alloc(
            &[
                b"db".as_slice(),
                &n.to_le_bytes(),
                &list.to_le_bytes(),
                &[0; 4],
            ]
            .concat(),
        )
    }
    fn leaf(&mut self, kind: List, cells: &[u32]) -> u32 {
        let sig = match kind {
            List::Lf => b"lf",
            List::Li => b"li",
            _ => b"lh",
        };
        let mut d = [sig.as_slice(), &(cells.len() as u16).to_le_bytes()].concat();
        for c in cells {
            d.extend(c.to_le_bytes());
            if kind != List::Li {
                d.extend([0; 4]);
            }
        }
        self.alloc(&d)
    }
    fn key(&mut self, s: &Spec, parent: u32, sk: u32) -> u32 {
        let name: Vec<u8> = if s.wide {
            s.name.iter().flat_map(|c| c.to_le_bytes()).collect()
        } else {
            s.name.iter().map(|&c| c as u8).collect()
        };
        let class: Vec<u8> = s
            .class
            .encode_utf16()
            .flat_map(|c| c.to_le_bytes())
            .collect();
        let mut nk = vec![0; 76];
        nk[..2].copy_from_slice(b"nk");
        nk[2..4].copy_from_slice(&(s.flags | if s.wide { 0 } else { 0x20 }).to_le_bytes());
        nk[4..12].copy_from_slice(&STAMP.to_le_bytes());
        nk[72..74].copy_from_slice(&(name.len() as u16).to_le_bytes());
        nk[74..76].copy_from_slice(&(class.len() as u16).to_le_bytes());
        nk.extend(name);
        let me = self.alloc(&nk);
        self.put(me, 16, parent);
        self.put(me, 20, s.children.len() as u32);
        self.put(me, 28, u32::MAX);
        self.put(me, 32, u32::MAX);
        self.put(me, 36, s.values.len() as u32);
        self.put(me, 40, u32::MAX);
        self.put(me, 44, sk);
        self.put(me, 48, u32::MAX);
        if !class.is_empty() {
            let c = self.alloc(&class);
            self.put(me, 48, c);
        }
        if !s.values.is_empty() {
            let mut list = vec![];
            for (name, ty, d) in &s.values {
                let mut vk = b"vk".to_vec();
                vk.extend((name.len() as u16).to_le_bytes());
                if d.len() <= 4 {
                    vk.extend((d.len() as u32 | 0x8000_0000).to_le_bytes());
                    vk.extend(d);
                    vk.resize(12, 0);
                } else {
                    vk.extend((d.len() as u32).to_le_bytes());
                    vk.extend(self.data(d).to_le_bytes());
                }
                vk.extend(ty.to_le_bytes());
                vk.extend([1, 0, 0, 0]);
                vk.extend(name.bytes());
                list.extend(self.alloc(&vk).to_le_bytes());
            }
            let l = self.alloc(&list);
            self.put(me, 40, l);
        }
        if !s.children.is_empty() {
            let cells: Vec<u32> = s.children.iter().map(|c| self.key(c, me, sk)).collect();
            let l = if s.list == List::Ri {
                let leaves: Vec<u8> = cells
                    .chunks(2)
                    .flat_map(|c| self.leaf(List::Lh, c).to_le_bytes())
                    .collect();
                let n = (leaves.len() / 4) as u16;
                self.alloc(&[b"ri".as_slice(), &n.to_le_bytes(), &leaves].concat())
            } else {
                self.leaf(s.list, &cells)
            };
            self.put(me, 28, l);
        }
        me
    }
}

fn seal(file: &mut [u8]) {
    let sum = base_block_checksum(file);
    file[508..512].copy_from_slice(&sum.to_le_bytes());
}

fn build(root: &Spec) -> Vec<u8> {
    let mut b = Builder::default();
    b.bins.extend(b"hbin");
    b.bins.resize(32, 0);
    let mut sk = [b"sk".as_slice(), &[0; 14]].concat();
    sk.extend((SD.len() as u32).to_le_bytes());
    sk.extend(SD);
    let sk = b.alloc(&sk);
    let root = b.key(root, u32::MAX, sk);
    let size = b.bins.len().next_multiple_of(4096);
    b.bins.resize(size, 0);
    b.bins[8..12].copy_from_slice(&(size as u32).to_le_bytes());
    let mut f = vec![0; 4096];
    f[..4].copy_from_slice(b"regf");
    for (at, v) in [
        (4, 1),
        (8, 1),
        (20, 1),
        (24, 5),
        (32, 1),
        (36, root),
        (40, size as u32),
    ] {
        f[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }
    seal(&mut f);
    f.extend(b.bins);
    f
}

fn big() -> Vec<u8> {
    (0..40_000u32).map(|i| (i * 7 % 251) as u8).collect()
}

fn system_spec() -> Spec {
    key("ROOT")
        .child(
            key("ControlSet001").child(
                key("Control")
                    .val("Zed", 1, b"z\0\0\0\0\0")
                    .val("alpha", 4, &[1, 0, 0, 0])
                    .val("", 1, b""),
            ),
        )
        .child(key("ControlSet002"))
        .child(key("Select").val("Current", 4, &[2, 0, 0, 0]))
        .child(Spec {
            class: "Klass",
            ..key("Setup").val("Blob", 3, &big())
        })
}

fn system() -> Hive {
    Hive::new(build(&system_spec())).unwrap()
}

const SYSTEM: &str = r"\REGISTRY\MACHINE\SYSTEM";

fn mounted() -> (Registry, KeyId) {
    let mut r = Registry::new();
    let k = r.load_hive(&utf16(SYSTEM), Some(system()), None).unwrap();
    (r, k)
}

fn open(r: &mut Registry, base: KeyId, path: &str) -> Result<KeyId> {
    r.open_key(Some(base), &utf16(path), false)
}

fn names(r: &Registry, k: KeyId) -> Vec<String> {
    (0..)
        .map_while(|i| r.enum_subkey(k, i).ok())
        .map(|s| String::from_utf16_lossy(&s.name))
        .collect()
}

fn value_names(r: &Registry, k: KeyId) -> Vec<String> {
    (0..)
        .map_while(|i| r.enum_value(k, i).ok())
        .map(|v| String::from_utf16_lossy(&v.name))
        .collect()
}

fn create(r: &mut Registry, base: KeyId, path: &str) -> KeyId {
    r.create_key(Some(base), &utf16(path), &CreateOptions::default())
        .unwrap()
        .0
}

const VOLATILE: CreateOptions<'static> = CreateOptions {
    volatile: true,
    link: false,
    open_link: false,
    class: None,
    security: None,
};

// ---- hive reading -----------------------------------------------------

#[test]
fn reads_hive_contents() {
    let (mut r, sys) = mounted();
    let control = open(&mut r, sys, r"controlset001\CONTROL").unwrap();
    assert_eq!(value_names(&r, control), ["Zed", "alpha", ""]);
    assert_eq!(
        r.value(control, &utf16("ALPHA")).unwrap().data[..],
        [1, 0, 0, 0]
    );
    assert_eq!(r.security(control).unwrap(), SD);
    let setup = open(&mut r, sys, "Setup").unwrap();
    assert_eq!(r.value(setup, &utf16("blob")).unwrap().data[..], big());
    let info = r.key_info(setup).unwrap();
    assert_eq!((info.last_write, info.max_value_data_len), (STAMP, 40_000));
    assert_eq!(info.class, utf16("Klass"));
    let info = r.key_info(sys).unwrap();
    assert_eq!(
        (
            info.subkeys,
            info.max_subkey_name_len,
            info.max_subkey_class_len
        ),
        (5, 34, 10)
    );
    assert!(info.hive_root);
    assert_eq!(
        r.key_path(control).unwrap(),
        utf16(&format!(r"{SYSTEM}\ControlSet001\Control"))
    );
    assert_eq!(r.enum_subkey_info(sys, 0).unwrap().subkeys, 1);
}

#[test]
fn all_list_kinds_sort_and_find() {
    for list in [List::Lf, List::Lh, List::Li, List::Ri] {
        // Deliberately stored out of order; "_" sorts after "Z" but before "a" in ASCII.
        let mut root = key("r").list(list);
        for n in ["b", "_x", "C", "a", "\u{e9}t\u{e9}"] {
            root = root.child(key(n));
        }
        let mut r = Registry::new();
        let k = r
            .load_hive(
                &utf16(r"\Registry\User\X"),
                Some(Hive::new(build(&root)).unwrap()),
                None,
            )
            .unwrap();
        assert_eq!(names(&r, k), ["a", "b", "C", "_x", "\u{e9}t\u{e9}"]);
        for n in ["A", "B", "c", "_X", "\u{c9}T\u{c9}"] {
            open(&mut r, k, n).unwrap();
        }
        assert_eq!(open(&mut r, k, "d"), Err(Error::NotFound));
    }
}

#[test]
fn unpaired_surrogates_are_names() {
    let (mut r, sys) = mounted();
    let odd = [0xd800, b'a' as u16, 0xdfff];
    let (k, _) = r
        .create_key(Some(sys), &odd, &CreateOptions::default())
        .unwrap();
    assert_eq!(
        r.open_key(Some(sys), &[0xd800, b'A' as u16, 0xdfff], false),
        Ok(k)
    );
    assert_eq!(r.key_info(k).unwrap().name, odd);
}

#[test]
fn rejects_bad_headers() {
    let good = build(&system_spec());
    assert_eq!(Hive::new(vec![0; 10]).err(), Some(Error::NotRegistryFile));
    let mut f = good.clone();
    f[12] ^= 1;
    assert_eq!(Hive::new(f).err(), Some(Error::Corrupt));
    assert_eq!(
        Hive::new(good[..good.len() - 1].to_vec()).err(),
        Some(Error::Corrupt)
    );
}

fn find(f: &[u8], needle: &[u8]) -> usize {
    f.windows(needle.len()).position(|w| w == needle).unwrap()
}

#[test]
fn cycles_are_cut() {
    let spec = key("root").child(key("aaaa").child(key("bbbb")));
    let mut f = build(&spec);
    // Make bbbb's only child list the one of aaaa (bbbb itself), then the root's.
    let (a, b) = (find(&f, b"aaaa") - 76, find(&f, b"bbbb") - 76);
    let root = find(&f, b"root") - 76;
    for list_of in [a, root] {
        f.copy_within(list_of + 28..list_of + 32, b + 28);
        f[b + 20] = 1;
        let mut r = Registry::new();
        let h = Hive::new(f.clone()).unwrap();
        let k = r
            .load_hive(&utf16(r"\Registry\User\X"), Some(h), None)
            .unwrap();
        let b = open(&mut r, k, r"aaaa\bbbb").unwrap();
        assert_eq!(names(&r, b), [""; 0]);
        r.save_tree(k).unwrap();
    }
}

struct Rng(u64);
impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

fn exercise(r: &mut Registry, k: KeyId, budget: &mut u32) {
    if *budget == 0 {
        return;
    }
    *budget -= 1;
    let _ = (r.key_info(k), r.security(k), r.key_path(k));
    let info = r.key_info(k).unwrap();
    for i in 0..info.values {
        let _ = r.enum_value(k, i);
    }
    for i in 0..info.subkeys {
        let _ = r.enum_subkey_info(k, i);
        if let Ok(s) = r.enum_subkey(k, i) {
            if let Ok(c) = r.open_key(Some(k), &s.name, true) {
                if c != k {
                    exercise(r, c, budget);
                }
            }
        }
    }
}

#[test]
fn corrupted_hives_never_panic() {
    let good = build(&system_spec());
    let cells: Vec<usize> = (4096 + 32..good.len() - 40_000).step_by(4).collect();
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut mounted = 0;
    for _ in 0..20_000 {
        let mut f = good.clone();
        for _ in 0..1 + rng.below(6) {
            let at = cells[rng.below(cells.len())];
            match rng.below(3) {
                0 => f[at + rng.below(4)] = rng.below(256) as u8,
                1 => f[at..at + 4]
                    .copy_from_slice(&(rng.below(good.len()) as u32 & !7).to_le_bytes()),
                _ => {
                    let from = cells[rng.below(cells.len())];
                    f.copy_within(from..from + 4, at);
                }
            }
        }
        let Ok(h) = Hive::new(f) else { continue };
        let mut r = Registry::new();
        if let Ok(k) = r.load_hive(&utf16(SYSTEM), Some(h), None) {
            mounted += 1;
            exercise(&mut r, k, &mut 1000);
            let _ = (r.save_overlay(k), r.save_tree(k));
        }
    }
    assert!(mounted > 10_000, "{mounted}");
}

// ---- modification -----------------------------------------------------

#[test]
fn create_open_delete() {
    let (mut r, sys) = mounted();
    let (k, d) = r
        .create_key(Some(sys), &utf16("New"), &CreateOptions::default())
        .unwrap();
    assert_eq!(d, Disposition::Created);
    assert_eq!(r.security(k).unwrap(), SD);
    let again = r
        .create_key(Some(sys), &utf16("NEW"), &CreateOptions::default())
        .unwrap();
    assert_eq!(again, (k, Disposition::OpenedExisting));
    assert_eq!(
        r.create_key(Some(sys), &utf16(r"No\Such"), &CreateOptions::default()),
        Err(Error::NotFound)
    );
    create(&mut r, k, "Sub");
    assert_eq!(r.delete_key(k), Err(Error::CannotDelete));
    let sub = open(&mut r, k, "sub").unwrap();
    r.delete_key(sub).unwrap();
    r.delete_key(k).unwrap();
    assert_eq!(r.key_info(k), Err(Error::KeyDeleted));
    assert_eq!(r.set_value(k, &[], 1, &[]), Err(Error::KeyDeleted));
    assert_eq!(open(&mut r, k, "x"), Err(Error::KeyDeleted));
    let k2 = create(&mut r, sys, "New");
    assert_ne!(k, k2);
    assert_eq!(r.key_info(k), Err(Error::KeyDeleted));
    assert_eq!(r.key_info(KeyId(9999)), Err(Error::InvalidKeyId));
    assert_eq!(r.delete_key(sys), Err(Error::CannotDelete));
    // A pristine key can be deleted too.
    let c2 = open(&mut r, sys, "ControlSet002").unwrap();
    r.delete_key(c2).unwrap();
    assert_eq!(
        names(&r, sys),
        [
            "ControlSet001",
            "CurrentControlSet",
            "New",
            "Select",
            "Setup"
        ]
    );
}

#[test]
fn volatile_rules() {
    let (mut r, sys) = mounted();
    let before = r.hive_change_count(sys).unwrap();
    let (v, _) = r.create_key(Some(sys), &utf16("Vol"), &VOLATILE).unwrap();
    assert_eq!(
        r.create_key(Some(v), &utf16("x"), &CreateOptions::default()),
        Err(Error::ChildMustBeVolatile)
    );
    r.create_key(Some(v), &utf16("x"), &VOLATILE).unwrap();
    r.set_value(v, &utf16("a"), 1, b"").unwrap();
    assert_eq!(r.hive_change_count(sys), Ok(before));
    create(&mut r, sys, "Kept");
    assert_eq!(r.hive_change_count(sys), Ok(before + 1));
    let machine = open(&mut r, Registry::ROOT, "MACHINE").unwrap();
    assert_eq!(
        r.create_key(Some(machine), &utf16("x"), &CreateOptions::default()),
        Err(Error::ChildMustBeVolatile)
    );
}

#[test]
fn values_keep_creation_order() {
    let (mut r, sys) = mounted();
    let k = open(&mut r, sys, r"ControlSet001\Control").unwrap();
    r.set_value(k, &utf16("ZED"), 3, &[9]).unwrap();
    r.set_value(k, &utf16("Beta"), 3, &[7; 5]).unwrap();
    assert_eq!(value_names(&r, k), ["Zed", "alpha", "", "Beta"]);
    assert_eq!(r.value(k, &utf16("zed")).unwrap().data[..], [9]);
    r.delete_value(k, &utf16("Alpha")).unwrap();
    assert_eq!(r.delete_value(k, &utf16("Alpha")), Err(Error::NotFound));
    assert_eq!(value_names(&r, k), ["Zed", "", "Beta"]);
    assert_eq!(r.enum_value(k, 3), Err(Error::NoMoreEntries));
    let info = r.key_info(k).unwrap();
    assert_eq!(
        (
            info.values,
            info.max_value_name_len,
            info.max_value_data_len
        ),
        (3, 8, 5)
    );
}

#[test]
fn rename() {
    let (mut r, sys) = mounted();
    let k = open(&mut r, sys, "Setup").unwrap();
    assert_eq!(r.rename_key(k, &utf16("select")), Err(Error::AlreadyExists));
    assert_eq!(r.rename_key(k, &utf16(r"a\b")), Err(Error::InvalidName));
    r.rename_key(k, &utf16("SETUP")).unwrap();
    r.rename_key(k, &utf16("Aaa")).unwrap();
    assert_eq!(names(&r, sys)[0], "Aaa");
    assert_eq!(open(&mut r, sys, "aaa"), Ok(k));
    assert_eq!(open(&mut r, sys, "Setup"), Err(Error::NotFound));
}

#[test]
fn control_set_link() {
    let (mut r, sys) = mounted();
    let link = r
        .open_key(Some(sys), &utf16("CurrentControlSet"), true)
        .unwrap();
    assert_eq!(
        r.link_target(link).unwrap(),
        utf16(&format!(r"{SYSTEM}\ControlSet002"))
    );
    let k = open(&mut r, sys, "CurrentControlSet").unwrap();
    assert_eq!(r.key_info(k).unwrap().name, utf16("ControlSet002"));
    let made = create(&mut r, sys, r"CurrentControlSet\Made");
    assert_eq!(open(&mut r, sys, r"ControlSet002\Made"), Ok(made));
    assert_eq!(
        r.set_value(link, &utf16("x"), 1, b""),
        Err(Error::AccessDenied)
    );
    // Not at the system path: no link.
    let other = r
        .load_hive(&utf16(r"\REGISTRY\MACHINE\OFFLINE"), Some(system()), None)
        .unwrap();
    assert_eq!(
        open(&mut r, other, "CurrentControlSet"),
        Err(Error::NotFound)
    );
}

#[test]
fn paths_go_on_behind_links() {
    let (mut r, sys) = mounted();
    let link = |r: &mut Registry, name: &str, to: &str| {
        let o = CreateOptions { link: true, ..VOLATILE };
        let k = r.create_key(Some(sys), &utf16(name), &o).unwrap().0;
        r.set_link_target(k, &utf16(to)).unwrap();
        k
    };
    link(&mut r, "First", r"\REGISTRY\MACHINE\SYSTEM\Second\");
    let second = link(&mut r, "Second", r"\REGISTRY\MACHINE\SYSTEM\ControlSet001");
    let control = open(&mut r, sys, r"ControlSet001\Control").unwrap();
    assert_eq!(open(&mut r, sys, r"first\\control\"), Ok(control));
    assert_eq!(open(&mut r, sys, r"First\Control\None"), Err(Error::NotFound));
    // Only a link at the end is opened itself.
    assert_eq!(r.open_key(Some(sys), &utf16("Second"), true), Ok(second));
    assert_eq!(r.open_key(Some(sys), &utf16(r"Second\Control"), true), Ok(control));
    let made = create(&mut r, sys, r"First\Made");
    assert_eq!(String::from_utf16_lossy(&r.key_path(made).unwrap()), format!(r"{SYSTEM}\ControlSet001\Made"));
}

#[test]
fn a_key_is_found_once_it_was_read() {
    let (mut r, sys) = mounted();
    let name = utf16(r"ControlSet001\Control");
    assert_eq!(r.find_key(Some(sys), &name, false), Ok(None));
    let k = r.open_key(Some(sys), &name, false).unwrap();
    assert_eq!(r.find_key(Some(sys), &name, false), Ok(Some(k)));
    assert_eq!(r.find_key(Some(sys), &utf16("None"), false), Err(Error::NotFound));
}

#[test]
fn a_summary_has_all_but_the_largest_lengths() {
    let (mut r, sys) = mounted();
    for k in [sys, open(&mut r, sys, "Setup").unwrap(), open(&mut r, sys, r"ControlSet001\Control").unwrap()] {
        let full = r.key_info(k).unwrap();
        let none = KeyInfo {
            max_subkey_name_len: 0,
            max_subkey_class_len: 0,
            max_value_name_len: 0,
            max_value_data_len: 0,
            ..full
        };
        assert_eq!(r.key_summary(k).unwrap(), none);
    }
    let gone = create(&mut r, sys, "Gone");
    assert_eq!(r.check(gone), Ok(()));
    r.delete_key(gone).unwrap();
    assert_eq!(r.check(gone), Err(Error::KeyDeleted));
}

#[test]
fn link_loops_end() {
    let (mut r, sys) = mounted();
    let link = CreateOptions {
        link: true,
        ..Default::default()
    };
    for (a, b) in [("A", "B"), ("B", "A")] {
        let (k, _) = r.create_key(Some(sys), &utf16(a), &link).unwrap();
        r.set_link_target(k, &utf16(&format!(r"{SYSTEM}\{b}")))
            .unwrap();
    }
    assert_eq!(open(&mut r, sys, "A"), Err(Error::TooManyLinks));
    assert_eq!(
        r.create_key(Some(sys), &utf16("A"), &link),
        Err(Error::AlreadyExists)
    );
}

#[test]
fn change_counts() {
    let (mut r, sys) = mounted();
    let k = open(&mut r, sys, r"ControlSet001\Control").unwrap();
    let all = 15;
    let count = |r: &Registry, k, f, t| r.change_count(k, f, t).unwrap();
    let (own, tree) = (count(&r, sys, all, false), count(&r, sys, all, true));
    let root = count(&r, Registry::ROOT, all, true);
    r.set_value(k, &utf16("v"), 1, b"").unwrap();
    assert_eq!(count(&r, k, notify::LAST_SET, false), 1);
    assert_eq!(count(&r, k, notify::NAME, true), 0);
    assert_eq!(count(&r, sys, all, false), own);
    assert_eq!(count(&r, sys, all, true), tree + 1);
    assert_eq!(count(&r, Registry::ROOT, all, true), root + 1);
    r.set_security(k, &[1, 2, 3]).unwrap();
    assert_eq!(count(&r, k, notify::SECURITY, false), 1);
    let c = create(&mut r, k, "c");
    assert_eq!(count(&r, k, notify::NAME, false), 1);
    r.delete_key(c).unwrap();
    assert_eq!(count(&r, k, notify::NAME, false), 2);
    assert_eq!(r.change_count(c, all, false), Err(Error::KeyDeleted));
}

#[test]
fn depth_and_name_limits() {
    let (mut r, sys) = mounted();
    let long = vec![b'x' as u16; 257];
    assert_eq!(
        r.create_key(Some(sys), &long, &CreateOptions::default()),
        Err(Error::NameTooLong)
    );
    r.create_key(Some(sys), &long[1..], &CreateOptions::default())
        .unwrap();
    let mut k = sys;
    let err = loop {
        match r.create_key(Some(k), &utf16("d"), &CreateOptions::default()) {
            Ok((c, _)) => k = c,
            Err(e) => break e,
        }
    };
    assert_eq!(err, Error::TooDeep);
    let overlay = r.save_overlay(sys).unwrap();
    let mut again = Registry::new();
    let root = again
        .load_hive(&utf16(SYSTEM), Some(system()), Some(&overlay))
        .unwrap();
    assert_eq!(dump(&mut again, root), dump(&mut r, sys));
}

// ---- persistence ------------------------------------------------------

type Dump = Vec<(Vec<u16>, KeyInfo, Vec<u8>, Vec<(Vec<u16>, u32, Vec<u8>)>)>;

fn dump(r: &mut Registry, top: KeyId) -> Dump {
    let mut out = vec![];
    let mut todo = vec![top];
    while let Some(k) = todo.pop() {
        let mut info = r.key_info(k).unwrap();
        if info.volatile {
            continue;
        }
        for i in 0..info.subkeys {
            let name = r.enum_subkey(k, i).unwrap().name;
            todo.push(r.open_key(Some(k), &name, true).unwrap());
        }
        // Volatile children are not persisted, so ignore what depends on them.
        (
            info.subkeys,
            info.max_subkey_name_len,
            info.max_subkey_class_len,
        ) = (0, 0, 0);
        let values = (0..info.values)
            .map(|i| r.enum_value(k, i).unwrap())
            .map(|v| (v.name, v.ty, v.data.into_owned()))
            .collect();
        out.push((
            r.key_path(k).unwrap(),
            info,
            r.security(k).unwrap().to_vec(),
            values,
        ));
    }
    out
}

fn heavily_modified() -> (Registry, KeyId) {
    let (mut r, sys) = mounted();
    let control = open(&mut r, sys, r"ControlSet001\Control").unwrap();
    r.set_value(control, &utf16("alpha"), 1, b"changed")
        .unwrap();
    r.delete_value(control, &utf16("Zed")).unwrap();
    r.set_value(control, &utf16("huge"), 3, &big()).unwrap();
    let c2 = open(&mut r, sys, "ControlSet002").unwrap();
    r.delete_key(c2).unwrap();
    let opts = CreateOptions {
        class: Some(&utf16("Cls")),
        security: Some(&[5; 9]),
        ..Default::default()
    };
    let (n, _) = r.create_key(Some(sys), &utf16("New"), &opts).unwrap();
    let n2 = create(&mut r, n, "Deep");
    r.set_value(n2, &[], 1, b"d").unwrap();
    r.create_key(Some(n), &utf16("Gone"), &VOLATILE).unwrap();
    // Swap two pristine names.
    let (a, b) = (
        open(&mut r, sys, "Select").unwrap(),
        open(&mut r, sys, "Setup").unwrap(),
    );
    r.rename_key(a, &utf16("tmp")).unwrap();
    r.rename_key(b, &utf16("Select")).unwrap();
    r.rename_key(a, &utf16("Setup")).unwrap();
    r.set_security(a, &[7; 3]).unwrap();
    r.set_last_write(b, 12345).unwrap();
    let link = CreateOptions {
        link: true,
        ..Default::default()
    };
    let (l, _) = r.create_key(Some(sys), &utf16("Lnk"), &link).unwrap();
    r.set_link_target(l, &utf16(&format!(r"{SYSTEM}\New")))
        .unwrap();
    (r, sys)
}

#[test]
fn overlay_round_trip() {
    let (mut r, sys) = heavily_modified();
    let bytes = r.save_overlay(sys).unwrap();
    let mut again = Registry::new();
    let sys2 = again
        .load_hive(&utf16(SYSTEM), Some(system()), Some(&bytes))
        .unwrap();
    assert_eq!(dump(&mut again, sys2), dump(&mut r, sys));
    assert_eq!(open(&mut again, sys2, r"New\Gone"), Err(Error::NotFound));
    open(&mut again, sys2, r"Lnk\Deep").unwrap();
    assert_eq!(again.save_overlay(sys2).unwrap(), bytes);
}

#[test]
fn tree_round_trip() {
    let (mut r, sys) = heavily_modified();
    let bytes = r.save_tree(sys).unwrap();
    let mut again = Registry::new();
    let sys2 = again.load_hive(&utf16(SYSTEM), None, Some(&bytes)).unwrap();
    assert_eq!(dump(&mut again, sys2), dump(&mut r, sys));
    assert_eq!(again.save_tree(sys2).unwrap(), bytes);
}

#[test]
fn bad_overlays_are_rejected() {
    let (r, sys) = heavily_modified();
    let bytes = r.save_overlay(sys).unwrap();
    let mut fresh = Registry::new();
    let path = utf16(SYSTEM);
    let other = Hive::new(build(&key("other"))).unwrap();
    assert_eq!(
        fresh.load_hive(&path, Some(other), Some(&bytes)),
        Err(Error::OverlayMismatch)
    );
    assert_eq!(
        fresh.load_hive(&path, None, Some(&bytes)),
        Err(Error::OverlayMismatch)
    );
    // Damage behind a valid checksum must not panic either.
    let fnv = |b: &[u8]| {
        b.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| {
            (h ^ b as u64).wrapping_mul(0x100_0000_01b3)
        })
    };
    let mut rng = Rng(77);
    for i in 0..5_000 {
        let mut b = bytes.clone();
        let at = 37 + rng.below(if i % 2 == 0 { 200 } else { b.len() - 37 });
        b[at] = rng.below(256) as u8;
        if i % 5 == 0 {
            b.truncate(at);
        }
        let sum = fnv(&b[16..]);
        b[8..16].copy_from_slice(&sum.to_le_bytes());
        if let Ok(k) = fresh.load_hive(&path, Some(system()), Some(&b)) {
            exercise(&mut fresh, k, &mut 1000);
            fresh.save_overlay(k).unwrap();
            fresh.unload_hive(k).unwrap();
        }
    }
    let mut b = bytes.clone();
    b[40] ^= 1;
    assert_eq!(
        fresh.load_hive(&path, Some(system()), Some(&b)),
        Err(Error::Corrupt)
    );
    fresh
        .load_hive(&path, Some(system()), Some(&bytes))
        .unwrap();
}

#[test]
fn load_and_unload() {
    let (mut r, sys) = mounted();
    let k = open(&mut r, sys, "Setup").unwrap();
    let path = utf16(SYSTEM);
    assert_eq!(
        r.load_hive(&path, Some(system()), None),
        Err(Error::AlreadyExists)
    );
    assert_eq!(r.unload_hive(k), Err(Error::InvalidParameter));
    let nested = r
        .load_hive(&utf16(&format!(r"{SYSTEM}\Setup\In")), None, None)
        .unwrap();
    assert_eq!(r.hive_root(nested), Ok(nested));
    assert!(r.same_hive(sys, k) && !r.same_hive(nested, sys));
    let clean = Registry::save_overlay(&r, sys).unwrap();
    assert_eq!(r.unload_hive(sys), Err(Error::HiveBusy));
    r.unload_hive(nested).unwrap();
    assert_eq!(r.save_overlay(sys).unwrap(), clean);
    r.unload_hive(sys).unwrap();
    assert_eq!(r.key_info(k), Err(Error::HiveUnloaded));
    let again = r.load_hive(&path, Some(system()), None).unwrap();
    assert_ne!(again, sys);
    assert_eq!(r.key_info(k), Err(Error::HiveUnloaded));
    assert!(!r.same_hive(k, again) && !r.same_hive(k, sys));
    assert_eq!(r.delete_key(k), Ok(()));
}

#[test]
fn atomic_file_write() {
    let path = std::env::temp_dir().join(format!("wk-registry-test-{}", std::process::id()));
    write_file_atomic(&path, b"one").unwrap();
    write_file_atomic(&path, b"two").unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"two");
    std::fs::remove_file(&path).unwrap();
}
