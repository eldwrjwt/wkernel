use wk_registry::*;

type Tree = Vec<(Vec<u16>, Vec<u16>, u64, Vec<u8>, Vec<(Vec<u16>, u32, Vec<u8>)>)>;

/// All below a key, in order, without the name of the key itself.
fn tree(r: &mut Registry, key: KeyId, at: &[u16], out: &mut Tree) {
    let i = r.key_info(key).unwrap();
    let values = (0..i.values).map(|n| r.enum_value(key, n).unwrap());
    let values = values.map(|v| (v.name.clone(), v.ty, v.data.to_vec())).collect();
    out.push((at.to_vec(), i.class, i.last_write, r.security(key).unwrap().to_vec(), values));
    for n in 0..i.subkeys {
        let name = r.enum_subkey(key, n).unwrap().name;
        let k = r.open_key(Some(key), &name, true).unwrap();
        if !r.key_info(k).unwrap().volatile {
            tree(r, k, &[at, &[b'\\' as u16], &name].concat(), out);
        }
    }
}

fn mounted(r: &mut Registry, name: &str, hive: Option<Hive>) -> KeyId {
    r.load_hive(&utf16(name), hive, None).unwrap()
}

/// Every byte of the bins is in a cell, and no cell is in two bins.
fn check_cells(file: &[u8]) {
    let d = |at: usize| u32::from_le_bytes(file[at..at + 4].try_into().unwrap());
    let (mut at, end) = (4096, 4096 + d(40) as usize);
    assert_eq!(end, file.len());
    while at < end {
        assert_eq!((&file[at..at + 4], d(at + 4) as usize), (&b"hbin"[..], at - 4096));
        let next = at + d(at + 8) as usize;
        at += 32;
        while at < next {
            at += (d(at) as i32).unsigned_abs() as usize;
        }
        assert_eq!(at, next);
    }
}

#[test]
fn a_saved_hive_has_the_same_keys() {
    let mut r = Registry::new();
    let root = mounted(&mut r, r"\REGISTRY\MACHINE\T", None);
    let mut add = |path: &str, o: &CreateOptions<'_>| r.create_key(Some(root), &utf16(path), o).unwrap().0;
    let plain = CreateOptions::default();
    let class = utf16("class");
    let a = add("a", &CreateOptions { class: Some(&class), security: Some(&[1, 2, 3, 4, 5]), ..plain });
    let wide = add("a\\\u{416}", &plain);
    let many = add("many", &CreateOptions { security: Some(&[9; 20]), ..plain });
    add("gone", &CreateOptions { volatile: true, ..plain });
    for i in 0..1200 {
        add(&format!("many\\{i}"), &plain);
    }
    let link = add("link", &CreateOptions { link: true, ..plain });
    r.set_link_target(link, &utf16(r"\REGISTRY\MACHINE\T\a")).unwrap();
    r.set_value(a, &[], 1, b"").unwrap();
    r.set_value(a, &utf16("four"), 4, &[1, 2, 3, 4]).unwrap();
    r.set_value(wide, &utf16("\u{416}"), 3, &[7; 5]).unwrap();
    let big: Vec<u8> = (0..40_000u32).map(|i| (i % 251) as u8).collect();
    r.set_value(many, &utf16("big"), 3, &big).unwrap();

    let (mut before, mut now) = (Tree::new(), root);
    tree(&mut r, root, &[], &mut before);
    assert_eq!(before.len(), 1205);
    // From memory in both versions, and then from a hive that was saved.
    for (i, latest) in [true, false, true].into_iter().enumerate() {
        let file = r.save_hive(now, latest, 77).unwrap();
        check_cells(&file);
        let hive = Hive::new(file).unwrap();
        assert_eq!((hive.minor_version(), hive.is_dirty()), (if latest { 5 } else { 3 }, false));
        now = mounted(&mut r, &format!(r"\REGISTRY\MACHINE\COPY{i}"), Some(hive));
        let mut after = Tree::new();
        tree(&mut r, now, &[], &mut after);
        assert!(before == after);
    }
}

#[test]
fn a_key_below_the_root_becomes_one() {
    let mut r = Registry::new();
    let root = mounted(&mut r, r"\REGISTRY\MACHINE\T", None);
    let k = r.create_key(Some(root), &utf16("k"), &CreateOptions::default()).unwrap().0;
    r.set_value(k, &utf16("n"), 4, &[1, 0, 0, 0]).unwrap();
    let hive = Hive::new(r.save_hive(k, true, 1).unwrap()).unwrap();
    let copy = mounted(&mut r, r"\REGISTRY\MACHINE\COPY", Some(hive));
    assert_eq!(r.value(copy, &utf16("n")).unwrap().data[..], [1, 0, 0, 0]);
    r.delete_key(k).unwrap();
    assert_eq!(r.save_hive(k, true, 1).err(), Some(Error::KeyDeleted));
}
