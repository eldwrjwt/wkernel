//! Hives of programs (RegLoadAppKey). Nobody can open one by name: whoever loads the same file
//! gets the same hive, and it stays while anybody has a key of it open.
use super::{
    Attributes, Cx,
    registry::{self, registry},
};
use crate::{
    fs,
    kernel::kernel,
    ob::{self, Object},
    status::*,
};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, Weak},
};
use wk_registry::{KeyId, Registry, utf16};

pub const APP_HIVE: u32 = 0x10;
/// Nobody else is to load it meanwhile.
const ALONE: u32 = 0x20;
const READ_ONLY: u32 = 0x2000;

pub struct AppHive {
    root: KeyId,
    file: PathBuf,
    alone: bool,
    used: Weak<()>,
}

/// Whether a full name is in or above these hives.
pub fn within(name: &str) -> bool {
    const ROOT: &str = r"\REGISTRY\A";
    let Some((root, rest)) = name.split_at_checked(ROOT.len()) else { return false };
    root.eq_ignore_ascii_case(ROOT) && (rest.is_empty() || rest.starts_with('\\'))
}

/// What keeps the hive of the key `h`, if it is one of these.
pub fn used(h: u64) -> Option<Arc<()>> {
    match ob::get(h) {
        Ok(Object::AppKey(_, u)) => Some(u),
        _ => None,
    }
}

/// Unmounts what is not used any more. That happens with the next load, so that closing a key
/// needs neither the registry nor a file.
fn leave(r: &mut Registry, all: &mut Vec<AppHive>) {
    for h in all.extract_if(.., |h| h.used.strong_count() == 0) {
        registry::keep(r, h.root, &h.file);
        if let Ok(name) = r.key_path(h.root) {
            registry::list(r, &name, None);
        }
        if let Err(e) = r.unload_hive(h.root) {
            gap!("cannot unmount {}: {e:?}", h.file.display());
        }
    }
}

fn mount(r: &mut Registry, all: &mut Vec<AppHive>, name: &str, file: &Path, flags: u32) -> Result<(KeyId, Arc<()>)> {
    leave(r, all);
    let alone = flags & ALONE != 0;
    if let Some(h) = all.iter().find(|h| h.file == file)
        && let Some(used) = h.used.upgrade()
    {
        return if alone || h.alone { Err(SHARING_VIOLATION) } else { Ok((h.root, used)) };
    }
    if flags & READ_ONLY == 0 {
        registry::begin(file)?;
    } else if !file.exists() {
        return Err(OBJECT_NAME_NOT_FOUND);
    }
    let root = registry::mount_at(r, &utf16(name), file).map_err(registry::status)?;
    let used = Arc::new(());
    all.push(AppHive { root, file: file.into(), alone, used: Arc::downgrade(&used) });
    Ok((root, used))
}

/// NtLoadKeyEx(key, file, flags, trust class key, event, access, root, _)
pub fn load(cx: &mut Cx) -> Result<Status> {
    let name = Attributes::read(cx.a(0)).name;
    let path = Attributes::read(cx.a(1)).full()?.ok_or(OBJECT_NAME_INVALID)?;
    note!("hive {path} of a program as {name}");
    if !within(&name) {
        return Err(INVALID_PARAMETER);
    }
    let file = fs::resolve(&path)?;
    let (root, used) = {
        let mut r = registry();
        let (root, used) = mount(&mut r, &mut kernel().app_hives.lock(), &name, &file, cx.d(2))?;
        // The name of a hive that was there already stands for nothing.
        if r.open_key(None, &utf16(&name), false).is_ok() {
            registry::list(&mut r, &utf16(&name), Some(&path));
        }
        (root, used)
    };
    cx.put(6, ob::create(Object::AppKey(root.0, used), None, cx.d(5)).0);
    Ok(SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert!(within(r"\Registry\a") && within(r"\REGISTRY\A\{1}\x"));
        assert!(!within(r"\REGISTRY") && !within(r"\REGISTRY\ABC") && !within(r"\REGISTRY\MACHINE"));
    }

    #[test]
    fn a_hive_stays_while_it_is_used() {
        let dir = std::env::temp_dir().join(format!("wkernel-app-hive-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("HIVE");
        let (mut r, mut all) = (Registry::new(), vec![]);
        let mut get = |r: &mut _, name, flags| mount(r, &mut all, name, &file, flags);
        assert_eq!(get(&mut r, r"\REGISTRY\A\0", READ_ONLY).err(), Some(OBJECT_NAME_NOT_FOUND));
        let (root, one) = get(&mut r, r"\REGISTRY\A\1", 0).unwrap();
        r.set_value(root, &utf16("n"), 4, &[7, 0, 0, 0]).unwrap();
        let (same, two) = get(&mut r, r"\REGISTRY\A\2", 0).unwrap();
        assert_eq!(same, root);
        assert_eq!(get(&mut r, r"\REGISTRY\A\3", ALONE).err(), Some(SHARING_VIOLATION));
        drop((one, two));
        // Another one now, with what was changed.
        let (other, _used) = get(&mut r, r"\REGISTRY\A\4", ALONE).unwrap();
        assert!(r.key_info(root).is_err());
        assert_eq!(r.value(other, &utf16("n")).unwrap().data[..], [7, 0, 0, 0]);
        assert_eq!(get(&mut r, r"\REGISTRY\A\5", 0).err(), Some(SHARING_VIOLATION));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
