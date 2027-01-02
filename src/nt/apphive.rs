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
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, Ordering::*},
    },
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
    writes: bool,
    used: Weak<Use>,
}

/// What the keys of a hive hold. The flag is set when the last of them has let go, so whoever
/// sees it finds the hive unused.
pub struct Use(Arc<AtomicBool>);

impl Drop for Use {
    fn drop(&mut self) {
        self.0.store(true, Release);
    }
}

/// Whether a full name is in or above these hives.
pub fn within(name: &str) -> bool {
    const ROOT: &str = r"\REGISTRY\A";
    let Some((root, rest)) = name.split_at_checked(ROOT.len()) else { return false };
    root.eq_ignore_ascii_case(ROOT) && (rest.is_empty() || rest.starts_with('\\'))
}

/// What keeps the hive of the key `h`, if it is one of these.
pub fn used(h: u64) -> Option<Arc<Use>> {
    match ob::get(h) {
        Ok(Object::AppKey(_, u)) => Some(u),
        _ => None,
    }
}

/// After keys were closed: hives that nobody uses go back into their files. One whose last user
/// was a call, not a handle, waits for the next key or other handle that anybody closes. The caller
/// holds no locks.
pub fn settle() {
    let left = &kernel().hive_left;
    if left.load(Relaxed) && left.swap(false, Acquire) {
        super::unload::settle();
        leave(&mut registry(), &mut kernel().app_hives.lock());
    }
}

/// Writes the hive of the key with the handle `h` to its file.
pub fn flush(h: u64) {
    let Some(used) = used(h) else { return };
    let r = registry();
    let all = kernel().app_hives.lock();
    let same = |a: &&AppHive| a.writes && Weak::ptr_eq(&a.used, &Arc::downgrade(&used));
    if let Some(a) = all.iter().find(same) {
        registry::write_back(&r, a.root, &a.file);
    }
}

/// Writes those that are still used into their files when the system ends.
pub fn flush_all(r: &Registry) {
    for a in kernel().app_hives.lock().iter().filter(|a| a.writes) {
        registry::write_back(r, a.root, &a.file);
    }
}

/// Unmounts a hive. It is in its file before it is gone here.
fn unmount(r: &mut Registry, h: &AppHive) -> Result<()> {
    if h.writes {
        registry::write_back(r, h.root, &h.file);
    }
    let name = r.key_path(h.root).map_err(registry::status)?;
    r.unload_hive(h.root).map_err(registry::status)?;
    registry::list(r, &name, None);
    Ok(())
}

/// Unmounts what is not used any more.
fn leave(r: &mut Registry, all: &mut Vec<AppHive>) {
    for h in all.extract_if(.., |h| h.used.strong_count() == 0) {
        if let Err(e) = unmount(r, &h) {
            gap!("cannot unmount {}: {e:#x}", h.file.display());
        }
    }
}

/// Unmounts the hive whose root is `k`, if it is one of these. It goes by itself with the last key
/// that is open; earlier only by force.
pub fn unload(r: &mut Registry, k: KeyId, force: bool) -> Result<bool> {
    unload_from(r, &mut kernel().app_hives.lock(), k, force)
}
fn unload_from(r: &mut Registry, all: &mut Vec<AppHive>, k: KeyId, force: bool) -> Result<bool> {
    let Some(i) = all.iter().position(|h| h.root == k) else { return Ok(false) };
    if !force && all[i].used.strong_count() != 0 {
        return Err(TOO_LATE);
    }
    unmount(r, &all[i])?;
    all.remove(i);
    Ok(true)
}

fn mount(
    r: &mut Registry,
    all: &mut Vec<AppHive>,
    left: &Arc<AtomicBool>,
    name: &str,
    file: &Path,
    flags: u32,
) -> Result<(KeyId, Arc<Use>)> {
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
    let used = Arc::new(Use(left.clone()));
    all.push(AppHive { root, file: file.into(), alone, writes: flags & READ_ONLY == 0, used: Arc::downgrade(&used) });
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
        let k = kernel();
        let (root, used) = mount(&mut r, &mut k.app_hives.lock(), &k.hive_left, &name, &file, cx.d(2))?;
        registry::secure(&mut r, root, super::security::of_app_hive);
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
        let (mut r, mut all, left) = (Registry::new(), vec![], Arc::default());
        let mut get = |r: &mut _, name, flags| mount(r, &mut all, &left, name, &file, flags);
        assert_eq!(get(&mut r, r"\REGISTRY\A\0", READ_ONLY).err(), Some(OBJECT_NAME_NOT_FOUND));
        let (root, one) = get(&mut r, r"\REGISTRY\A\1", 0).unwrap();
        r.set_value(root, &utf16("n"), 4, &[7, 0, 0, 0]).unwrap();
        let (same, two) = get(&mut r, r"\REGISTRY\A\2", 0).unwrap();
        assert_eq!(same, root);
        assert_eq!(get(&mut r, r"\REGISTRY\A\3", ALONE).err(), Some(SHARING_VIOLATION));
        drop(one);
        assert!(!left.load(Relaxed));
        drop(two);
        assert!(left.load(Relaxed));
        // Another one now, with what was changed.
        let (other, _used) = get(&mut r, r"\REGISTRY\A\4", ALONE).unwrap();
        assert!(r.key_info(root).is_err());
        assert_eq!(r.value(other, &utf16("n")).unwrap().data[..], [7, 0, 0, 0]);
        assert_eq!(get(&mut r, r"\REGISTRY\A\5", 0).err(), Some(SHARING_VIOLATION));
        // It is in the file itself, for whoever reads that.
        let hive = wk_registry::Hive::new(std::fs::read(&file).unwrap()).unwrap();
        let mut r = Registry::new();
        let root = r.load_hive(&utf16(r"\REGISTRY\MACHINE\X"), Some(hive), None).unwrap();
        assert_eq!(r.value(root, &utf16("n")).unwrap().data[..], [7, 0, 0, 0]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn one_that_is_unloaded_early_is_gone_for_good() {
        let dir = std::env::temp_dir().join(format!("wkernel-app-hive-early-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("HIVE");
        let (mut r, mut all, left) = (Registry::new(), vec![], Arc::default());
        let (root, used) = mount(&mut r, &mut all, &left, r"\REGISTRY\A\1", &file, 0).unwrap();
        r.set_value(root, &utf16("n"), 4, &[7, 0, 0, 0]).unwrap();
        assert_eq!(unload_from(&mut r, &mut all, root, false), Err(TOO_LATE));
        assert_eq!(unload_from(&mut r, &mut all, root, true), Ok(true));
        assert!(all.is_empty() && r.key_info(root).is_err());
        // A new file in its place is not touched when the last key is closed.
        std::fs::write(&file, wk_registry::empty_hive(7)).unwrap();
        drop(used);
        leave(&mut r, &mut all);
        let (root, _used) = mount(&mut r, &mut all, &left, r"\REGISTRY\A\2", &file, 0).unwrap();
        assert!(r.value(root, &utf16("n")).is_err());
        assert_eq!(unload_from(&mut r, &mut all, KeyId(0), true), Ok(false));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
