//! Drive C: is a host directory. Names are looked up exactly first, then without case.
use crate::{catalog, ob, status::*};
mod host;
mod layer;
pub use host::{Host, Metadata, Opened};
use layer::Layer;
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::OnceLock,
    time::{Duration, SystemTime},
};

static ROOT: OnceLock<PathBuf> = OnceLock::new();
/// What keeps changes to the drive apart from it, if they are to be. All processes share it.
static LAYER: OnceLock<Box<Layer>> = OnceLock::new();

/// Names in a directory without regard to case.
struct Index {
    /// When the directory had changed last, and whether it can have changed since with the same time.
    stamp: SystemTime,
    sure: bool,
    names: HashMap<String, String>,
}

/// The host's clock for files moves on in steps of at most this.
const TICK: Duration = Duration::from_millis(20);

/// What is known of the host's directories.
#[derive(Default)]
pub struct Names {
    indexes: HashMap<Host, Index>,
    /// Where directories are, by the path on the drive as it was given. They may have moved.
    places: HashMap<String, Host>,
}

pub fn set_root(p: &Path) {
    let _ = ROOT.set(p.to_path_buf());
}

/// Has changes to the drive go to a directory of their own, from where they are at the next start.
pub fn keep_apart(changes: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(changes)?;
    let changes = changes.canonicalize()?;
    // The last processes of a system that had it before may still be at their end.
    let mut tries = 50;
    let layer = loop {
        match Layer::new(root(), &changes, crate::nt::section::follow) {
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && tries > 0 => tries -= 1,
            r => break r?,
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    _ = LAYER.set(layer.into());
    Ok(())
}

/// Has the copies of files that were made lately on the disk before long. Called in a host thread of the first
/// process, which it keeps.
pub fn settle_copies() {
    let Some(l) = LAYER.get() else { return };
    loop {
        let seen = l.copied.count();
        // One file seldom comes alone.
        std::thread::sleep(Duration::from_secs(1));
        l.settle();
        l.copied.sleep(seen, None);
    }
}

/// Gets ready for changes to files with several names, when the host has nothing better to do.
pub fn look_ahead() {
    const IDLE: i32 = 3 << 13;
    unsafe {
        // Both are for the calling thread only.
        libc::setpriority(libc::PRIO_PROCESS, 0, 19);
        libc::syscall(libc::SYS_ioprio_set, 1, 0, IDLE);
    }
    if let Some(l) = LAYER.get() {
        l.look_ahead();
    }
}

/// To be called when the system ends and nothing more is written.
pub fn end() {
    if let Some(l) = LAYER.get() {
        l.end();
    }
}

/// The host's file system that what is written to the drive goes to.
pub fn volume() -> &'static Path {
    LAYER.get().map_or_else(root, |l| l.up())
}

pub fn root() -> &'static Path {
    ROOT.get().expect("root is set")
}

/// The host's name for `name` in `dir`, which may be the short one, from an index that is rebuilt when `dir` changes.
/// An error if there is no such directory.
pub fn lookup(dir: &Host, name: &str) -> std::io::Result<Option<String>> {
    look(dir, name).map(|found| found.0)
}

/// Gives what the host says of the file as well, if that took no further look.
fn look(dir: &Host, name: &str) -> std::io::Result<(Option<String>, Option<Metadata>)> {
    if let Ok(m) = dir.join(name).own_metadata() {
        return Ok((Some(name.into()), Some(m).filter(|m| !m.is_symlink())));
    }
    Ok((in_index(&mut crate::kernel::kernel().names.lock().indexes, dir, name)?, None))
}

fn in_index(all: &mut HashMap<Host, Index>, dir: &Host, name: &str) -> std::io::Result<Option<String>> {
    let stamp = dir.metadata()?.modified()?;
    if all.get(dir).is_none_or(|i| i.stamp != stamp || !i.sure) {
        let sure = SystemTime::now().duration_since(stamp).is_ok_and(|d| d > TICK);
        let names = dir.names()?.map(|n| (n.to_lowercase(), n)).collect();
        all.insert(dir.clone(), Index { stamp, sure, names });
    }
    let names = &all[dir].names;
    let is_short = |n: &&String| catalog::short(&dir.join(n)).eq_ignore_ascii_case(name);
    let found = names.get(&name.to_lowercase());
    Ok(found.or_else(|| name.contains('~').then(|| names.values().find(is_short))?).cloned())
}

/// The directory at the end of a path on the drive.
fn walk(parts: &[&str]) -> Result<Host> {
    let mut p = Host::drive();
    for c in parts {
        let next = p.join(&lookup(&p, c).ok().flatten().ok_or(OBJECT_PATH_NOT_FOUND)?);
        // What is known of files goes by their own path.
        p = next.follow().map_err(|_| OBJECT_PATH_NOT_FOUND)?;
    }
    Ok(p)
}

/// The name of the volume that does not depend on drive letters.
pub const VOLUME: &str = r"\??\Volume{1d00c0de-0000-0000-0000-100000000000}";

/// Files go by the drive letter, a capital one, whatever name of the volume or of Windows'
/// directory they were opened by.
pub fn by_letter(nt: String) -> String {
    const DRIVE: &str = r"\??\C:";
    const EVERYWHERE: &str = r"\??\GLOBALROOT";
    if nt.starts_with(DRIVE) {
        return nt;
    }
    let nt = match nt.split_at_checked(EVERYWHERE.len()) {
        Some((p, rest)) if p.eq_ignore_ascii_case(EVERYWHERE) && rest.starts_with('\\') => rest.into(),
        _ => nt,
    };
    let volume = [DRIVE, VOLUME, r"\GLOBAL??\C:", r"\DosDevices\C:", r"\Device\HarddiskVolume1"];
    let drive = volume.into_iter().chain(crate::nt::disk::VOLUME_NAMES).map(|n| (n, DRIVE));
    for (start, letter) in drive.chain([(r"\SystemRoot", r"\??\C:\Windows")]) {
        if let Some((p, rest)) = nt.split_at_checked(start.len())
            && p.eq_ignore_ascii_case(start)
            && (rest.is_empty() || rest.starts_with('\\'))
        {
            return format!("{letter}{rest}");
        }
    }
    nt
}

/// Strips the namespace prefix: what is left starts with `\` and is relative to C:.
pub fn on_drive(nt: &str) -> Option<&str> {
    let low = nt.to_ascii_lowercase();
    for p in [r"\??\c:", r"\dosdevices\c:", r"\global??\c:", r"\device\harddiskvolume1"] {
        if low.starts_with(p) {
            return Some(&nt[p.len()..]);
        }
    }
    low.starts_with(r"\systemroot").then(|| &nt[1..])
}

/// The host path of an NT path. The last component may be missing; then it is as given.
pub fn resolve(nt: &str) -> Result<Host> {
    find(nt).map(|found| found.0)
}

/// The host path of an NT path, and what the host says of the file if it is there.
pub fn stat(nt: &str) -> Result<(Host, std::io::Result<Metadata>)> {
    let (host, known) = find(nt)?;
    let m = known.map_or_else(|| host.metadata(), Ok);
    Ok((host, m))
}

fn find(nt: &str) -> Result<(Host, Option<Metadata>)> {
    // There is no way to other machines; see nt/redirector.rs.
    let of = |p: &str| nt.get(..p.len()).is_some_and(|s| s.eq_ignore_ascii_case(p));
    if [r"\??\UNC\", r"\Device\Mup\", r"\Device\LanmanRedirector\"].into_iter().any(of) {
        return Err(BAD_NETWORK_PATH);
    }
    let rest = on_drive(nt).ok_or_else(|| ob::missing(nt))?;
    let mut parts: Vec<&str> = vec![];
    for c in rest.split('\\').filter(|c| !c.is_empty() && *c != ".") {
        match c {
            ".." => drop(parts.pop()),
            // The guest must not leave the root through the host's separator.
            c if c.contains(['/', '\0']) => return Err(OBJECT_NAME_INVALID),
            c => parts.push(c),
        }
    }
    if !rest.starts_with('\\') && parts.first().is_some_and(|c| c.eq_ignore_ascii_case("systemroot")) {
        parts[0] = "Windows";
    }
    let Some((name, dir)) = parts.split_last() else { return Ok((walk(&[])?, None)) };
    let key = dir.join("\\");
    let names = || crate::kernel::kernel().names.lock();
    let known = names().places.get(&key).cloned();
    if let Some(p) = known
        && let Ok((real, m)) = look(&p, name)
    {
        return Ok((p.join(real.as_deref().unwrap_or(name)), m));
    }
    let p = walk(dir)?;
    let (real, m) = look(&p, name).unwrap_or_default();
    let places = &mut names().places;
    // Many programs make directories with names that come only once.
    if places.len() >= 10_000 {
        places.clear();
    }
    places.insert(key, p.clone());
    Ok((p.join(real.as_deref().unwrap_or(name)), m))
}

/// 100 ns units since 1601.
pub fn nt_time(t: SystemTime) -> u64 {
    let d = t.duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
    d.as_nanos() as u64 / 100 + 116_444_736_000_000_000
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_name_is_found_at_once() {
        let dir = std::env::temp_dir().join(format!("wk-names-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let mut all = HashMap::new();
        for i in 0..200 {
            let (name, real) = (format!("a{i}"), format!("A{i}"));
            assert_eq!(in_index(&mut all, &Host::named(&dir), &name).unwrap(), None);
            std::fs::write(dir.join(&real), "").unwrap();
            assert_eq!(in_index(&mut all, &Host::named(&dir), &name).unwrap(), Some(real));
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn files_go_by_the_drive_letter() {
        let f = |s: &str| by_letter(s.into());
        assert_eq!(f(r"\systemroot\Prefetch"), r"\??\C:\Windows\Prefetch");
        assert_eq!(f(&format!(r"{}\a", VOLUME)), r"\??\C:\a");
        assert_eq!(f(r"\??\c:\a"), r"\??\C:\a");
        assert_eq!(f(r"\Device\HarddiskVolume1"), r"\??\C:");
        assert_eq!(f(r"\Device\HarddiskVolume10\a"), r"\Device\HarddiskVolume10\a");
        assert_eq!(f(r"\SystemRootX\a"), r"\SystemRootX\a");
    }
}
