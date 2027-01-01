//! Drive C: is a host directory. Names are looked up exactly first, then without case.
use crate::{ob, status::*};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::OnceLock,
    time::SystemTime,
};

static ROOT: OnceLock<PathBuf> = OnceLock::new();
type Index = (SystemTime, HashMap<String, String>);

/// What is known of the host's directories.
#[derive(Default)]
pub struct Names {
    /// Names without regard to case, from when the directory had that time of change.
    indexes: HashMap<PathBuf, Index>,
    /// Where directories are, by the path on the drive as it was given. They may have moved.
    places: HashMap<String, PathBuf>,
}

pub fn set_root(p: &Path) {
    let _ = ROOT.set(p.to_path_buf());
}

/// The host's name for `name` in `dir`, from an index that is rebuilt when `dir` changes.
/// An error if there is no such directory.
pub fn lookup(dir: &Path, name: &str) -> std::io::Result<Option<String>> {
    if dir.join(name).symlink_metadata().is_ok() {
        return Ok(Some(name.into()));
    }
    let stamp = dir.metadata()?.modified()?;
    let all = &mut crate::kernel::kernel().names.lock().indexes;
    if all.get(dir).is_none_or(|(t, _)| *t != stamp) {
        let names = dir
            .read_dir()?
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .map(|n| (n.to_lowercase(), n))
            .collect();
        all.insert(dir.into(), (stamp, names));
    }
    Ok(all[dir].1.get(&name.to_lowercase()).cloned())
}

/// The directory at the end of a path on the drive.
fn walk(parts: &[&str]) -> Result<PathBuf> {
    let mut p = ROOT.get().expect("root is set").clone();
    for c in parts {
        p.push(lookup(&p, c).ok().flatten().ok_or(OBJECT_PATH_NOT_FOUND)?);
    }
    Ok(p)
}

/// The name of the volume that does not depend on drive letters.
pub const VOLUME: &str = r"\??\Volume{1d00c0de-0000-0000-0000-100000000000}";

/// Files go by the drive letter, whatever name of the volume or of Windows' directory they were
/// opened by.
pub fn by_letter(nt: String) -> String {
    for (start, letter) in [(VOLUME, r"\??\C:"), (r"\SystemRoot", r"\??\C:\Windows")] {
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
pub fn resolve(nt: &str) -> Result<PathBuf> {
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
    let Some((name, dir)) = parts.split_last() else { return walk(&[]) };
    let key = dir.join("\\");
    let names = || crate::kernel::kernel().names.lock();
    let known = names().places.get(&key).cloned();
    if let Some(mut p) = known
        && let Ok(real) = lookup(&p, name)
    {
        p.push(real.as_deref().unwrap_or(name));
        return Ok(p);
    }
    let mut p = walk(dir)?;
    let real = lookup(&p, name).ok().flatten();
    let places = &mut names().places;
    // Many programs make directories with names that come only once.
    if places.len() >= 10_000 {
        places.clear();
    }
    places.insert(key, p.clone());
    p.push(real.as_deref().unwrap_or(name));
    Ok(p)
}

/// 100 ns units since 1601.
pub fn nt_time(t: SystemTime) -> u64 {
    let d = t.duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
    d.as_nanos() as u64 / 100 + 116_444_736_000_000_000
}

#[cfg(test)]
mod tests {
    use super::by_letter;
    #[test]
    fn files_go_by_the_drive_letter() {
        let f = |s: &str| by_letter(s.into());
        assert_eq!(f(r"\systemroot\Prefetch"), r"\??\C:\Windows\Prefetch");
        assert_eq!(f(&format!(r"{}\a", super::VOLUME)), r"\??\C:\a");
        assert_eq!(f(r"\SystemRootX\a"), r"\SystemRootX\a");
    }
}
