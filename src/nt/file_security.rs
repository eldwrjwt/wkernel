//! The security descriptors of files. They are with the host's file, or else in the table that the
//! image came with, both in one piece as Windows lays them out. A file without one shows what
//! its caller would give a new object. Nothing is refused by them yet.
use super::{
    access::{MAXIMUM_ALLOWED, Mapping, granted},
    file,
    security::{self, Descriptor},
    token::effective,
};
use crate::{catalog, ob::File, status::*};
use std::{fs::Metadata, io, path::{Path, PathBuf}, sync::Arc};

/// Owner, group, DACL and the whole SACL with its label.
const ALL: u32 = 0x1FF;

fn of(at: &Path, host: impl Fn() -> PathBuf) -> Option<Descriptor> {
    catalog::security(at, host).and_then(|b| Descriptor::parse(&b))
}

/// The descriptor of a file that is to be made as `host`: `given` is the one in the guest's memory
/// that its maker wants, or zero. None if nothing says more than the defaults.
pub fn of_new(given: u64, host: &Path, dir: bool) -> Option<Descriptor> {
    let given = (given != 0).then(|| unsafe { Descriptor::read(given) });
    let parent = host.parent().and_then(|p| of(p, || p.into()));
    security::of_file(given, parent.as_ref(), dir, &effective())
}

/// What the caller may do with a file, by what its descriptor says.
pub fn effective_access(host: &Path) -> u32 {
    const MAP: Mapping = [0x12_0089, 0x12_0116, 0x12_00A0, 0x1F_01FF];
    of(host, || host.into()).map_or(MAP[3], |d| granted(&d, &effective(), MAXIMUM_ALLOWED, &MAP).unwrap_or(0))
}

/// Gives a file that was just made its descriptor.
pub fn made(host: &Path, d: &Descriptor) -> io::Result<()> {
    catalog::set_security(host, &host.metadata()?, &d.write(ALL))
}

/// What can have one: a file or directory of the guest, but no device of the host and nothing that
/// wkernel was started with.
fn place(f: &File) -> Option<(PathBuf, Metadata)> {
    let m = file::stat(f).ok().filter(|m| !f.shared && (m.is_file() || m.is_dir()))?;
    Some((file::place_of(f), m))
}

pub fn get(f: &File) -> Option<Arc<Descriptor>> {
    of(&place(f)?.0, || file::current(f).unwrap_or_default()).map(Arc::new)
}

/// Keeps a descriptor with the file. False if it is none that can have one.
pub fn set(f: &File, d: &Descriptor) -> Result<bool> {
    let Some((at, m)) = place(f) else { return Ok(false) };
    catalog::set_security(&at, &m, &d.write(ALL)).map_err(file::from_host)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nt::token::sid;
    use std::{fs::Permissions, os::unix::fs::{MetadataExt, PermissionsExt}};

    #[test]
    fn a_descriptor_stays_with_the_file() {
        let file = std::env::temp_dir().join(format!("wkernel-security-{}", std::process::id()));
        let now = || of(&file, || file.clone());
        std::fs::write(&file, b"").unwrap();
        assert!(now().is_none());
        let d = Descriptor { owner: sid(5, &[18]), group: sid(5, &[32, 544]), dacl: Some(vec![]), control: 0x1000, ..Default::default() };
        // Also with a file that may not be written to.
        std::fs::set_permissions(&file, Permissions::from_mode(0o444)).unwrap();
        made(&file, &d).unwrap();
        assert_eq!(file.metadata().unwrap().mode() & 0o777, 0o444);
        let back = now().unwrap();
        assert_eq!((&back.owner, &back.group, &back.dacl, &back.sacl, back.control), (&d.owner, &d.group, &d.dacl, &None, 0x1000));
        std::fs::remove_file(&file).unwrap();
    }
}
