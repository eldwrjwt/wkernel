//! System calls of the table that has windows and graphics. They are served by win32k.sys
//! itself (see `km`); this module knows only their names, from the stubs in win32u.dll.
use crate::{
    arch, fs, kernel, km, log,
    nt::{Cx, section},
    status::*,
};
use std::sync::OnceLock;

/// System call numbers of this table have this bit.
pub const TABLE_BIT: u32 = 0x1000;

static NAMES: OnceLock<Vec<Option<String>>> = OnceLock::new();

pub fn init() -> Result<()> {
    let Ok(path) = fs::resolve(r"\??\C:\Windows\System32\win32u.dll") else { return Ok(()) };
    let Ok(file) = std::fs::read(&path) else { return Ok(()) };
    let pe = &section::image(&path)?.pe;
    let image = pe.layout(&file, pe.base)?;
    let mut names: Vec<Option<String>> = vec![];
    for (name, rva) in pe.exports(&image)? {
        let Some(n) = image.get(rva as usize..).and_then(arch::decode_stub) else { continue };
        let n = (n & !TABLE_BIT) as usize;
        if n >= names.len() {
            names.resize(n + 1, None);
        }
        names[n] = Some(name);
    }
    let _ = NAMES.set(names);
    Ok(())
}

pub fn dispatch(cx: &mut Cx, n: u32) {
    cx.name = name(n).unwrap_or("?");
    if log::trace() {
        let a: Vec<_> = (0..4).map(|i| format!("{:x}", cx.a(i))).collect();
        log::line(format_args!("[{:x}:{:x}] {}({})\n", kernel::me().pid, kernel::tid(), cx.name, a.join(", ")));
    }
    if !km::dispatch(cx, n) {
        gap!("{} ({n:#x}) has no win32k to serve it", cx.name);
        cx.frame.set_ret(0);
    }
}

/// The name of a system call.
pub fn name(n: u32) -> Option<&'static str> {
    NAMES.get()?.get((n & !TABLE_BIT) as usize)?.as_deref()
}
