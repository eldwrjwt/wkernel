//! The devices of the kernel's cryptography, `\Device\CNG` and `\Device\KsecDD`: random
//! numbers, which implementation of an algorithm to load, and memory that is kept encrypted.
use super::{
    Cx, narrow,
    process::target,
    registry::{Open, registry},
    rights,
};
use crate::kernel::{self, Process, me};
use crate::ob::{self, tables};
use crate::status::*;
use crate::vm::{self, PAGE_READWRITE};
use std::sync::atomic::Ordering::*;
use wk_registry::{KeyId, utf16};

const CONFIGURATION: &str = r"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Control\Cryptography";
const MAGIC: u32 = 0x1A2B_3C4D;
const NONE: u64 = u64::MAX;

/// Fills memory of a guest or a driver with random numbers. The host itself cannot write to all
/// that they can write to.
pub fn random(out: u64, n: usize) {
    let mut b = [0u8; 256];
    for at in (0..n).step_by(b.len()) {
        let b = &mut b[..(n - at).min(256)];
        // So few are always given at once.
        let got = unsafe { libc::getrandom(b.as_mut_ptr().cast(), b.len(), 0) };
        assert_eq!(got, b.len() as isize, "random numbers of the host");
        unsafe { vm::store(out + at as u64, b) };
    }
}

/// The caller becomes the security authority, unless there is one or it is not part of the system.
fn appoint() {
    let now = &kernel::kernel().authority;
    let was = now.load(Acquire);
    if super::token::demand_system().is_ok() && !tables().processes.contains_key(&was) {
        let _ = now.compare_exchange(was, me().pid, AcqRel, Relaxed);
    }
}

/// The security authority is no longer to touch the memory at `at`. Returns whether it might.
fn forget(p: &Process, at: u64) -> bool {
    let mut a = p.answers.lock();
    let found = a.iter().position(|a| a.0 == at);
    found.map(|i| a.swap_remove(i)).is_some()
}

/// What the security authority does for a protected process, to which it has no access itself:
/// only where that process said so, and in memory that it got this way. Any handle to the
/// process will do.
fn for_protected(code: u32, input: u64, given: usize, out: u64, room: usize) -> Result<(Status, u64)> {
    if kernel::kernel().authority.load(Acquire) != me().pid {
        return Err(ACCESS_DENIED);
    }
    let size = match code {
        0x39_0034 => 0x18,
        0x39_0054 => 0x20,
        _ => 0x10,
    };
    if given != size {
        return Err(INVALID_PARAMETER);
    }
    if matches!(code, 0x39_0034 | 0x39_004C) && room < 8 {
        return Err(BUFFER_TOO_SMALL);
    }
    let [first, second]: [u64; 2] = unsafe { vm::read(input) };
    if code == 0x39_0034 {
        // A handle of its own for the client, or for the kernel if it names none.
        if second == 0 {
            gap!("the security authority has a handle for the kernel");
            return Err(NOT_SUPPORTED);
        }
        let to = target(second, rights::NONE)?;
        let mut t = tables();
        let new = t.handle(me().pid, first)?;
        super::put(out, ob::hand(t, to.pid, new, ob::Why::Duplicate)?);
        return Ok((SUCCESS, 8));
    }
    let p = target(first, rights::NONE)?;
    match code {
        0x39_004C => {
            let size = second & 0xFFFF_FFFF;
            let at = p.run(move || kernel::vm().alloc(0, size, PAGE_READWRITE))??;
            p.answers.lock().push((at, at + size));
            super::put(out, at);
            Ok((SUCCESS, 8))
        }
        0x39_0050 => {
            if !forget(&p, second) {
                return Err(INVALID_PARAMETER);
            }
            p.run(move || kernel::vm().release(second, 0))??;
            Ok((SUCCESS, 0))
        }
        _ => {
            let (here, n, write): (u64, u32, u32) =
                unsafe { (vm::read(input + 16), vm::read(input + 24), vm::read(input + 28)) };
            let n = u64::from(n);
            let end = second.checked_add(n).ok_or(ACCESS_VIOLATION)?;
            if !p.answers.lock().iter().any(|a| a.0 <= second && end <= a.1) {
                return Err(ACCESS_DENIED);
            }
            if super::memory::transfer(&p, second, here, n, write != 0) == n {
                Ok((SUCCESS, 0))
            } else {
                Err(super::memory::PARTIAL_COPY)
            }
        }
    }
}

pub fn control(cx: &mut Cx) -> Result<(Status, u64)> {
    let (code, input, given, out, room) = (cx.d(5), cx.a(6), cx.d(7) as usize, cx.a(8), cx.d(9) as usize);
    match code {
        // Random numbers.
        0x39_0004 | 0x39_0008 => {
            random(out, room);
            return Ok((SUCCESS, room as u64));
        }
        // Encryption of memory within a process, between processes and within a logon session,
        // each with its inverse. The memory stays as it is.
        0x39_000E | 0x39_0012 | 0x39_0016 | 0x39_001A | 0x39_001E | 0x39_0022 | 0x39_007A | 0x39_007E => {
            let n = given.min(room);
            unsafe { vm::store(out, &vm::bytes(input, n)) };
            return Ok((SUCCESS, n as u64));
        }
        // Gives back the memory that an answer of the security authority is in.
        0x39_0058 if given as u64 >= narrow::pointer() => {
            let at = unsafe { narrow::word(input, narrow::pointer()) };
            forget(&me(), at);
            return kernel::vm().release(at, 0).map(|_| (SUCCESS, 0));
        }
        // Where in a protected process the security authority may write its answer, and that
        // it no longer may.
        0x39_005C if given >= 16 => {
            let (at, size): (u64, u32) = unsafe { (vm::read(input), vm::read(input + 8)) };
            let end = at.checked_add(size.into()).ok_or(ACCESS_VIOLATION)?;
            me().answers.lock().push((at, end));
            return Ok((SUCCESS, 0));
        }
        0x39_0060 if given >= 16 => {
            forget(&me(), unsafe { vm::read(input) });
            return Ok((SUCCESS, 0));
        }
        0x39_0034 | 0x39_004C | 0x39_0050 | 0x39_0054 => return for_protected(code, input, given, out, room),
        // New seed for the generator, of which the host's takes care.
        0x39_0073 => return Ok((SUCCESS, 0)),
        // How long that took the kernel.
        0x39_0084 if room >= 8 => {
            super::put(out, 0u64);
            return Ok((SUCCESS, 8));
        }
        // The security authority says that it is there.
        0x39_0000 => {
            appoint();
            return Ok((SUCCESS, 0));
        }
        // It connects, and learns which process the kernel's own requests come from.
        0x39_8000 if room >= 4 => {
            appoint();
            super::put(out, super::alpc::SYSTEM_PROCESS);
            return Ok((SUCCESS, 4));
        }
        // It offers to serve the kernel, which never asks for anything.
        0x39_006A => return Err(PENDING),
        0x39_0400 => {}
        _ => {
            gap!("cryptography device control {code:#x}");
            return Err(INVALID_DEVICE_REQUEST);
        }
    }
    if given < 8 || input == 0 {
        return Err(INVALID_PARAMETER);
    }
    let request = unsafe { vm::slice(input, given) };
    let word = |at: usize| u32::from_le_bytes(request[at..at + 4].try_into().unwrap());
    if word(0) != MAGIC {
        return Err(INVALID_PARAMETER);
    }
    let text = |at: usize| -> Option<String> {
        let from = u64::from_le_bytes(request[at..at + 8].try_into().unwrap());
        let from = usize::try_from(from).ok()?;
        Some(string(request.get(from..)?))
    };
    match word(4) {
        // Notification when the configuration changes, which it does not.
        0x1_0500 | 0x1_0501 => Ok((SUCCESS, 0)),
        0x2_0000 if given >= 0x30 => {
            let (context, function, provider) = (text(8), text(0x18), text(0x20));
            note!("providers of {function:?} in {provider:?}, interface {:#x} mode {}", word(0x10), word(0x28));
            let refs = resolve(context.as_deref(), word(0x10), function, provider, word(0x28));
            if refs.is_empty() {
                return Err(NOT_FOUND);
            }
            answer(&marshal(&refs), out, room)
        }
        // What a provider says that it can do.
        2 if given >= 0x28 => {
            let name = text(8).ok_or(INVALID_PARAMETER)?;
            let found = registration(&name, word(0x10), word(0x14)).ok_or(NOT_FOUND)?;
            answer(&marshal_registration(&found), out, room)
        }
        // The names of the functions for an interface, such as the cipher suites of TLS, and of
        // the providers of a function.
        f @ (0x1_0202 | 0x1_0302) if given >= 0x68 => {
            let table = match word(8) {
                1 => "Local",
                2 => "Domain",
                _ => return Err(INVALID_PARAMETER),
            };
            let context = text(0x10).filter(|c| !c.is_empty()).unwrap_or("Default".into());
            let mut r = registry();
            let path = format!(r"{CONFIGURATION}\Configuration\{table}\{context}\{:08X}", word(0x18));
            let mut key = open(&mut r, None, &path).ok_or(NOT_FOUND)?;
            let mut list = "Functions";
            if f == 0x1_0302 {
                key = open(&mut r, Some(key), &text(0x20).ok_or(INVALID_PARAMETER)?).ok_or(NOT_FOUND)?;
                list = "Providers";
            }
            let names = strings(&mut r, key, list);
            drop(r);
            answer(&functions(&names), out, room)
        }
        f => {
            gap!("cryptography configuration function {f:#x}");
            Err(NOT_SUPPORTED)
        }
    }
}

/// If there is no room for the answer, this is said in the buffer itself.
fn answer(data: &[u8], out: u64, room: usize) -> Result<(Status, u64)> {
    if data.len() <= room {
        unsafe { vm::store(out, data) };
        return Ok((SUCCESS, data.len() as u64));
    }
    if room < 8 {
        return Err(BUFFER_TOO_SMALL);
    }
    super::put(out, [BUFFER_TOO_SMALL, data.len() as u32]);
    Ok((BUFFER_OVERFLOW, 8))
}

fn string(b: &[u8]) -> String {
    let u: Vec<u16> = b.as_chunks().0.iter().map(|c| u16::from_le_bytes(*c)).take_while(|c| *c != 0).collect();
    String::from_utf16_lossy(&u)
}

struct Reference {
    interface: u32,
    function: String,
    provider: String,
    properties: Vec<(String, Vec<u8>)>,
    /// File and flags, for programs and for the kernel.
    images: [Option<(String, u32)>; 2],
}

fn open(r: &mut Open, parent: Option<KeyId>, path: &str) -> Option<KeyId> {
    r.open_key(parent, &utf16(path), false).ok()
}
fn value(r: &mut Open, key: KeyId, name: &str) -> Option<Vec<u8>> {
    r.value(key, &utf16(name)).ok().map(|v| v.data.to_vec())
}
fn strings(r: &mut Open, key: KeyId, name: &str) -> Vec<String> {
    let v = value(r, key, name).unwrap_or_default();
    let u: Vec<u16> = v.as_chunks().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
    u.split(|c| *c == 0).filter(|s| !s.is_empty()).map(String::from_utf16_lossy).collect()
}

fn flags(r: &mut Open, key: KeyId) -> u32 {
    let v = value(r, key, "Flags").unwrap_or_default();
    v.first_chunk().map_or(0, |v| u32::from_le_bytes(*v))
}

/// Whether a mode asks for the images of programs, bit 1, or of the kernel, bit 2. Mode 4 takes
/// what there is.
fn wants(mode: u32, bit: u32) -> bool {
    mode & bit != 0 || mode == 4
}

/// An interface, its flags and its functions.
type Offer = (u32, u32, Vec<String>);

struct Registration {
    aliases: Vec<String>,
    /// File and offers, for programs and for the kernel.
    images: [Option<(String, Vec<Offer>)>; 2],
}

/// Interface 0 stands for all.
fn registration(name: &str, mode: u32, interface: u32) -> Option<Registration> {
    let mut r = registry();
    let r = &mut r;
    let key = open(r, None, &format!(r"{CONFIGURATION}\Providers\{name}"))?;
    let mut image = |part: &str, bit: u32| {
        let k = open(r, Some(key), part).filter(|_| wants(mode, bit))?;
        let mut offers = vec![];
        for i in (0..).map_while(|i| r.enum_subkey(k, i).ok()).collect::<Vec<_>>() {
            let name = String::from_utf16_lossy(&i.name);
            let Ok(number) = u32::from_str_radix(&name, 16) else { continue };
            if interface == 0 || interface == number {
                let i = open(r, Some(k), &name)?;
                offers.push((number, flags(r, i), strings(r, i, "Functions")));
            }
        }
        (!offers.is_empty()).then_some((string(&value(r, k, "Image")?), offers))
    };
    let images = [image("UM", 1), image("KM", 2)];
    let found = images.iter().flatten().count();
    // Mode 3 is for those with both.
    (found > usize::from(mode == 3)).then(|| Registration { aliases: strings(r, key, "Aliases"), images })
}

fn resolve(context: Option<&str>, interface: u32, function: Option<String>, provider: Option<String>, mode: u32) -> Vec<Reference> {
    let mut r = registry();
    let r = &mut r;
    let mut found = vec![];
    let context = context.filter(|c| !c.is_empty()).unwrap_or("Default");
    let Some(base) = open(r, None, &format!(r"{CONFIGURATION}\Configuration\Local\{context}"))
        .or_else(|| open(r, None, &format!(r"{CONFIGURATION}\Configuration\Local\Default")))
    else {
        return found;
    };
    let interfaces = match interface {
        0 => (1..9).chain(0x1_0001..0x1_0005).collect(),
        i => vec![i],
    };
    for i in interfaces {
        let Some(key) = open(r, Some(base), &format!("{i:08X}")) else { continue };
        for f in strings(r, key, "Functions") {
            if function.as_ref().is_some_and(|w| !w.eq_ignore_ascii_case(&f)) {
                continue;
            }
            let Some(key) = open(r, Some(key), &f) else { continue };
            let properties = properties(r, key);
            for p in strings(r, key, "Providers") {
                if provider.as_ref().is_some_and(|w| !w.eq_ignore_ascii_case(&p)) {
                    continue;
                }
                let mut image = |part: &str, bit: u32| {
                    if !wants(mode, bit) {
                        return None;
                    }
                    let k = open(r, None, &format!(r"{CONFIGURATION}\Providers\{p}\{part}"))?;
                    let i = open(r, Some(k), &format!("{i:08X}"))?;
                    Some((string(&value(r, k, "Image")?), flags(r, i)))
                };
                let images = [image("UM", 1), image("KM", 2)];
                if images.iter().any(Option::is_some) {
                    found.push(Reference { interface: i, function: f.clone(), provider: p, properties: properties.clone(), images });
                }
            }
        }
    }
    found
}

fn properties(r: &mut Open, function: KeyId) -> Vec<(String, Vec<u8>)> {
    let Some(key) = open(r, Some(function), "Properties") else { return vec![] };
    let all = (0..).map_while(|i| r.enum_value(key, i).ok());
    all.map(|v| (String::from_utf16_lossy(&v.name), v.data.to_vec())).collect()
}

/// A structure with offsets from its start for pointers.
struct Out(Vec<u8>);

impl Out {
    fn room(&mut self, n: usize) -> usize {
        let at = self.0.len().next_multiple_of(8);
        self.0.resize(at + n, 0);
        at
    }
    fn d(&mut self, at: usize, v: u32) {
        self.0[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn q(&mut self, at: usize, v: u64) {
        self.0[at..at + 8].copy_from_slice(&v.to_le_bytes());
    }
    fn bytes(&mut self, slot: usize, b: &[u8]) {
        let at = self.room(b.len());
        self.0[at..at + b.len()].copy_from_slice(b);
        self.q(slot, at as u64);
    }
    fn text(&mut self, slot: usize, s: &str) {
        let b: Vec<u8> = s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
        self.bytes(slot, &b);
    }
    /// An array of pointers, for which the slot gets the address.
    fn array(&mut self, slot: usize, n: usize) -> usize {
        let at = self.room(8 * n);
        self.q(slot, if n == 0 { NONE } else { at as u64 });
        at
    }
    /// A number of strings and the address of the list of them.
    fn names(&mut self, slot: usize, names: &[String]) {
        self.d(slot, names.len() as u32);
        let list = self.array(slot + 8, names.len());
        for (i, name) in names.iter().enumerate() {
            self.text(list + 8 * i, name);
        }
    }
    fn end(mut self) -> Vec<u8> {
        let end = self.0.len().next_multiple_of(8);
        self.0.resize(end, 0);
        self.0
    }
}

/// CRYPT_CONTEXT_FUNCTIONS and CRYPT_CONTEXT_FUNCTION_PROVIDERS
fn functions(names: &[String]) -> Vec<u8> {
    let mut o = Out(vec![0; 0x10]);
    o.names(0, names);
    o.end()
}

/// CRYPT_PROVIDER_REG
fn marshal_registration(r: &Registration) -> Vec<u8> {
    let mut o = Out(vec![0; 0x20]);
    o.names(0, &r.aliases);
    for (slot, image) in [0x10, 0x18].into_iter().zip(&r.images) {
        let Some((file, offers)) = image else {
            o.q(slot, NONE);
            continue;
        };
        let at = o.room(0x18);
        o.q(slot, at as u64);
        o.text(at, file);
        o.d(at + 8, offers.len() as u32);
        let list = o.array(at + 0x10, offers.len());
        for (i, (interface, flags, functions)) in offers.iter().enumerate() {
            let at = o.room(0x18);
            o.q(list + 8 * i, at as u64);
            o.d(at, *interface);
            o.d(at + 4, *flags);
            o.names(at + 8, functions);
        }
    }
    o.end()
}

/// CRYPT_PROVIDER_REFS
fn marshal(refs: &[Reference]) -> Vec<u8> {
    let mut o = Out(vec![0; 0x10]);
    o.d(0, refs.len() as u32);
    let list = o.array(8, refs.len());
    for (i, r) in refs.iter().enumerate() {
        let at = o.room(0x38);
        o.q(list + 8 * i, at as u64);
        o.d(at, r.interface);
        o.text(at + 8, &r.function);
        o.text(at + 0x10, &r.provider);
        o.d(at + 0x18, r.properties.len() as u32);
        let properties = o.array(at + 0x20, r.properties.len());
        for (i, (name, value)) in r.properties.iter().enumerate() {
            let at = o.room(0x18);
            o.q(properties + 8 * i, at as u64);
            o.text(at, name);
            o.d(at + 8, value.len() as u32);
            o.bytes(at + 0x10, value);
        }
        for (slot, image) in [at + 0x28, at + 0x30].into_iter().zip(&r.images) {
            let Some((file, flags)) = image else {
                o.q(slot, NONE);
                continue;
            };
            let at = o.room(0x10);
            o.q(slot, at as u64);
            o.text(at, file);
            o.d(at + 8, *flags);
        }
    }
    o.end()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registrations() {
        let offers = vec![(0x1_0002, 1, vec!["A".to_string(), "BC".into()])];
        let b = marshal_registration(&Registration { aliases: vec![], images: [Some(("x.dll".into(), offers)), None] });
        let q = |at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap());
        assert_eq!((q(0), q(8), q(0x18)), (0, NONE, NONE));
        let image = q(0x10) as usize;
        assert_eq!((string(&b[q(image) as usize..]), q(image + 8)), ("x.dll".into(), 1));
        let offer = q(q(image + 0x10) as usize) as usize;
        assert_eq!((q(offer), q(offer + 8)), (1 << 32 | 0x1_0002, 2));
        assert_eq!(string(&b[q(q(offer + 0x10) as usize + 8) as usize..]), "BC");
    }
}
