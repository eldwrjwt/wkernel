//! The registry helpers of the runtime library.
use super::{ex, exports};
use crate::{
    arch,
    nt::registry::registry,
    ob::{self, Object},
    status::*,
    vm,
};
use wk_registry::{CreateOptions, KeyId, utf16};

/// Text up to its zero.
pub fn wide(p: u64) -> Vec<u16> {
    if p == 0 {
        return vec![];
    }
    (0..).map(|i| unsafe { vm::read::<u16>(p + 2 * i) }).take_while(|c| *c != 0).collect()
}

/// The key that a place and a path relative to it name; it is made if `create` is set.
fn key(place: u32, path: u64, create: bool) -> Result<KeyId> {
    // RTL_REGISTRY_HANDLE
    if place & 0x4000_0000 != 0 {
        return match ob::get(path)? {
            Object::Key(k) | Object::AppKey(k, _) => Ok(KeyId(k)),
            _ => Err(OBJECT_TYPE_MISMATCH),
        };
    }
    let root = match place & 0xFFFF {
        0 => "",
        1 => r"\Registry\Machine\System\CurrentControlSet\Services",
        2 => r"\Registry\Machine\System\CurrentControlSet\Control",
        3 => r"\Registry\Machine\Software\Microsoft\Windows NT\CurrentVersion",
        4 => r"\Registry\Machine\Hardware\DeviceMap",
        5 => r"\Registry\User\.Default",
        _ => return Err(INVALID_PARAMETER),
    };
    let mut full = utf16(root);
    let path = wide(path);
    if !path.is_empty() && !root.is_empty() {
        full.push(u16::from(b'\\'));
    }
    full.extend(path);
    let mut r = registry();
    let k = if create {
        // Nothing below the device map lasts.
        let o = CreateOptions { volatile: place & 0xFFFF == 4, ..Default::default() };
        r.create_key(None, &full, &o).map(|k| k.0)
    } else {
        r.open_key(None, &full, false)
    };
    k.map_err(|_| OBJECT_NAME_NOT_FOUND)
}

/// A handle to a key, which is made if need be, along with those above it.
pub fn handle(path: &str, access: u32) -> Result<u64> {
    let mut k = None;
    for (i, _) in path.match_indices('\\').skip(2).chain([(path.len(), "")]) {
        let made = registry().create_key(None, &utf16(&path[..i]), &CreateOptions::default());
        k = Some(made.map_err(|_| OBJECT_NAME_NOT_FOUND)?.0);
    }
    let k = k.ok_or(OBJECT_NAME_NOT_FOUND)?;
    Ok(ob::create(Object::Key(k.0), None, access).0)
}

const SUBKEY: u32 = 1;
const TOPKEY: u32 = 2;
const REQUIRED: u32 = 4;
const NO_VALUE: u32 = 8;
const NO_EXPAND: u32 = 0x10;
const DIRECT: u32 = 0x20;
const DELETE: u32 = 0x40;
const SZ: u32 = 1;
const EXPAND_SZ: u32 = 2;
const MULTI_SZ: u32 = 7;

/// RTL_QUERY_REGISTRY_TABLE
#[repr(C)]
#[derive(Clone, Copy)]
struct Query {
    routine: u64,
    flags: u32,
    name: u64,
    context: u64,
    default_type: u32,
    default: u64,
    default_len: u32,
}

/// Stores a value where a query without a routine wants it, which can be where the default is.
fn store(q: &Query, ty: u32, data: &[u8]) -> Status {
    unsafe {
        if matches!(ty, SZ | EXPAND_SZ | MULTI_SZ) {
            // A UNICODE_STRING, whose buffer is ours to make if there is none.
            let (room, buffer): (u16, u64) = (vm::read(q.context + 2), vm::read(q.context + 8));
            let (buffer, room) = if buffer == 0 { (ex::zeroed(data.len() as u64 + 2), data.len()) } else { (buffer, room as usize) };
            if data.len() > room {
                return BUFFER_TOO_SMALL;
            }
            vm::store(buffer, data);
            vm::write(q.context, [data.len().saturating_sub(2) as u16, room.min(0xFFFE) as u16]);
            vm::write(q.context + 8, buffer);
        } else if data.len() <= 4 {
            vm::store(q.context, data);
        } else {
            // The buffer begins with its size; negative if only the data is wanted.
            let room: i32 = vm::read(q.context);
            let head = if room < 0 { 0 } else { 8 };
            if data.len() + head > room.unsigned_abs() as usize {
                return BUFFER_TOO_SMALL;
            }
            if head != 0 {
                vm::write(q.context, [data.len() as u32, ty]);
            }
            vm::store(q.context + head as u64, data);
        }
    }
    SUCCESS
}

fn answer(q: &Query, name: &[u16], ty: u32, data: &[u8], context: u64) -> Status {
    if q.flags & DIRECT != 0 {
        return store(q, ty, data);
    }
    if q.routine == 0 {
        return SUCCESS;
    }
    let f = |name: *const u16, ty: u32, data: *const u8, len: u32, context: u64, entry: u64| unsafe {
        arch::call(q.routine, [name as u64, ty.into(), data as u64, len.into(), context, entry]) as Status
    };
    let name: Vec<u16> = name.iter().copied().chain([0]).collect();
    if ty == MULTI_SZ && q.flags & NO_EXPAND == 0 {
        let mut text = data;
        while text.len() >= 4 {
            let end = text.chunks(2).position(|c| c == [0, 0]).map_or(text.len(), |i| 2 * i + 2);
            if end == 2 {
                break;
            }
            let r = f(name.as_ptr(), SZ, text.as_ptr(), end as u32, context, q.context);
            if r >> 31 != 0 {
                return r;
            }
            text = &text[end..];
        }
        return SUCCESS;
    }
    let p = if data.is_empty() { std::ptr::null() } else { data.as_ptr() };
    f(name.as_ptr(), ty, p, data.len() as u32, context, q.context)
}

fn query(place: u32, path: u64, mut table: u64, context: u64) -> Result<()> {
    let top = key(place, path, false)?;
    let mut now = top;
    let failed = |r: Status| if r >> 31 != 0 && r != BUFFER_TOO_SMALL { Err(r) } else { Ok(()) };
    loop {
        let q: Query = unsafe { vm::read(table) };
        table += size_of::<Query>() as u64;
        if q.routine == 0 && q.name == 0 && q.flags & (SUBKEY | DIRECT) == 0 {
            return Ok(());
        }
        let name = wide(q.name);
        if q.flags & (SUBKEY | TOPKEY) != 0 {
            now = top;
        }
        if q.flags & SUBKEY != 0 {
            match registry().open_key(Some(top), &name, false) {
                Ok(k) => now = k,
                Err(_) if q.flags & REQUIRED != 0 => return Err(OBJECT_NAME_NOT_FOUND),
                Err(_) => {
                    // Nothing of what follows for this key is there.
                    continue;
                }
            }
            if q.routine == 0 {
                continue;
            }
        }
        if q.flags & NO_VALUE != 0 {
            failed(answer(&q, &[], 0, &[], context))?;
            continue;
        }
        if q.name == 0 || q.flags & SUBKEY != 0 {
            for i in 0.. {
                let v = registry().enum_value(now, i).map(|v| (v.name.clone(), v.ty, v.data.to_vec()));
                let Ok((n, ty, data)) = v else { break };
                failed(answer(&q, &n, ty, &data, context))?;
            }
            continue;
        }
        let v = registry().value(now, &name).map(|v| (v.ty, v.data.to_vec()));
        match v {
            Ok((ty, data)) => {
                failed(answer(&q, &name, ty, &data, context))?;
                if q.flags & DELETE != 0 {
                    let _ = registry().delete_value(now, &name);
                }
            }
            Err(_) if q.flags & REQUIRED != 0 => return Err(OBJECT_NAME_NOT_FOUND),
            Err(_) if q.default_type & 0xFF_FFFF == 0 => {}
            Err(_) => {
                let ty = q.default_type & 0xFF_FFFF;
                let len = match q.default_len {
                    0 if q.default != 0 && matches!(ty, SZ | EXPAND_SZ) => 2 * wide(q.default).len() + 2,
                    n => n as usize,
                };
                // Not copied: some give a length of more than is there, for routines of their own.
                let data = match q.default {
                    0 => &[],
                    at => unsafe { std::slice::from_raw_parts(at as *const u8, len) },
                };
                failed(answer(&q, &name, ty, data, context))?;
            }
        }
    }
}

fn status(r: Result<()>) -> Status {
    r.map_or_else(|e| e, |_| SUCCESS)
}

exports! { TABLE:
    RtlQueryRegistryValues(place: u32, path: u64, table: u64, context: u64, _environment: u64) -> Status {
        status(query(place, path, table, context))
    }
    RtlQueryRegistryValuesEx(place: u32, path: u64, table: u64, context: u64, _environment: u64) -> Status {
        status(query(place, path, table, context))
    }
    RtlCheckRegistryKey(place: u32, path: u64) -> Status { status(key(place, path, false).map(drop)) }
    RtlCreateRegistryKey(place: u32, path: u64) -> Status { status(key(place, path, true).map(drop)) }
    RtlWriteRegistryValue(place: u32, path: u64, name: u64, ty: u32, data: *const u8, len: u32) -> Status {
        let data = super::bytes(data, len);
        status(key(place, path, true).and_then(|k| {
            registry().set_value(k, &wide(name), ty, data).map_err(|_| INVALID_PARAMETER)
        }))
    }
    RtlDeleteRegistryValue(place: u32, path: u64, name: u64) -> Status {
        status(key(place, path, false).and_then(|k| {
            registry().delete_value(k, &wide(name)).map_err(|_| OBJECT_NAME_NOT_FOUND)
        }))
    }
    RtlFormatCurrentUserKeyPath(out: u64) -> Status {
        let path = utf16(r"\REGISTRY\USER\.DEFAULT");
        let at = ex::zeroed(2 * path.len() as u64 + 2);
        unsafe {
            vm::store(at, &path);
            vm::write(out, [2 * path.len() as u16, 2 * path.len() as u16 + 2]);
            vm::write(out + 8, at);
        }
        SUCCESS
    }
}
