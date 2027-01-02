//! Handles, names, locale, tokens and calls whose answer is a constant.
use super::{Attributes, Blob, Cx, Handler, put, reply, rights, sync};
use crate::{
    boot,
    kernel::{kernel, me, thread},
    ob::{self, Handle, INHERIT, Object, PROTECT, tables},
    status::*,
    tick, vm,
};

pub fn ok(_: &mut Cx) -> Result<Status> {
    Ok(SUCCESS)
}
fn unsupported(_: &mut Cx) -> Result<Status> {
    Err(NOT_SUPPORTED)
}

pub const TABLE: &[(&str, Handler)] = &[
    ("NtClose", |cx| {
        // What stands for the own process, thread, session and tokens is no handle, but may be closed.
        if let -6..=-1 = cx.a(0) as i64 {
            return Ok(SUCCESS);
        }
        ob::close(cx.a(0))?;
        super::apphive::settle();
        Ok(SUCCESS)
    }),
    ("NtDuplicateObject", |cx| {
        let from = super::process::target(cx.a(0), rights::process::DUP_HANDLE)?;
        let options = cx.d(6);
        let same_access = options & 2 != 0;
        let h = cx.a(1);
        let own = match h as i64 {
            -1 => from.id.get().copied(),
            -2 => thread().id.get().copied(),
            -4..=-3 => return Err(INVALID_HANDLE),
            _ => None,
        };
        let to = if cx.a(2) != 0 { Some(super::process::target(cx.a(2), rights::process::DUP_HANDLE)?) } else { None };
        let mut t = tables();
        // Of one that has ended even the object may be gone.
        if [Some(&from), to.as_ref()].into_iter().flatten().any(|p| !t.processes.contains_key(&p.pid)) {
            return Err(PROCESS_IS_TERMINATING);
        }
        let mut new = match own {
            Some(id) => Handle { id, access: 0x1F_FFFF, flags: 0 },
            None => t.handle(from.pid, h)?,
        };
        if !same_access {
            let to = to.as_ref().unwrap_or(&from).token.lock().clone();
            match super::security::widen(&mut t, &new, cx.d(4), &to) {
                Ok(a) => new.access = a,
                Err(e) => {
                    drop(t);
                    if options & 1 != 0 && own.is_none() {
                        let _ = ob::close_of(from.pid, h);
                    }
                    return Err(e);
                }
            }
        }
        // DUPLICATE_SAME_ATTRIBUTES
        if options & 4 == 0 {
            new.flags = cx.d(5) & 2;
        }
        let made = match to {
            Some(to) => ob::hand(t, to.pid, new, ob::Why::Duplicate).map(|made| cx.put(3, made)),
            None => Ok(drop(t)),
        };
        // DUPLICATE_CLOSE_SOURCE, even if there is no new one.
        if options & 1 != 0 && own.is_none() {
            let _ = ob::close_of(from.pid, h);
        }
        made?;
        Ok(SUCCESS)
    }),
    ("NtQueryObject", |cx| {
        let (class, buf, len, ret) = (cx.d(1), cx.a(2), cx.d(3), cx.a(4));
        let o = match cx.a(0) as i64 {
            _ if class == 3 => None,
            -1 => Some(Object::Process(me().clone())),
            -2 => Some(Object::Thread(thread().clone())),
            _ => Some(ob::get(cx.a(0))?),
        };
        match class {
            0 => {
                let access = tables().handle(crate::ob::holder(), cx.a(0)).map_or(0x1F_FFFF, |h| h.access);
                reply(buf, len, ret, &Blob::default().d(0).d(access).d(1).d(1).zero(40).0)
            }
            2 => {
                let name = o.as_ref().map_or("", Object::kind);
                let n = name.len() as u16 * 2;
                let b = Blob::default().w(n).w(n + 2).d(0).q(buf + 0x68).zero(0x58);
                reply(buf, len, ret, &b.wide(name).w(0).0)
            }
            1 => {
                let name = match &o {
                    Some(Object::Key(k) | Object::TransactedKey(k, _) | Object::AppKey(k, _)) => super::registry::path(*k)?,
                    _ => {
                        let mut t = tables();
                        match t.handle(crate::ob::holder(), cx.a(0)) {
                            Ok(h) => t.name_of(h.id),
                            Err(_) => String::new(),
                        }
                    }
                };
                let n = name.encode_utf16().count() as u16 * 2;
                let b = match n {
                    0 => Blob::default().zero(16),
                    _ => Blob::default().w(n).w(n + 2).d(0).q(buf + 16).wide(&name).w(0),
                };
                let r = reply(buf, len, ret, &b.0);
                // For files it is the file system that answers, which says it in its own way.
                match o {
                    Some(Object::File(_)) if r == Err(INFO_LENGTH_MISMATCH) && len >= 16 => Ok(BUFFER_OVERFLOW),
                    _ => r,
                }
            }
            // Handle flags: inherit, protect from close.
            4 => {
                let f = tables().handle(crate::ob::holder(), cx.a(0))?.flags;
                reply(buf, len, ret, &[u8::from(f & INHERIT != 0), u8::from(f & PROTECT != 0)])
            }
            c => {
                gap!("NtQueryObject class {c}");
                Err(INVALID_INFO_CLASS)
            }
        }
    }),
    ("NtSetInformationObject", |cx| {
        if cx.d(1) == 4 {
            if cx.d(3) != 2 {
                return Err(INFO_LENGTH_MISMATCH);
            }
            let [inherit, protect]: [u8; 2] = cx.at(2)?;
            let bit = |on: u8, bit| if on != 0 { bit } else { 0 };
            tables().handle_mut(crate::ob::holder(), cx.a(0))?.flags = bit(inherit, INHERIT) | bit(protect, PROTECT);
        }
        Ok(SUCCESS)
    }),
    ("NtShutdownSystem", |cx| {
        // Whether the power goes off too makes no difference here.
        let again = match cx.d(0) {
            0 | 2 => false,
            1 => true,
            a => {
                gap!("NtShutdownSystem action {a}");
                return Err(INVALID_PARAMETER);
            }
        };
        note!("the system shuts down{}", if again { " to start again" } else { "" });
        super::registry::keep_all();
        crate::fs::end();
        crate::kernel::halt(again);
        Ok(SUCCESS)
    }),
    ("NtOpenDirectoryObject", |cx| sync::open(cx, "Directory")),
    ("NtCreateDirectoryObject", make_directory),
    // With a directory that has what this one lacks.
    ("NtCreateDirectoryObjectEx", |cx| {
        let shadow = match cx.a(3) {
            0 => None,
            h => match ob::get_for(h, rights::directory::QUERY | rights::directory::TRAVERSE)? {
                Object::Directory { path } => Some(path),
                _ => return Err(OBJECT_TYPE_MISMATCH),
            },
        };
        let made = make_directory(cx)?;
        if let (SUCCESS, Some(s)) = (made, shadow)
            && let Object::Directory { path } = ob::get(cx.at(0)?)?
        {
            note!("directory {path} has {s} behind it");
            let mut t = tables();
            let (path, s) = (t.follow(&path, true), t.follow(&s, true));
            t.shade(&path, &s);
        }
        Ok(made)
    }),
    ("NtQueryDirectoryObject", |cx| {
        let (buf, len, single, restart) = (cx.a(1), cx.d(2) as usize, cx.d(3) & 0xFF != 0, cx.d(4) & 0xFF != 0);
        let Object::Directory { path } = ob::get_for(cx.a(0), rights::directory::QUERY)? else { return Err(OBJECT_TYPE_MISMATCH) };
        let all = tables().list(&path);
        let from = if restart { 0 } else { cx.at::<u32>(5)? as usize };
        let size = |e: &(String, &str)| 32 + 2 * (e.0.encode_utf16().count() + e.1.len() + 2);
        let mut n = 0;
        let mut used = 32;
        while from + n < all.len() && used + size(&all[from + n]) <= len && !(single && n == 1) {
            used += size(&all[from + n]);
            n += 1;
        }
        if n == 0 {
            if from < all.len() {
                cx.put(6, 32 + size(&all[from]) as u32);
                return Err(BUFFER_TOO_SMALL);
            }
            // The entry that ends the list is there even so; some look only for that.
            if len >= 32 {
                put(buf, [0u64; 4]);
            }
            return Ok(NO_MORE_ENTRIES);
        }
        let (mut head, mut text) = (Blob::default(), Blob::default());
        let start = buf + 32 * (n as u64 + 1);
        for (name, kind) in &all[from..from + n] {
            for s in [name.as_str(), *kind] {
                let l = s.encode_utf16().count() as u16 * 2;
                head = head.w(l).w(l + 2).d(0).q(start + text.0.len() as u64);
                text = text.wide(s).w(0);
            }
        }
        let mut b = head.zero(32).0;
        b.extend(text.0);
        cx.put(5, (from + n) as u32);
        reply(buf, len as u32, cx.a(6), &b)?;
        Ok(if from + n < all.len() && !single { 0x105 } else { SUCCESS })
    }),
    ("NtCreatePrivateNamespace", |cx| {
        let path = private(cx, 3);
        let a = Attributes::read(cx.a(2));
        let (h, _) = ob::create_with(Object::Directory { path: path.clone() }, Some(path), cx.d(1), ob::NEW, a.descriptor())?;
        cx.put(0, h);
        Ok(SUCCESS)
    }),
    ("NtOpenPrivateNamespace", |cx| {
        cx.put(0, ob::open(&private(cx, 3), cx.d(1), 0, Some("Directory"))?);
        Ok(SUCCESS)
    }),
    // It goes with its last handle.
    ("NtDeletePrivateNamespace", ok),
    ("NtCreateSymbolicLinkObject", |cx| {
        let target = super::ustr(cx.a(3));
        note!("target {target}");
        sync::create(cx, Object::Link { target })
    }),
    ("NtOpenSession", |cx| sync::open(cx, "Session")),
    // Says what becomes of a session, for drivers that watch it; there are none.
    ("NtNotifyChangeSession", |cx| {
        note!("session event {} from state {} to {}", cx.d(3), cx.d(5), cx.d(4));
        Ok(SUCCESS)
    }),
    ("NtOpenSymbolicLinkObject", |cx| sync::open(cx, "SymbolicLink")),
    ("NtQuerySymbolicLinkObject", |cx| {
        let Object::Link { target } = ob::get_for(cx.a(0), rights::state::QUERY)? else { return Err(OBJECT_TYPE_MISMATCH) };
        let w: Vec<u16> = target.encode_utf16().chain([0]).collect();
        let n = w.len() as u16 * 2;
        let s = cx.a(1);
        let (room, p): (u16, u64) = unsafe { (vm::read(s + 2), vm::read(s + 8)) };
        cx.put(2, u32::from(n));
        if room < n - 2 {
            return Err(BUFFER_TOO_SMALL);
        }
        let k = (room / 2).min(n / 2) as usize;
        unsafe { vm::store(p, &w[..k]) };
        put(s, n - 2);
        Ok(SUCCESS)
    }),
    ("NtMakePermanentObject", |cx| {
        let mut t = tables();
        let id = t.find(cx.a(0), rights::NONE)?;
        t.hold(id);
        Ok(SUCCESS)
    }),
    ("NtMakeTemporaryObject", |cx| ob::get_for(cx.a(0), rights::DELETE).map(|_| SUCCESS)),
    ("NtCompareObjects", |cx| {
        let mut t = tables();
        let mut which = |h: u64| match h as i64 {
            -1 => me().id.get().copied().ok_or(INVALID_HANDLE),
            -2 => thread().id.get().copied().ok_or(INVALID_HANDLE),
            _ => t.find(h, rights::NONE),
        };
        // STATUS_NOT_SAME_OBJECT
        if which(cx.a(0))? == which(cx.a(1))? { Ok(SUCCESS) } else { Ok(0xC000_01AC) }
    }),
    ("NtManageHotPatch", unsupported),
    ("NtApphelpCacheControl", |cx| match cx.d(0) {
        0..9 | 10 | 11 => Ok(crate::km::compatibility(cx.d(0), cx.a(1))),
        // What hardware is known for.
        9 => Err(NOT_FOUND),
        _ => Err(INVALID_PARAMETER),
    }),
    ("NtQueryDefaultLocale", |cx| {
        cx.put(1, 0x409u32);
        Ok(SUCCESS)
    }),
    ("NtQueryDefaultUILanguage", |cx| {
        cx.put(0, 0x409u16);
        Ok(SUCCESS)
    }),
    ("NtQueryInstallUILanguage", |cx| {
        cx.put(0, 0x409u16);
        Ok(SUCCESS)
    }),
    // (LANGID, commit): the installation has this one language, committed.
    ("NtFlushInstallUILanguage", |cx| match cx.a(0) as u16 {
        0x409 => Ok(SUCCESS),
        _ => Err(INVALID_PARAMETER),
    }),
    ("NtIsUILanguageComitted", ok),
    // A copy of the registry's settings that NT keeps; without it the loader reads them itself.
    ("NtGetMUIRegistryInfo", |_| Err(NOT_SUPPORTED)),
    // STATUS_DEBUGGER_INACTIVE
    ("NtSystemDebugControl", |_| Err(0xC000_0354)),
    // There is one locale so far.
    ("NtSetDefaultLocale", ok),
    ("NtSetDefaultUILanguage", ok),
    ("NtInitializeNlsFiles", |cx| {
        let (base, size) = boot::map_nls("locale.nls")?;
        cx.put(0, base);
        cx.put(1, 0x409u32);
        cx.put(2, size);
        Ok(SUCCESS)
    }),
    ("NtGetNlsSectionPtr", |cx| {
        let name = match (cx.d(0), cx.d(1)) {
            (11, n) => format!("C_{n}.NLS"),
            (12, 1) => "normnfc.nls".into(),
            (12, 2) => "normnfd.nls".into(),
            (12, 5) => "normnfkc.nls".into(),
            (12, 6) => "normnfkd.nls".into(),
            (12, 13) => "normidna.nls".into(),
            (k, n) => {
                gap!("NtGetNlsSectionPtr {k} {n}");
                return Err(OBJECT_NAME_NOT_FOUND);
            }
        };
        let (base, size) = boot::map_nls(&name)?;
        cx.put(3, base);
        cx.put(4, size);
        Ok(SUCCESS)
    }),
    ("NtSerializeBoot", ok),
    // Hard errors go to the log, not to csrss's message boxes.
    // There is no security log.
    ("NtPrivilegeObjectAuditAlarm", ok),
    ("NtPrivilegedServiceAuditAlarm", ok),
    ("NtOpenObjectAuditAlarm", ok),
    ("NtCloseObjectAuditAlarm", ok),
    ("NtDeleteObjectAuditAlarm", ok),
    ("NtSetDefaultHardErrorPort", ok),
    // csrss would like a message when its worker threads end.
    ("NtRegisterThreadTerminatePort", ok),
    // Whether text of a component and level is wanted: errors and warnings.
    ("NtQueryDebugFilterState", |cx| Ok((crate::log::trace() && cx.d(1) <= 1).into())),
    // The host pages.
    ("NtCreatePagingFile", ok),
    // All memory is in one partition: target, source, class, information, length.
    ("NtManagePartition", |cx| match (cx.d(2), cx.d(4)) {
        (0, 0xF0) => {
            let (all, free) = super::sysinfo::partition();
            let mut i = [0u64; 30];
            // Flags and node, channel and number of nodes; then pages: resident available,
            // committed, limit, peak, total, available, zeroed, free, standby.
            i[1] = 1 << 32;
            i[2..11].copy_from_slice(&[free, all - free, 2 * all, all - free, all, free, free, 0, 0]);
            i[27] = 2 * all;
            put(cx.a(3), i);
            Ok(SUCCESS)
        }
        // Handles to the events for memory that is promised. Flags with the kind of events,
        // attributes and access for the handles; then the handles.
        (5, 0x28) => {
            let [kinds, attributes, access, _]: [u32; 4] = cx.at(3)?;
            if kinds != 1 {
                return Err(INVALID_PARAMETER);
            }
            let mut h = [0u64; 3];
            for (h, name) in h.iter_mut().zip(["LowCommit", "HighCommit", "MaximumCommit"]) {
                *h = ob::open(&format!(r"\KernelObjects\{name}Condition"), access, attributes & (ob::INHERIT | ob::KERNEL), Some("Event"))?;
            }
            put(cx.a(3) + 0x10, h);
            Ok(SUCCESS)
        }
        _ => unsupported(cx),
    }),
    ("NtOpenPartition", |cx| sync::open(cx, "Partition")),
    // There are no kernel-mode drivers; what they would do is done here.
    ("NtLoadDriver", |cx| {
        let key = super::ustr(cx.a(0));
        note!("driver {key}");
        // The devices are this kernel's own; a driver is there once its object is.
        let name = key.rsplit('\\').next().unwrap_or(&key);
        let dir = if super::registry::number(&key, "Type") == Some(2) { "FileSystem" } else { "Driver" };
        let name = format!(r"\{dir}\{name}");
        let mut t = tables();
        if t.lookup(&name).is_some() {
            return Err(IMAGE_ALREADY_LOADED);
        }
        t.found(Object::Opaque("Driver"), &name);
        drop(t);
        Ok(crate::km::run_driver(&key))
    }),
    ("NtSetTimerResolution", |cx| {
        let set = cx.a(1) & 0xFF != 0;
        note!("{} {}", if set { "ask for" } else { "give up" }, cx.d(0));
        let before = tick::ask(if set { cx.d(0).max(1) } else { 0 });
        cx.put(2, kernel().ticker.every());
        // STATUS_TIMER_RESOLUTION_NOT_SET
        if set || before != 0 { Ok(SUCCESS) } else { Err(0xC000_0245) }
    }),
    ("NtQueryTimerResolution", |cx| {
        for (i, every) in [tick::COARSEST, tick::FINEST, kernel().ticker.every()].into_iter().enumerate() {
            cx.put(i, every);
        }
        Ok(SUCCESS)
    }),
];


/// Private namespaces are directories that are found by their boundary, not by a name.
pub const PRIVATE: &str = r"\Private\";
fn private(cx: &Cx, at: usize) -> String {
    let b = cx.a(at);
    // OBJECT_BOUNDARY_DESCRIPTOR: version, number of items, total size.
    let n = unsafe { vm::read::<u32>(b + 8) } as usize;
    let bytes = unsafe { vm::slice(b, n) };
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!("{PRIVATE}{hex}")
}

fn make_directory(cx: &mut Cx) -> Result<Status> {
    let path = Attributes::read(cx.a(2)).full()?.unwrap_or_default();
    sync::create(cx, Object::Directory { path })
}
