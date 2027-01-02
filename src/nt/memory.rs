use super::{
    Blob, Cx, Handler, policy, reply,
    rights::{NONE, process as right},
};
use crate::{
    arch,
    kernel::{self, Process},
    status::*,
    vm::{self, *},
};

pub const TABLE: &[(&str, Handler)] = &[
    ("NtAllocateVirtualMemory", |cx| {
        let bits = cx.a(2);
        let limit = match bits {
            0 => u64::MAX,
            1..=63 => u64::MAX >> (bits + 32).min(63),
            mask => mask,
        };
        allocate(cx.a(0), cx.a(1), cx.a(3), cx.d(4), cx.d(5), limit, 0, false)
    }),
    ("NtAllocateVirtualMemoryEx", |cx| {
        let (limit, align, machine) = requirements(cx.a(5), cx.d(6));
        if machine.is_some() {
            return Err(INVALID_PARAMETER);
        }
        allocate(cx.a(0), cx.a(1), cx.a(2), cx.d(3), cx.d(4), limit, align, is_for_native_code(cx.a(5), cx.d(6)))
    }),
    ("NtFreeVirtualMemory", |cx| {
        let (addr, size): (u64, u64) = (cx.at(1)?, cx.at(2)?);
        let start = addr & !(PAGE - 1);
        let len = if size == 0 { 0 } else { align_up(addr + size, PAGE) - start };
        let how = cx.d(3);
        let kind = how & 0xC000;
        let (b, s) = in_process(cx.a(0), move |vm| match kind {
            0x4000 => vm.decommit(start, len),
            0x8000 if how & MEM_COALESCE_PLACEHOLDERS != 0 => vm.join(start, len),
            0x8000 if how & MEM_PRESERVE_PLACEHOLDER != 0 => vm.empty(start, len),
            0x8000 => vm.release(start, len),
            _ => Err(INVALID_PARAMETER),
        })?;
        cx.put(1, b);
        cx.put(2, s);
        Ok(SUCCESS)
    }),
    ("NtProtectVirtualMemory", |cx| {
        let (addr, size): (u64, u64) = (cx.at(1)?, cx.at(2)?);
        let start = addr & !(PAGE - 1);
        let len = align_up(addr + size, PAGE) - start;
        let new = cx.d(3);
        let strict = policy::forbids_code(&*super::process::target(cx.a(0), right::VM_OPERATION)?);
        let old = in_process(cx.a(0), move |vm| {
            if strict {
                policy::admit_protection(vm, start, len, new)?;
            }
            vm.protect(start, len, new)
        })?;
        cx.put(1, start);
        cx.put(2, len);
        cx.put(4, old);
        Ok(SUCCESS)
    }),
    // Flags, a range, where to put addresses of pages, how many fit and are, and their size.
    ("NtGetWriteWatch", |cx| {
        const RESET: u32 = 1;
        let (flags, addr, size, out) = (cx.d(1), cx.a(2), cx.a(3), cx.a(4));
        let most: u64 = cx.at(5)?;
        if flags & !RESET != 0 || most == 0 {
            return Err(INVALID_PARAMETER);
        }
        let found = in_process(cx.a(0), move |vm| vm.written(addr, size, most as usize, flags & RESET != 0))?;
        unsafe { vm::store(out, &found) };
        cx.put(5, found.len() as u64);
        cx.put(6, PAGE as u32);
        Ok(SUCCESS)
    }),
    ("NtResetWriteWatch", |cx| {
        let (addr, size) = (cx.a(1), cx.a(2));
        in_process(cx.a(0), move |vm| vm.written(addr, size, usize::MAX, true))?;
        Ok(SUCCESS)
    }),
    ("NtQueryVirtualMemory", query),
    ("NtAreMappedFilesTheSame", |cx| {
        let p = crate::kernel::me();
        let vm = p.vm.lock();
        let file = |at| vm.region(at).ok_or(INVALID_ADDRESS)?.1.file.clone().ok_or(CONFLICTING_ADDRESSES);
        Ok(if file(cx.a(0))?.eq_ignore_ascii_case(&file(cx.a(1))?) { SUCCESS } else { NOT_SAME_DEVICE })
    }),
    ("NtSetInformationVirtualMemory", nothing),
    ("NtFlushInstructionCache", |cx| {
        let (p, at, len) = (super::process::target(cx.a(0), NONE)?, cx.a(1), cx.a(2));
        if !arch::CODE_IS_SEPARATE {
            return Ok(SUCCESS);
        }
        // The translator says while it writes its own code that it does.
        let noticed = !super::hybrid::MAY_WRITE_CODE.get();
        p.run(move || {
            let all = if at == 0 { kernel::vm().code() } else { vec![(at, len)] };
            crate::guard::guarded(|| all.iter().for_each(|c| arch::flush_code(c.0, c.1)))?;
            crate::lock::fence_threads(true);
            if noticed {
                all.iter().for_each(|c| kernel::vm().close_open_code(c.0, c.1));
            }
            Ok(SUCCESS)
        })?
    }),
    ("NtLockVirtualMemory", nothing),
    ("NtUnlockVirtualMemory", nothing),
    ("NtFlushVirtualMemory", nothing),
    ("NtFlushProcessWriteBuffers", |_| {
        crate::lock::fence_threads(false);
        Ok(SUCCESS)
    }),
    ("NtReadVirtualMemory", |cx| {
        copy(cx.a(0), cx.a(1), cx.a(2), cx.a(3), cx.a(4), false)
    }),
    ("NtWriteVirtualMemory", |cx| {
        copy(cx.a(0), cx.a(1), cx.a(2), cx.a(3), cx.a(4), true)
    }),
];

/// What would change nothing here, but takes the right to do it.
fn nothing(cx: &mut Cx) -> Result<Status> {
    super::process::target(cx.a(0), right::VM_OPERATION)?;
    Ok(SUCCESS)
}

/// The highest address, the alignment and the kind of processor that extended parameters ask for.
pub fn requirements(list: u64, n: u32) -> (u64, u64, Option<u64>) {
    let (mut limit, mut align, mut machine) = (u64::MAX, 0, None);
    for p in (0..u64::from(n)).map(|i| list + 16 * i) {
        let (kind, v): (u64, u64) = unsafe { (vm::read(p), vm::read(p + 8)) };
        match kind & 0xFF {
            1 => unsafe {
                let [_, high, a] = vm::read::<[u64; 3]>(v);
                if high != 0 {
                    limit = high;
                }
                align = a;
            },
            // NUMA node and attribute flags do not change what is allocated.
            2 | 5 => {}
            6 => machine = Some(v),
            k => gap!("extended memory parameter {k}"),
        }
    }
    (limit, align, machine)
}

/// Whether a translated program wants to put code for the processor there.
fn is_for_native_code(list: u64, n: u32) -> bool {
    const ATTRIBUTES: u64 = 5;
    const EC_CODE: u64 = 0x40;
    (0..u64::from(n)).map(|i| unsafe { vm::read::<[u64; 2]>(list + 16 * i) }).any(|[k, v]| k & 0xFF == ATTRIBUTES && v & EC_CODE != 0)
}

/// Runs a change of an address space in the process that has it.
pub fn in_process<R: Send + 'static>(
    h: u64,
    f: impl FnOnce(&mut Vm) -> Result<R> + Send + 'static,
) -> Result<R> {
    if h as i64 == -1 {
        return f(&mut kernel::vm());
    }
    super::process::target(h, right::VM_OPERATION)?.run(move || f(&mut kernel::vm()))?
}

fn copy(h: u64, there: u64, here: u64, len: u64, done: u64, write: bool) -> Result<Status> {
    let p = super::process::target(h, if write { right::VM_WRITE } else { right::VM_READ })?;
    let n = transfer(&p, there, here, len, write);
    super::put(done, n);
    if n == len { Ok(SUCCESS) } else { Err(PARTIAL_COPY) }
}
/// Copies from `here` into another process, or the other way. Returns how much it was.
pub fn transfer(p: &Process, there: u64, here: u64, len: u64, write: bool) -> u64 {
    let l = libc::iovec { iov_base: here as *mut _, iov_len: len as usize };
    let r = libc::iovec { iov_base: there as *mut _, iov_len: len as usize };
    if write {
        return p.write(&[l], &[r]) as u64;
    }
    let mut own = Landing::new(here, len as usize);
    let l = libc::iovec { iov_base: own.at() as *mut _, ..l };
    let pid = p.host.load(std::sync::atomic::Ordering::Acquire) as i32;
    let n = unsafe { libc::process_vm_readv(pid, &l, 1, &r, 1, 0) }.max(0);
    own.land(n as usize);
    n as u64
}
pub const PARTIAL_COPY: Status = 0x8000_000D;

/// Where the host is to write something for the guest: right where the guest wants it, except
/// that it must not where writes are watched.
pub struct Landing {
    to: u64,
    own: Option<Vec<u8>>,
}
impl Landing {
    pub fn new(to: u64, len: usize) -> Landing {
        let watched = len != 0 && kernel::in_guest() && kernel::me().is_watched(to);
        Landing { to, own: watched.then(|| vec![0; len]) }
    }
    pub fn at(&mut self) -> u64 {
        self.own.as_mut().map_or(self.to, |o| o.as_mut_ptr() as u64)
    }
    /// The first `n` bytes have come.
    pub fn land(&self, n: usize) {
        if let Some(o) = &self.own {
            unsafe { vm::store(self.to, &o[..n]) };
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn allocate(h: u64, pbase: u64, psize: u64, kind: u32, prot: u32, limit: u64, align: u64, native: bool) -> Result<Status> {
    let (addr, size): (u64, u64) = unsafe { (vm::read(pbase), vm::read(psize)) };
    note!("wants {addr:#x}+{size:#x} up to {limit:#x} by {align:#x}");
    if size == 0 {
        return Err(INVALID_PARAMETER);
    }
    if kind & 0x8_0000 != 0 {
        // MEM_RESET: the content may be thrown away, or not.
        return Ok(SUCCESS);
    }
    let p = super::process::target(h, right::VM_OPERATION)?;
    let new = kind & MEM_RESERVE != 0 || addr == 0;
    if new {
        policy::admit_code(&p, prot)?;
    }
    let strict = !new && policy::forbids_code(&p);
    let (start, len) = in_process(h, move |vm| {
        let (start, len) = if kind & MEM_RESERVE != 0 && kind & MEM_REPLACE_PLACEHOLDER != 0 {
            vm.replace(addr, align_up(size, PAGE), prot, MEM_PRIVATE)?;
            (addr, align_up(size, PAGE))
        } else if kind & MEM_RESERVE != 0 || addr == 0 {
            let high = if addr == 0 && kind & MEM_TOP_DOWN != 0 { vm.highest_free(size, limit, align)? } else { addr };
            // The host may have something at the highest free place.
            let b = match vm.reserve(high, size, prot, MEM_PRIVATE, limit, align) {
                Err(_) if high != addr => vm.reserve(addr, size, prot, MEM_PRIVATE, limit, align)?,
                r => r?,
            };
            if kind & MEM_WRITE_WATCH != 0 {
                vm.watch(b);
                kernel::me().watches.store(true, std::sync::atomic::Ordering::Release);
            }
            if kind & MEM_RESERVE_PLACEHOLDER != 0 {
                vm.hold_place(b);
            }
            let at = if addr == 0 { b } else { addr & !(GRAIN - 1) };
            (at, align_up(if addr == 0 { size } else { addr + size - at }, PAGE))
        } else {
            let s = addr & !(PAGE - 1);
            let len = align_up(addr + size, PAGE) - s;
            if strict {
                policy::admit_protection(vm, s, len, prot)?;
            }
            (s, len)
        };
        if kind & MEM_COMMIT != 0 {
            vm.commit(start, len, prot).inspect_err(|_| {
                if kind & MEM_RESERVE != 0 && kind & MEM_REPLACE_PLACEHOLDER != 0 {
                    let _ = vm.empty(start, len);
                } else if new {
                    let _ = vm.release(start, 0);
                }
            })?;
        }
        if native {
            vm.set_native(start, len, true);
        }
        Ok((start, len))
    })?;
    note!("{start:#x}+{len:#x} type {kind:#x} protect {prot:#x}");
    super::put(pbase, start);
    super::put(psize, len);
    Ok(SUCCESS)
}

fn query(cx: &mut Cx) -> Result<Status> {
    // The books are in shared memory: no need to go to the other process.
    let p = super::process::target(cx.a(0), right::QUERY_LIMITED)?;
    let (addr, class, buf, len) = (cx.a(1), cx.d(2), cx.a(3), cx.d(4));
    if class == 10 && cx.a(0) == u64::MAX {
        // So the translator asks before it reads code: what was written there until now is in what
        // it makes of it, and from here on it has to hear of writes again.
        kernel::vm().close_open_code(addr, 1);
    }
    // What is written to may be watched, which needs the lock on one's own books: that on any
    // others is given back first.
    if class == 4 {
        // Working set: whatever is committed counts as present.
        for i in 0..u64::from(len / 16) {
            let entry = buf + 16 * i;
            let at = unsafe { vm::read(entry) };
            let there = p.vm.lock().query(at).is_ok_and(|i| i.state == MEM_COMMIT);
            super::put(entry + 8, u64::from(there));
        }
        return Ok(SUCCESS);
    }
    if class == 6 {
        // MemoryImageInformation. A signature takes its time, so nobody waits for the books meanwhile.
        let (base, size, image) = {
            let vm = p.vm.lock();
            let (b, r) = vm.region(addr).ok_or(INVALID_PARAMETER)?;
            if r.kind == MEM_IMAGE { (b, r.size, r.held::<super::section::Image>()) } else { (0, 0, None) }
        };
        let level = image.map_or(0, |i| i.level());
        let data = Blob::default().q(base).q(size).d(u32::from(level) << 2).d(0);
        if cx.a(5) != 0 {
            cx.put(5, data.0.len() as u64);
        }
        return reply(buf, len, 0, &data.0);
    }
    let data = {
        let vm = p.vm.lock();
        match class {
            // With 8 for what the caller needs more rights, and 10 is for who does not want to wait
            // until the end of a large region is found. That is the same.
            0 | 8 | 10 => {
                let i = vm.query(addr)?;
                let b = Blob::default().q(i.base).q(i.alloc_base).d(i.alloc_protect).d(0);
                b.q(i.size).d(i.state).d(i.protect).d(i.kind).d(0)
            }
            // With 7 from who knows all of it.
            3 | 7 => {
                let i = vm.query(addr)?;
                let r = vm.region(addr).ok_or(INVALID_ADDRESS)?.1;
                let kind = match i.kind {
                    MEM_IMAGE => 4,
                    MEM_MAPPED if r.file.is_some() => 2,
                    // Backed by the paging file.
                    MEM_MAPPED => 8,
                    _ => 1,
                };
                let mut b = Blob::default().q(i.alloc_base).d(i.alloc_protect).d(kind);
                b = b.q(r.size).q(r.size).q(0).q(0);
                // Older callers know less of it.
                if len >= 0x18 {
                    b.0.truncate(len as usize);
                }
                b
            }
            2 => {
                let path = vm.region(addr).and_then(|r| r.1.file.clone()).ok_or(0xC000_0141u32)?;
                let path = path.replacen(r"\??\C:", r"\Device\HarddiskVolume1", 1);
                let n = path.encode_utf16().count() as u16 * 2;
                Blob::default().w(n).w(n + 2).d(0).q(buf + 16).wide(&path).w(0)
            }
            // No image extension.
            14 => {
                let kind: u32 = unsafe { vm::read(buf) };
                Blob::default().d(kind).d(0).q(0).q(0)
            }
            c => {
                gap!("NtQueryVirtualMemory class {c}");
                return Err(INVALID_INFO_CLASS);
            }
        }
    };
    if cx.a(5) != 0 {
        cx.put(5, data.0.len() as u64);
    }
    reply(buf, len, 0, &data.0)
}
