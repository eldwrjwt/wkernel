//! Memory of the GPU's that several devices use, also those of other processes: the pictures of
//! Direct3D's shared textures. Nothing is copied.
//!
//! What a guest has of it is a number, which is no secret and gives nothing by itself. The memory
//! belongs to an allocation of dxgkrnl's, which checks who may open that; `km::miniport` hears of it,
//! and only a process that has it open can import the memory. It stays for as long as the allocation
//! or a library has it, whoever made it.
//!
//! How the host passes memory on is known here alone, in `HANDLE`, `export` and `import`. Guests see
//! opaque descriptors of `VK_KHR_external_memory_fd`, whatever it is.
use super::{Ready, VK_ERROR_FEATURE_NOT_PRESENT, owned};
use crate::{lock::Mutex, vm};
use std::{
    collections::BTreeMap,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
};

/// VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_FD_BIT: for the same driver on the same GPU, and for
/// images in whatever form is best for it.
const HANDLE: u32 = 1;
/// VkImportMemoryFdInfoKHR: type, next, kind of handle and descriptor.
const IMPORT: u32 = 1_000_074_000;
const VK_ERROR_TOO_MANY_OBJECTS: i32 = -10;
const VK_ERROR_INVALID_EXTERNAL_HANDLE: i32 = -1_000_072_003;
/// What a process may have that belongs to no allocation yet. It is on the way to one.
const LOOSE: usize = 64;

#[derive(Default)]
pub struct State(Mutex<Shares>);
fn shares() -> crate::lock::Guard<'static, Shares> {
    crate::kernel::kernel().gpu_shares.0.lock()
}

#[derive(Default)]
struct Shares {
    last: i32,
    all: BTreeMap<i32, Share>,
}
struct Share {
    memory: OwnedFd,
    /// The host process that made it, until an allocation has it.
    maker: Option<u32>,
    /// Which host processes have the allocation open, and how often.
    open: Vec<(u32, u32)>,
}
impl Shares {
    fn add(&mut self, memory: OwnedFd, maker: u32) -> Option<i32> {
        if self.all.values().filter(|s| s.maker == Some(maker)).count() >= LOOSE {
            return None;
        }
        // No number comes twice, so that an old one cannot mean something else.
        self.last = self.last.checked_add(1)?;
        self.all.insert(self.last, Share { memory, maker: Some(maker), open: vec![] });
        Some(self.last)
    }
    fn attach(&mut self, n: i32, maker: u32) -> bool {
        self.all.get_mut(&n).is_some_and(|s| s.maker.take_if(|m| *m == maker).is_some())
    }
    fn open(&mut self, n: i32, who: u32) -> bool {
        let Some(s) = self.all.get_mut(&n).filter(|s| s.maker.is_none()) else { return false };
        match s.open.iter_mut().find(|o| o.0 == who) {
            Some(o) => o.1 += 1,
            None => s.open.push((who, 1)),
        }
        true
    }
    fn close(&mut self, n: i32, who: u32) {
        if let Some(s) = self.all.get_mut(&n) {
            s.open.iter_mut().filter(|o| o.0 == who).for_each(|o| o.1 -= 1);
            s.open.retain(|o| o.1 != 0);
        }
    }
    fn for_use(&self, n: i32, who: u32) -> Option<&OwnedFd> {
        let s = self.all.get(&n)?;
        (s.maker == Some(who) || s.open.iter().any(|o| o.0 == who)).then_some(&s.memory)
    }
}

fn me() -> u32 {
    unsafe { libc::getpid() as u32 }
}

/// An allocation takes the memory that the calling process has made.
pub fn attach(n: i32) -> bool {
    shares().attach(n, me())
}
/// The calling process has the allocation open. Says what `close` is to be told.
pub fn open(n: i32) -> Option<u32> {
    shares().open(n, me()).then(me)
}
pub fn close(n: i32, who: u32) {
    shares().close(n, who);
}
/// The allocation is gone.
pub fn free(n: i32) {
    let gone = shares().all.remove(&n);
    drop(gone);
}
/// A host process is gone.
pub fn buried(host: u32) {
    let mut s = shares();
    s.all.retain(|_, s| s.maker != Some(host));
    for s in s.all.values_mut() {
        s.open.retain(|o| o.0 != host);
    }
}

/// vkGetMemoryFdKHR: device, VkMemoryGetFdInfoKHR, and where the number goes.
pub(super) fn export(mut c: Ready) -> i32 {
    let (info, to) = (c.args[1], c.args[2]);
    let kind: u32 = unsafe { vm::read(info + 24) };
    if kind != HANDLE {
        return VK_ERROR_FEATURE_NOT_PRESENT;
    }
    let mut fd = -1i32;
    c.args[2] = &raw mut fd as u64;
    let r = c.call() as i32;
    if r != 0 {
        return r;
    }
    let Some(memory) = owned::keep(fd) else { return VK_ERROR_TOO_MANY_OBJECTS };
    let Some(n) = shares().add(memory, me()) else { return VK_ERROR_TOO_MANY_OBJECTS };
    unsafe { vm::write(to, n) };
    0
}

/// vkAllocateMemory of what `export` has given. The library gets copies of all the structures, so that
/// nobody changes the number after it was looked at. Only structures of known size can be copied.
pub(super) fn import(mut c: Ready) -> i32 {
    /// VkMemoryAllocateFlagsInfo and VkMemoryPriorityAllocateInfoEXT.
    const SMALL: [u32; 2] = [1_000_060_000, 1_000_238_001];
    /// VkMemoryDedicatedAllocateInfo: type, next, image and buffer.
    const DEDICATED: u32 = 1_000_127_001;
    const MOST: usize = 4;
    // VkMemoryAllocateInfo: type, next, size, kind of memory.
    let mut first: [u64; 4] = unsafe { vm::read(c.args[1]) };
    let mut chain = [[0u64; 4]; MOST];
    let (mut at, mut n, mut found) = (first[1], 0, None);
    while at != 0 {
        let kind: u32 = unsafe { vm::read(at) };
        let Some(to) = chain.get_mut(n) else { return VK_ERROR_FEATURE_NOT_PRESENT };
        let size = match kind {
            DEDICATED => 4,
            IMPORT => 3,
            _ if SMALL.contains(&kind) => 3,
            _ => return VK_ERROR_FEATURE_NOT_PRESENT,
        };
        for (i, w) in to[..size].iter_mut().enumerate() {
            *w = unsafe { vm::read(at + 8 * i as u64) };
        }
        // As it was when its size was chosen.
        to[0] = kind.into();
        if kind == IMPORT && found.replace(n).is_some() {
            return VK_ERROR_FEATURE_NOT_PRESENT;
        }
        at = to[1];
        n += 1;
    }
    let Some(from) = found.filter(|f| chain[*f][2] as u32 == HANDLE) else { return VK_ERROR_FEATURE_NOT_PRESENT };
    let fd = {
        let s = shares();
        let Some(memory) = s.for_use((chain[from][2] >> 32) as i32, me()) else { return VK_ERROR_INVALID_EXTERNAL_HANDLE };
        // Not every driver looks whether there is as much as it is told. Not all kinds can say.
        let size = unsafe { libc::lseek(memory.as_raw_fd(), 0, libc::SEEK_END) };
        if size > 0 && first[2] > size as u64 {
            return VK_ERROR_INVALID_EXTERNAL_HANDLE;
        }
        owned::lend(memory.as_raw_fd())
    };
    if fd < 0 {
        return VK_ERROR_TOO_MANY_OBJECTS;
    }
    chain[from][2] = u64::from(HANDLE) | (fd as u64) << 32;
    for i in 0..n {
        chain[i][1] = if i + 1 < n { &raw const chain[i + 1] as u64 } else { 0 };
    }
    first[1] = &raw const chain as u64;
    c.args[1] = &raw const first as u64;
    let r = c.call() as i32;
    if r != 0 {
        // Otherwise it is the library's now.
        drop(unsafe { OwnedFd::from_raw_fd(fd) });
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    fn memory() -> OwnedFd {
        std::fs::File::open("/dev/null").unwrap().into()
    }

    #[test]
    fn only_who_has_it_open_can_use_it() {
        let mut s = Shares::default();
        let n = s.add(memory(), 10).unwrap();
        // Its maker, until an allocation has it, and nobody else can give it one.
        assert!(s.for_use(n, 10).is_some() && s.for_use(n, 11).is_none());
        assert!(!s.open(n, 11) && !s.attach(n, 11) && s.attach(n, 10) && !s.attach(n, 10));
        assert!(s.for_use(n, 10).is_none());
        assert!(s.open(n, 10) && s.open(n, 11) && s.open(n, 11));
        s.close(n, 11);
        assert!(s.for_use(n, 11).is_some() && s.for_use(n, 12).is_none());
        s.close(n, 11);
        assert!(s.for_use(n, 11).is_none() && s.for_use(n, 10).is_some());
        assert!(s.for_use(n + 1, 10).is_none());
    }

    #[test]
    fn a_process_keeps_few_without_an_allocation() {
        let mut s = Shares::default();
        let all: Vec<i32> = (0..LOOSE).map(|_| s.add(memory(), 1).unwrap()).collect();
        assert!(s.add(memory(), 1).is_none() && s.add(memory(), 2).is_some());
        assert!(s.attach(all[0], 1) && s.add(memory(), 1).is_some());
    }
}
