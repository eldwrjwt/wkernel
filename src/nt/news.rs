//! Who wants to hear of changes in the network store. Programs do not ask here themselves: they
//! ask the service nsi, and that registers with the kernel for each of them.
use super::token::sid;
use crate::{kernel::me, lock::Mutex, status::*};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::*};

/// The longest list that a service gets. Each program that waits has a few.
const MOST: usize = 0x1_0000;

/// Whether it was said that a wish is not understood.
static STRANGE: AtomicBool = AtomicBool::new(false);

/// One table that one program wants to hear of.
#[derive(Clone, PartialEq, Debug)]
pub struct Wish {
    pub module: u32,
    pub table: u32,
    /// The program.
    pub client: u32,
    /// Whose network it is about: 0 the program's own compartment, -1 all. There is one.
    pub scope: u32,
    /// What kinds of changes, as bits. 1 is seen for the rows of a table.
    pub kinds: u32,
}
impl Wish {
    /// Reads what comes after the module and the table in a request to register. Also gives where
    /// the handle is to be written.
    pub fn read(module: u32, table: u32, b: &[u8]) -> Result<(Wish, u64)> {
        let b: &[u8; 0x48] = b.try_into().map_err(|_| INVALID_PARAMETER)?;
        let word = |at: usize| u32::from_le_bytes(*b[at..].first_chunk().unwrap());
        let long = |at: usize| u64::from_le_bytes(*b[at..].first_chunk().unwrap());
        // nsi.dll itself refuses a routine to call, which only drivers can have.
        if long(0x18) != 0 || long(0x40) == 0 {
            return Err(INVALID_PARAMETER);
        }
        // What was never seen is not understood.
        if long(0x20) != 0 || long(0x28) != 0 {
            gap!("network store: a wish for news of module {module:x} table {table} with {:x?}", &b[0x20..0x38]);
            return Err(NOT_SUPPORTED);
        }
        let w = Wish { module, table, client: word(0x38), scope: word(0x30), kinds: word(0x34) };
        // Services for DHCP and reports have such ones, with 0x20000 for the table. They are kept
        // like the others, but it is not known what they are for, and nothing is ever told of them.
        if (module == 0 || w.kinds != 1) && !STRANGE.swap(true, Relaxed) {
            gap!("network store: nothing is known to tell to {w:x?}");
        }
        Ok((w, long(0x40)))
    }
}

/// What is known of the service that registers.
#[derive(Default)]
struct State {
    /// Its process, 0 if there is none.
    service: u32,
    last: u64,
    wishes: Vec<(u64, Wish)>,
}
#[derive(Default)]
pub struct News {
    state: Mutex<State>,
    /// How many wishes there are, for those who have something to tell.
    count: AtomicU64,
}

impl News {
    /// Keeps a wish and gives the handle that stands for it.
    pub fn add(&self, service: u32, w: Wish) -> Result<u64> {
        let mut s = self.state.lock();
        if s.service != service {
            // One that came after another has none of its wishes.
            s.wishes.clear();
            s.service = service;
        }
        if s.wishes.len() >= MOST {
            return Err(INSUFFICIENT_RESOURCES);
        }
        s.last += 1;
        let handle = s.last;
        s.wishes.push((handle, w));
        self.count.store(s.wishes.len() as u64, Release);
        Ok(handle)
    }
    pub fn remove(&self, service: u32, module: u32, table: u32, handle: u64) -> Result<()> {
        let mut s = self.state.lock();
        let own = s.service == service;
        let like = |w: &(u64, Wish)| own && w.0 == handle && (w.1.module, w.1.table) == (module, table);
        let i = s.wishes.iter().position(like).ok_or(NOT_FOUND)?;
        s.wishes.swap_remove(i);
        self.count.store(s.wishes.len() as u64, Release);
        Ok(())
    }
    /// A process has ended.
    pub fn forget(&self, pid: u32) {
        if self.count.load(Acquire) == 0 {
            return;
        }
        let mut s = self.state.lock();
        if s.service == pid {
            note!("the service nsi is gone, and with it {} wishes for news", s.wishes.len());
            s.service = 0;
            s.wishes.clear();
            self.count.store(0, Release);
        }
    }
}

/// Only the service may register: it is told what others do with the network, for all of them. It
/// does so in the name of the program that asks, so its thread does not show who it is.
pub fn may_register() -> Result<()> {
    const ENABLED: u32 = 4;
    let nsi = sid(5, &[80, 2310782386, 4237065203, 3688974353, 390202159, 3511571085]);
    let is = me().token.lock().state.lock().groups.iter().any(|(s, a)| a & ENABLED != 0 && *s == nsi);
    if is { Ok(()) } else { Err(ACCESS_DENIED) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wish(table: u32, client: u32) -> Wish {
        Wish { module: 0xEB00_4A00, table, client, scope: 0, kinds: 1 }
    }

    #[test]
    fn wishes_are_kept_until_they_are_taken_back() {
        let n = News::default();
        assert_eq!(n.remove(8, 0xEB00_4A00, 7, 0), Err(NOT_FOUND));
        let (a, b) = (n.add(8, wish(7, 100)).unwrap(), n.add(8, wish(7, 100)).unwrap());
        assert!(a != 0 && a != b);
        // Neither another process nor for another table.
        assert_eq!(n.remove(12, 0xEB00_4A00, 7, a), Err(NOT_FOUND));
        assert_eq!(n.remove(8, 0xEB00_4A00, 10, a), Err(NOT_FOUND));
        assert_eq!(n.remove(8, 0xEB00_4A00, 7, a), Ok(()));
        assert_eq!(n.remove(8, 0xEB00_4A00, 7, a), Err(NOT_FOUND));
        assert_eq!(n.count.load(Relaxed), 1);
    }
    #[test]
    fn a_service_that_starts_again_has_none() {
        let n = News::default();
        let old = n.add(8, wish(7, 100)).unwrap();
        n.forget(12);
        assert_eq!(n.count.load(Relaxed), 1);
        n.forget(8);
        assert_eq!(n.count.load(Relaxed), 0);
        let new = n.add(16, wish(7, 100)).unwrap();
        assert_ne!(old, new);
        assert_eq!(n.remove(16, 0xEB00_4A00, 7, old), Err(NOT_FOUND));
        // The end of the old one may be noticed after the new one has begun.
        n.add(20, wish(1, 100)).unwrap();
        n.forget(16);
        assert_eq!(n.count.load(Relaxed), 1);
    }
    #[test]
    fn requests() {
        let mut b = [0u8; 0x48];
        b[0x34] = 1;
        b[0x38..0x3A].copy_from_slice(&[0xD4, 3]);
        assert_eq!(Wish::read(1, 7, &b), Err(INVALID_PARAMETER));
        b[0x40] = 0x10;
        assert_eq!(Wish::read(1, 7, &b), Ok((Wish { module: 1, table: 7, client: 0x3D4, scope: 0, kinds: 1 }, 0x10)));
        assert_eq!(Wish::read(1, 7, &b[..0x40]), Err(INVALID_PARAMETER));
        b[0x18] = 1;
        assert_eq!(Wish::read(1, 7, &b), Err(INVALID_PARAMETER));
        b[0x18] = 0;
        b[0x20] = 1;
        assert_eq!(Wish::read(1, 7, &b), Err(NOT_SUPPORTED));
    }
}
