//! What a process is not to do, by its own wish or that of its creator, whatever its token allows:
//! the mitigation policies, and whether it may start others.
//!
//! They hold for system calls. As everything about rights here they are no wall against machine
//! code that calls the host itself.
use super::{
    access::MEDIUM,
    hybrid,
    token::{self, Token},
};
use crate::{
    kernel::{Process, me, thread},
    status::*,
    pe::Pe,
    vm::Vm,
};
use std::sync::atomic::{AtomicU32, Ordering::*};

// Numbers of policies.
pub const NO_NEW_CODE: u32 = 2;
const CHECK_HANDLES: u32 = 3;
const NO_WINDOWS: u32 = 4;
const NO_CHILDREN: u32 = 13;

// Flags of all three: it is in force, or what it would refuse is only written down.
const ON: u32 = 1;
const AUDIT: u32 = 2;
// Of NO_NEW_CODE, which has more: a thread may exempt itself, others with little integrity may
// switch it off, and the audit.
const OPT_OUT: u32 = 2;
const DOWNGRADE: u32 = 4;
const AUDIT_CODE: u32 = 8;
/// The flags of CHECK_HANDLES, which come together: a wrong handle raises an exception, and that stays so.
const RAISE_FOR_GOOD: u32 = 3;
/// Of NO_CHILDREN: but for protected ones.
const UNLESS_SECURE: u32 = 4;
/// Of NO_WINDOWS: no requests to file systems, and the audit of that.
const NO_REQUESTS: u32 = 4 | 8;

const TRANSLATED: &str = "the policy about new code does not hold for translated programs";

/// The flags of those that belong to the process.
#[derive(Default)]
pub struct Policies {
    code: AtomicU32,
    windows: AtomicU32,
    handles: AtomicU32,
}

/// Whether the holder of a token may start processes, as its flags say it.
#[derive(Clone, Copy, Default, PartialEq, Debug)]
pub enum Children {
    #[default]
    Any,
    None,
    Secure,
    Audit,
}

impl Policies {
    /// What a process begins with: what its creator asks for, 64-bit words with four bits for each
    /// policy of which two say whether it is on. Without calls for windows are its children too.
    pub fn of_new_process(words: &[u64], parent: &Process, program: &Pe) -> Policies {
        let wish = |bit: usize| words.get(bit / 64).map_or(0, |w| w >> (bit % 64) & 3);
        let code = match wish(36) {
            1 | 3 if hybrid::will_translate(program) => {
                gap!("{TRANSLATED}");
                0
            }
            1 => ON,
            3 => ON | OPT_OUT,
            _ => 0,
        };
        let down = if wish(64 + 56) == 1 { DOWNGRADE } else { 0 };
        let windows = if wish(28) == 1 || parent.policies.no_windows() { ON } else { 0 };
        let handles = if wish(24) == 1 { RAISE_FOR_GOOD } else { 0 };
        let others: Vec<u64> = words.iter().zip([!(3 << 24 | 3 << 28 | 3 << 36), !(3 << 56), !0]).map(|(w, rest)| w & rest).collect();
        if others.iter().any(|w| *w != 0) {
            gap!("policies for a new process that do not hold: {others:x?}");
        }
        Policies { code: (code | down).into(), windows: windows.into(), handles: handles.into() }
    }
    fn no_windows(&self) -> bool {
        self.windows.load(Acquire) & ON != 0
    }
}

/// What a flag word becomes, if the policy takes it. Nobody gets out of one that is in force.
fn code(now: u32, mut new: u32) -> Result<u32> {
    if new & ON != 0 {
        new &= !AUDIT_CODE;
    }
    if new & !0xF != 0 || new & ON == 0 && new & (OPT_OUT | DOWNGRADE) != 0 {
        return Err(INVALID_PARAMETER);
    }
    let weaker = now & ON != 0 && (new & ON == 0 || new & !now & (OPT_OUT | DOWNGRADE) != 0);
    if weaker || now & AUDIT_CODE != 0 && new & (ON | AUDIT_CODE) == 0 { Err(ACCESS_DENIED) } else { Ok(new) }
}
fn windows(now: u32, mut new: u32) -> Result<u32> {
    if new & !0xF != 0 {
        return Err(INVALID_PARAMETER);
    }
    if new & ON != 0 {
        new &= !AUDIT;
    }
    if now & ON != 0 && new & ON == 0 || now & AUDIT != 0 && new & (ON | AUDIT) == 0 { Err(ACCESS_DENIED) } else { Ok(new) }
}
fn handles(now: u32, new: u32) -> Result<u32> {
    match (now, new) {
        (_, RAISE_FOR_GOOD) => Ok(new),
        (0, 0) => Ok(0),
        (_, 0) => Err(ACCESS_DENIED),
        _ => Err(INVALID_PARAMETER),
    }
}
fn children(now: Children, mut new: u32) -> Result<Children> {
    if new & !7 != 0 || new & ON == 0 && new & UNLESS_SECURE != 0 {
        return Err(INVALID_PARAMETER);
    }
    if new & ON != 0 {
        new &= !AUDIT;
    }
    let on = matches!(now, Children::None | Children::Secure);
    match new {
        0 | AUDIT if on => Err(ACCESS_DENIED),
        0 if now == Children::Audit => Err(ACCESS_DENIED),
        0 => Ok(now),
        AUDIT => Ok(Children::Audit),
        ON => Ok(Children::None),
        _ if now == Children::None => Err(ACCESS_DENIED),
        _ => Ok(Children::Secure),
    }
}

/// Changes a flag word by what it is at that moment, as others may change it meanwhile.
fn change(word: &AtomicU32, to: impl Fn(u32) -> Result<u32>) -> Result<()> {
    let mut now = word.load(Acquire);
    while let Err(other) = word.compare_exchange_weak(now, to(now)?, AcqRel, Acquire) {
        now = other;
    }
    Ok(())
}

/// Sets one, which a process does for itself. Only that about new code can be another's.
pub fn set(p: &Process, policy: u32, flags: u32) -> Result<()> {
    match policy {
        // The translator makes code all the time.
        NO_NEW_CODE if hybrid::translates_in(p) => gap!("{TRANSLATED}"),
        NO_NEW_CODE => {
            let freed = |now| !p.is_me() && now & ON != 0 && may_free(p, now);
            change(&p.policies.code, |now| code(if freed(now) { 0 } else { now }, flags))?;
        }
        NO_WINDOWS => {
            change(&p.policies.windows, |now| {
                let new = windows(now, flags)?;
                let late = new & (ON | AUDIT) != 0 && thread().graphical.load(Acquire) != 0;
                if late { Err(TOO_LATE) } else { Ok(now | new & !NO_REQUESTS) }
            })?;
            if flags & NO_REQUESTS != 0 {
                gap!("the policy about requests to file systems does not hold in {}", p.path);
            }
        }
        CHECK_HANDLES => change(&p.policies.handles, |now| handles(now, flags))?,
        NO_CHILDREN => {
            let token = p.token.lock().clone();
            let mut s = token.state.lock();
            s.children = children(s.children, flags)?;
        }
        _ => gap!("policy {policy} with {flags:#x} does not hold in {}", p.path),
    }
    Ok(())
}

/// Whether the caller may take the policy about new code from another process.
fn may_free(p: &Process, flags: u32) -> bool {
    let sandboxed = |t: &Token| t.package.is_some() || t.state.lock().integrity() < MEDIUM;
    let theirs = p.token.lock().clone();
    flags & DOWNGRADE != 0 && sandboxed(&theirs) && !sandboxed(&token::effective()) || token::effective().has(token::SE_DEBUG)
}

/// The flags of one. Those that do not hold are off, whatever was set.
pub fn get(p: &Process, policy: u32) -> u32 {
    match policy {
        NO_NEW_CODE => p.policies.code.load(Acquire),
        NO_WINDOWS => p.policies.windows.load(Acquire),
        CHECK_HANDLES => p.policies.handles.load(Acquire),
        NO_CHILDREN => match p.token.lock().state.lock().children {
            Children::Any => 0,
            Children::None => ON,
            Children::Secure => ON | UNLESS_SECURE,
            Children::Audit => AUDIT,
        },
        _ => 0,
    }
}

/// Whether the calling process wants an exception for a handle that it does not have.
pub fn checks_handles() -> bool {
    me().policies.handles.load(Acquire) != 0
}

/// The calling thread makes new code all the same, or no more.
pub fn exempt_thread(yes: u32) -> Result<()> {
    match yes {
        0 | 1 => {}
        _ => return Err(INVALID_PARAMETER),
    }
    if yes != 0 && me().policies.code.load(Acquire) & OPT_OUT == 0 {
        return Err(ACCESS_DENIED);
    }
    thread().makes_code.store(yes != 0, Release);
    Ok(())
}
pub fn is_exempt() -> bool {
    thread().makes_code.load(Acquire)
}

fn is_code(protect: u32) -> bool {
    protect & 0xF0 != 0
}
/// Whether the calling thread may not make code in a process that is in no image.
pub fn forbids_code(p: &Process) -> bool {
    p.policies.code.load(Acquire) & ON != 0 && !is_exempt()
}
/// For memory with this protection that is made anew there.
pub fn admit_code(p: &Process, protect: u32) -> Result<()> {
    if is_code(protect) && forbids_code(p) { Err(DYNAMIC_CODE_BLOCKED) } else { Ok(()) }
}
/// For a new protection of pages that are there, if the process `forbids_code`: neither does data
/// become code, nor is code to be written to that stays code.
pub fn admit_protection(vm: &Vm, at: u64, size: u64, protect: u32) -> Result<()> {
    let writes = protect & 0xC0 != 0;
    if is_code(protect) && (writes || !vm.all_pages(at, size, is_code)) { Err(DYNAMIC_CODE_BLOCKED) } else { Ok(()) }
}

/// Whether a thread that has no graphics yet can get them.
pub fn admit_windows() -> Result<()> {
    if me().policies.no_windows() { Err(INVALID_SYSTEM_SERVICE) } else { Ok(()) }
}

/// For the token of a new process whose creator gives this as its policy about others: 1 for none,
/// 2 for an exception from a restriction of the creator's, which nobody gets.
pub fn restrict_children(token: &Token, policy: u32) {
    if policy & 1 != 0 {
        token.state.lock().children = Children::None;
    }
}

/// For a new process with this token.
pub fn admit_child(token: &Token) -> Result<()> {
    match token.state.lock().children {
        // None of ours is protected by more than its token.
        Children::None | Children::Secure => Err(CHILD_PROCESS_BLOCKED),
        Children::Any | Children::Audit => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nobody_gets_out_of_a_policy() {
        assert_eq!(code(0, 0), Ok(0));
        assert_eq!(code(0, 9), Ok(1));
        assert_eq!(code(0, 3), Ok(3));
        assert_eq!(code(0, 2), Err(INVALID_PARAMETER));
        assert_eq!(code(0, 0x10), Err(INVALID_PARAMETER));
        assert_eq!(code(1, 0), Err(ACCESS_DENIED));
        assert_eq!(code(1, 3), Err(ACCESS_DENIED));
        assert_eq!(code(3, 1), Ok(1));
        assert_eq!(code(8, 0), Err(ACCESS_DENIED));
        assert_eq!(code(8, 1), Ok(1));

        assert_eq!(windows(0, 1), Ok(1));
        assert_eq!(windows(0, 0x10), Err(INVALID_PARAMETER));
        assert_eq!(windows(1, 0), Err(ACCESS_DENIED));
        assert_eq!(windows(2, 0), Err(ACCESS_DENIED));
        assert_eq!(windows(2, 1), Ok(1));

        assert_eq!(handles(0, 3), Ok(3));
        assert_eq!(handles(0, 1), Err(INVALID_PARAMETER));
        assert_eq!(handles(3, 7), Err(INVALID_PARAMETER));
        assert_eq!(handles(3, 0), Err(ACCESS_DENIED));

        use Children::{Any, Audit, Secure};
        assert_eq!(children(Any, 1), Ok(Children::None));
        assert_eq!(children(Any, 3), Ok(Children::None));
        assert_eq!(children(Any, 5), Ok(Secure));
        assert_eq!(children(Any, 4), Err(INVALID_PARAMETER));
        assert_eq!(children(Any, 8), Err(INVALID_PARAMETER));
        assert_eq!(children(Children::None, 0), Err(ACCESS_DENIED));
        assert_eq!(children(Children::None, 2), Err(ACCESS_DENIED));
        assert_eq!(children(Children::None, 5), Err(ACCESS_DENIED));
        assert_eq!(children(Secure, 1), Ok(Children::None));
        assert_eq!(children(Audit, 0), Err(ACCESS_DENIED));
        assert_eq!(children(Audit, 1), Ok(Children::None));
    }
}
