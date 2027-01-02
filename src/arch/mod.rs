//! Everything that differs between CPU architectures. The guest always has the host's
//! architecture; x86-on-ARM is the guest's own user-mode business (Prism).
//!
//! An architecture provides `Frame` (the trapped registers), the NT `CONTEXT` layout, the
//! shape of an ntdll system call stub, the entry that rewritten stubs jump to, and how a
//! thread finds its TEB.

#[cfg(target_arch = "x86_64")]
mod x86_64;
#[cfg(target_arch = "x86_64")]
pub use x86_64::*;

#[cfg(target_arch = "aarch64")]
mod aarch64;
#[cfg(target_arch = "aarch64")]
pub use aarch64::*;

/// What a new thread starts with, before it is turned into registers.
#[derive(Clone, Copy)]
pub struct Start {
    pub pc: u64,
    pub sp: u64,
    pub args: [u64; 2],
    pub teb: u64,
}

/// Takes over what a CONTEXT has, by its flags.
pub fn merge_context(to: &mut [u8], from: &[u8]) {
    let flags = |c: &[u8]| u32::from_le_bytes(*c[CONTEXT_FLAGS..].first_chunk().unwrap());
    let both = flags(to) | flags(from);
    for (_, r) in CONTEXT_PARTS.iter().filter(|p| flags(from) & p.0 != 0) {
        to[r.clone()].copy_from_slice(&from[r.clone()]);
    }
    to[CONTEXT_FLAGS..CONTEXT_FLAGS + 4].copy_from_slice(&both.to_le_bytes());
}

/// What code asks of the kernel with a trap instruction instead of a system call.
pub enum Trap {
    /// The process has found itself corrupted; the code says how.
    FailFast(u64),
    Assert,
    /// Text for a debugger: address and length.
    Print(u64, u64),
    Debug,
    /// A breakpoint, reported at this address.
    Break(u64),
    /// An atomic change of so many bytes that the processor has no instruction for.
    #[cfg(target_arch = "aarch64")]
    Change(u32),
    /// Any other exception.
    Raise(u32),
}

/// A piece of a function's code, as offsets in its image, and where the function starts.
#[derive(Debug, PartialEq)]
pub struct Part {
    pub start: u32,
    pub end: u32,
    pub function: u32,
}

/// An instruction that does nothing but read memory into a register.
#[derive(Debug, PartialEq)]
pub struct Load {
    to: usize,
    /// How many bytes it reads, and how many of the register it writes.
    size: u32,
    width: u32,
    signed: bool,
    /// Of the instruction.
    len: u64,
}

impl Load {
    /// What `old` in the register becomes when memory has `v`.
    fn result(&self, v: u64, old: u64) -> u64 {
        let low = |v: u64, bytes: u32| v & (u64::MAX >> (64 - 8 * bytes));
        let v = low(v, self.size);
        let sign = self.signed && v >> (8 * self.size - 1) != 0;
        let v = low(if sign { v | !low(u64::MAX, self.size) } else { v }, self.width);
        // What writes half a register clears the rest; what writes less keeps it.
        if self.width < 4 { old & !low(u64::MAX, self.width) | v } else { v }
    }
}

/// What the next instruction does, for following a thread.
pub enum Step {
    Call,
    /// To an address from a register or memory.
    Jump,
    Return,
    Other,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    thread_local! {
        static MAIN: Cell<u64> = const { Cell::new(0) };
        static OTHER: Cell<u64> = const { Cell::new(0) };
        static TURNS: Cell<u32> = const { Cell::new(0) };
    }

    /// Memory for code.
    fn place(code: &[u8]) -> u64 {
        unsafe {
            let prot = libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC;
            let m = libc::mmap(std::ptr::null_mut(), 4096, prot, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0);
            assert_ne!(m, libc::MAP_FAILED);
            std::ptr::copy_nonoverlapping(code.as_ptr(), m.cast(), code.len());
            flush_code(m as u64, code.len() as u64);
            m as u64
        }
    }

    #[test]
    fn coroutines_take_turns() {
        extern "C" fn other() -> ! {
            loop {
                TURNS.set(TURNS.get() + 1);
                unsafe { switch(OTHER.with(Cell::as_ptr), MAIN.get()) }
            }
        }
        let mut stack = vec![0u128; 1 << 12];
        OTHER.set(coroutine(stack.as_mut_ptr_range().end as usize, other));
        let kept: [f64; 4] = std::array::from_fn(|i| std::hint::black_box(i as f64 + 0.5));
        for n in 1..=3 {
            unsafe { switch(MAIN.with(Cell::as_ptr), OTHER.get()) }
            assert_eq!(TURNS.get(), n);
        }
        assert_eq!(kept.iter().sum::<f64>(), 8.0);
    }

    extern "efiapi" fn twenty(
        a: u64, b: u64, c: u64, d: u64, e: u64, f: u64, g: u64, h: u64, i: u64, j: u64, k: u64, l: u64, m: u64, n: u64,
        o: u64, p: u64, q: u64, r: u64, s: u64, t: u64,
    ) -> u64 {
        [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p, q, r, s, t].iter().fold(0, |v, x| v.wrapping_mul(31) + x)
    }
    #[test]
    fn all_arguments_arrive() {
        let a: [u64; 20] = std::array::from_fn(|i| i as u64 + 1);
        let all = a.iter().fold(0u64, |v, x| v.wrapping_mul(31) + x);
        assert_eq!(unsafe { call(twenty as *const () as u64, a) }, all);
    }
    #[test]
    fn exports_pass_arguments_on() {
        extern "efiapi" fn ten(a: u64, b: u64, c: u64, d: u64, e: u64, f: u64, g: u64, h: u64, i: u64, j: u64) -> u64 {
            [a, b, c, d, e, f, g, h, i, j].iter().fold(0, |v, x| 10 * v + x)
        }
        let f = ten as *const () as u64;
        let f = export_stub(f).map_or(f, |c| place(&c));
        assert_eq!(unsafe { call(f, [1, 2, 3, 4, 5, 6, 7, 8, 9, 1]) }, 1234567891);
    }

    #[test]
    fn a_context_takes_over_what_another_has() {
        let (mut to, mut from) = (vec![1u8; CONTEXT_SIZE], vec![2u8; CONTEXT_SIZE]);
        to[CONTEXT_FLAGS..CONTEXT_FLAGS + 4].copy_from_slice(&0x10_0003u32.to_le_bytes());
        from[CONTEXT_FLAGS..CONTEXT_FLAGS + 4].copy_from_slice(&0x10_0001u32.to_le_bytes());
        merge_context(&mut to, &from);
        let control: Vec<_> = CONTEXT_PARTS.iter().filter(|p| p.0 == 1).map(|p| p.1.clone()).collect();
        let flags = CONTEXT_FLAGS..CONTEXT_FLAGS + 4;
        for (i, b) in to.iter().enumerate().filter(|(i, _)| !flags.contains(i)) {
            assert_eq!(*b == 2, control.iter().any(|r| r.contains(&i)), "{i:#x}");
        }
        assert_eq!(to[flags], 0x10_0003u32.to_le_bytes());
    }

    #[test]
    fn jumps_arrive() {
        let f = place(&jump(twenty as *const () as u64));
        assert_eq!(unsafe { call(f, [0; 20]) }, 0);
        // From one stub to another.
        let code = redirect(f + 64, f);
        unsafe { std::ptr::copy_nonoverlapping(code.as_ptr(), (f + 64) as *mut u8, code.len()) };
        flush_code(f + 64, code.len() as u64);
        assert_eq!(unsafe { call(f + 64, [0; 20]) }, 0);
    }

    #[test]
    fn a_stub_gets_its_callers_registers() {
        extern "C" fn look(c: &mut Context) -> u64 {
            let here = 0u8;
            assert!(c.sp() > &raw const here as u64);
            assert!(follows_call(c.pc()));
            u64::from(c.number()) + c.args().iter().sum::<u64>() + c.arg4()
        }
        let f = place(&numbered_stub(0x12345, look));
        assert_eq!(unsafe { call(f, [1, 20, 300, 4000, 50000]) }, 0x12345 + 54321);
    }

    #[test]
    fn a_context_is_gone_back_to() {
        extern "C" fn leap(c: &mut Context) -> u64 {
            let mut c = c.clone();
            c.set_ret(c.args()[0] + 1);
            unsafe { restore(&c) }
        }
        let f = place(&capture_stub(leap));
        let kept: [f64; 4] = std::array::from_fn(|i| std::hint::black_box(i as f64 + 0.5));
        assert_eq!(unsafe { call(f, [7]) }, 8);
        assert_eq!(kept.iter().sum::<f64>(), 8.0);
    }

    #[test]
    fn a_fault_goes_on_elsewhere() {
        extern "C" fn handler(_: i32, _: *mut libc::siginfo_t, uc: *mut libc::c_void) {
            unsafe { Frame::new(uc) }.divert(after, &[7, 8]);
        }
        extern "C" fn after(c: &mut Context, record: u64) -> ! {
            let r = unsafe { *(record as *const [u64; 2]) };
            assert_eq!(c.pc() & 0xFFF, PAST_BREAKPOINT);
            // As if the function had returned.
            c.pop_leaf();
            c.set_ret(r[0] * 10 + r[1]);
            unsafe { restore(c) }
        }
        // As in the kernel, the handler has a stack of its own: what it puts below the thread's would
        // otherwise overwrite itself, where the host keeps few registers for a signal.
        let mut own = vec![0u128; 1 << 12];
        let mut before: libc::stack_t = unsafe { std::mem::zeroed() };
        unsafe {
            let stack = libc::stack_t { ss_sp: own.as_mut_ptr().cast(), ss_flags: 0, ss_size: size_of_val(&own[..]) };
            assert_eq!(libc::sigaltstack(&stack, &mut before), 0);
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK | libc::SA_NODEFER;
            sa.sa_sigaction = handler as *const () as usize;
            assert_eq!(libc::sigaction(libc::SIGTRAP, &sa, std::ptr::null_mut()), 0);
        }
        let f = place(&BREAKPOINT.to_le_bytes());
        assert_eq!(unsafe { call(f, [0]) }, 78);
        assert_eq!(unsafe { libc::sigaltstack(&before, std::ptr::null_mut()) }, 0);
    }
}
