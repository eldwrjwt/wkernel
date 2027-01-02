//! How drivers of Windows run in the kernel: code for the Microsoft calling convention that
//! calls ours, finds handlers for its exceptions in unwind tables, and lets guest code run in
//! the middle of a system call.
use super::super::Part;
use super::{
    CONTEXT_SIZE, CTX_FLAGS, CTX_FLTSAVE, Frame, REGS,
    entry::{Entry, set_stack, stack},
};
use crate::vm;
use libc::*;
use std::{arch::global_asm, collections::HashMap, mem::offset_of};

/// A CONTEXT record.
#[repr(C, align(16))]
#[derive(Clone)]
pub struct Context(pub [u8; CONTEXT_SIZE]);

/// What to put in place of code to have it trap.
pub const BREAKPOINT: Code = 0xCC;
pub type Code = u8;
/// Fields of a thread and a process that drivers and the Windows kernel look for themselves.
pub const THREAD_PROCESS: u64 = 0xB8;
pub const THREAD_MODE: u64 = 0x232;
pub const PROCESS_PEB: u64 = 0x2E0;
/// How far the pc is behind a breakpoint that was reached.
pub const PAST_BREAKPOINT: u64 = 1;
/// Code has addresses as they are, so there is nothing to do but what is done for all processors.
pub fn lower_immediates(_: &mut [u8], _: impl Fn(usize) -> bool) {}
/// Whether a thread can be made to trap after each instruction.
pub const CAN_STEP: bool = true;
/// The size of the instruction for `Trap::Assert`.
pub const ASSERT_SIZE: u64 = 2;
/// The functions of the Windows kernel through which it calls by address want the address in
/// the upper half.
pub const GUARDED: bool = true;

/// What a filter needs beside the frame of its function: nothing.
pub struct Registers;

impl Context {
    pub fn zero() -> Self {
        Context([0; CONTEXT_SIZE])
    }
    pub(super) fn get(&self, at: usize) -> u64 {
        u64::from_le_bytes(self.0[at..at + 8].try_into().unwrap())
    }
    pub(super) fn set(&mut self, at: usize, v: u64) {
        self.0[at..at + 8].copy_from_slice(&v.to_le_bytes())
    }
    pub fn dump(&self) -> String {
        let names = "rax rcx rdx rbx rsp rbp rsi rdi r8 r9 r10 r11 r12 r13 r14 r15";
        names.split(' ').enumerate().map(|(i, n)| format!("{n}={:x} ", self.get(0x78 + 8 * i))).collect()
    }
    pub fn pc(&self) -> u64 {
        self.get(0xF8)
    }
    pub fn set_pc(&mut self, v: u64) {
        self.set(0xF8, v)
    }
    pub fn sp(&self) -> u64 {
        self.get(0x98)
    }
    pub fn set_ret(&mut self, v: u64) {
        self.set(0x78, v)
    }
    /// Leaves a function that has no unwind data: it has neither moved the stack pointer nor
    /// changed registers that belong to its caller. False if it has no caller.
    pub fn pop_leaf(&mut self) -> bool {
        let sp = self.sp();
        self.set_pc(unsafe { (sp as *const u64).read() });
        self.set(0x98, sp + 8);
        true
    }
    /// Calls do not end a function, so the pc after one is as good as any.
    pub fn is_unwound(&self) -> bool {
        false
    }
    pub fn set_unwound(&mut self) {}
    pub fn registers(&self) -> Registers {
        Registers
    }
}

global_asm!(
    r#"
    .text
    .globl wk_zw, wk_capture, wk_restore, wk_callout, wk_callout_return, wk_slow, wk_switch
    .hidden wk_zw, wk_capture, wk_restore, wk_callout, wk_callout_return, wk_slow, wk_switch

    // A system call made by a driver: eax is the number, the arguments are those of a
    // function. Looks like one made by the guest.
    .balign 16
wk_zw:
    mov r11, rsp
    sub rsp, {size} + 8
    and rsp, -16
    mov [rsp + 8*0], r8
    mov [rsp + 8*1], r9
    mov [rsp + 8*2], rcx
    mov [rsp + 8*8], rdi
    mov [rsp + 8*9], rsi
    mov [rsp + 8*12], rdx
    mov [rsp + 8*13], rax
    mov [rsp + 8*15], r11
    mov rcx, [r11]
    mov [rsp + 8*16], rcx
    mov qword ptr [rsp + {whole}], 1
    fxsave64 [rsp + {fp}]
    mov rdi, rsp
    call {zw}
    fxrstor64 [rsp + {fp}]
    mov rdi, [rsp + 8*8]
    mov rsi, [rsp + 8*9]
    mov rax, [rsp + 8*13]
    mov rsp, [rsp + 8*15]
    ret

    // Calls the function in rax with the caller's CONTEXT.
    .balign 16
wk_capture:
    mov r11, rsp
    sub rsp, {ctx} + 8
    and rsp, -16
    mov [rsp + 0x78], rax
    mov [rsp + 0x80], rcx
    mov [rsp + 0x88], rdx
    mov [rsp + 0x90], rbx
    mov [rsp + 0xC8], r10
    lea r10, [r11 + 8]
    mov [rsp + 0x98], r10
    mov [rsp + 0xA0], rbp
    mov [rsp + 0xA8], rsi
    mov [rsp + 0xB0], rdi
    mov [rsp + 0xB8], r8
    mov [rsp + 0xC0], r9
    mov [rsp + 0xD0], r11
    mov [rsp + 0xD8], r12
    mov [rsp + 0xE0], r13
    mov [rsp + 0xE8], r14
    mov [rsp + 0xF0], r15
    mov r10, [r11]
    mov [rsp + 0xF8], r10
    mov dword ptr [rsp + 0x30], 0x10000B
    mov dword ptr [rsp + 0x44], 0x202
    stmxcsr [rsp + 0x34]
    fxsave64 [rsp + 0x100]
    mov rdi, rsp
    call rax
    fxrstor64 [rsp + 0x100]
    mov rdi, [rsp + 0xB0]
    mov rsi, [rsp + 0xA8]
    mov rsp, [rsp + 0x98]
    jmp qword ptr [rsp - 8]

    // Continues with the CONTEXT at rdi, which lies below its stack pointer.
    .balign 16
wk_restore:
    fxrstor64 [rdi + 0x100]
    lea rsp, [rdi + 0x4A0]
    push 0x2B
    push qword ptr [rdi + 0x98]
    push 0x202
    push 0x33
    push qword ptr [rdi + 0xF8]
    mov rax, [rdi + 0x78]
    mov rcx, [rdi + 0x80]
    mov rdx, [rdi + 0x88]
    mov rbx, [rdi + 0x90]
    mov rbp, [rdi + 0xA0]
    mov rsi, [rdi + 0xA8]
    mov r8, [rdi + 0xB8]
    mov r9, [rdi + 0xC0]
    mov r10, [rdi + 0xC8]
    mov r11, [rdi + 0xD0]
    mov r12, [rdi + 0xD8]
    mov r13, [rdi + 0xE0]
    mov r14, [rdi + 0xE8]
    mov r15, [rdi + 0xF0]
    mov rdi, [rdi + 0xB0]
    iretq

    // Lets the guest run with the registers of the Entry at rsi, which is below this stack.
    // Returns when wk_callout_return is given what is stored at rdi.
    .balign 16
wk_callout:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov [rdi], rsp
    mov rsp, rsi
    jmp wk_leave

wk_switch:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov [rdi], rsp
    mov rdi, rsi
wk_callout_return:
    mov rsp, rdi
    mov rax, rsi
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

    // Where a system call goes on that came as a signal; its Entry is at rsp.
    .balign 16
wk_slow:
    call {slow}
    jmp wk_leave
"#,
    size = const size_of::<Entry>(),
    ctx = const CONTEXT_SIZE,
    fp = const offset_of!(Entry, fp),
    whole = const offset_of!(Entry, whole),
    zw = sym zw,
    slow = sym slow,
);

unsafe extern "C" {
    fn wk_zw();
    fn wk_capture();
    fn wk_restore(c: *const Context) -> !;
    fn wk_callout(save: *mut u64, e: *mut Entry) -> u64;
    fn wk_callout_return(save: u64, value: u64) -> !;
    fn wk_slow();
    fn wk_switch(save: *mut u64, to: u64);
}

extern "C" fn zw(e: *mut Entry) {
    crate::km::call(&mut unsafe { Frame::entered(e) });
}

/// Leaves this stack, noting at `save` where, and goes on with the one that was left at `to`.
///
/// # Safety
/// `to` comes from here or from `coroutine`, and nobody has gone on with it yet. Whoever
/// comes back may be another host thread.
pub unsafe fn switch(save: *mut u64, to: u64) {
    unsafe { wk_switch(save, to) }
}

/// What to switch to so that `f` starts on the stack that ends at `top`.
pub fn coroutine(top: usize, f: extern "C" fn() -> !) -> u64 {
    // Six registers and the address to return to, which leaves the stack as after a call.
    let sp = top - 8 * 8;
    unsafe { ((sp + 48) as *mut u64).write(f as *const () as u64) };
    sp as u64
}

extern "C" fn slow() {
    super::open_kernel();
    crate::nt::dispatch(&mut unsafe { Frame::entered(stack()) });
}

/// Moves a system call from the signal stack to the kernel stack, where guest code can run
/// in the middle of it.
///
/// # Safety
/// `uc` is the context argument of a signal handler; to be followed by its return.
pub unsafe fn move_call(uc: *mut c_void) {
    unsafe {
        let m = &mut (*uc.cast::<ucontext_t>()).uc_mcontext;
        let e = &mut *stack();
        e.gregs.copy_from_slice(&m.gregs);
        std::ptr::copy_nonoverlapping(m.fpregs.cast::<u8>(), e.fp.as_mut_ptr(), 512);
        e.whole = 1;
        // The guest may be single-stepping, or have set the direction of string instructions.
        m.gregs[REG_EFL as usize] &= !0x500;
        m.gregs[REG_RSP as usize] = &raw mut *e as i64;
        m.gregs[REG_RIP as usize] = wk_slow as *const () as i64;
    }
}

/// What to put at `at` to have it continue at `to`, which is at most 2 GB away. Some functions of
/// the Windows kernel are so short that no more than this fits before the next one.
pub fn redirect(at: u64, to: u64) -> Vec<u8> {
    let far = i32::try_from(to.wrapping_sub(at + 5) as i64).expect("a stub is out of reach");
    let mut c = vec![0xE9];
    c.extend(far.to_le_bytes());
    c
}
/// Code that jumps to an address and changes no register that matters at a function's entry.
pub fn jump(to: u64) -> Vec<u8> {
    let mut c = vec![0xFF, 0x25, 0, 0, 0, 0];
    c.extend(to.to_le_bytes());
    c
}
/// What a function becomes that checks where a call goes, or checks it and makes it.
pub fn unguarded(code: &[u8; 16]) -> Option<&'static [u8]> {
    match *code {
        // mov rdx, [table]; test rcx, rcx; jge
        [0x48, 0x8B, 0x15, _, _, _, _, 0x48, 0x85, 0xC9, 0x7D, ..] => Some(&[0xC3]),
        // mov r11, [table]; test rax, rax; jge: jmp rax
        [0x4C, 0x8B, 0x1D, _, _, _, _, 0x48, 0x85, 0xC0, 0x7D | 0x0F, ..] => Some(&[0xFF, 0xE0]),
        _ => None,
    }
}
/// `mov eax, n; jmp to`
fn numbered(n: u32, to: u64) -> Vec<u8> {
    let mut c = vec![0xB8];
    c.extend(n.to_le_bytes());
    c.extend(jump(to));
    c
}
/// What drivers are to call in place of a function of ours, if it is not the function.
pub fn export_stub(_: u64) -> Option<Vec<u8>> {
    None
}

/// Calls a function of a driver.
///
/// # Safety
/// `f` takes these arguments.
pub unsafe fn call<const N: usize>(f: u64, args: [u64; N]) -> u64 {
    type Few = extern "efiapi" fn(u64, u64, u64, u64) -> u64;
    type Some = extern "efiapi" fn(u64, u64, u64, u64, u64, u64, u64, u64) -> u64;
    type Many = extern "efiapi" fn(
        u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64,
    ) -> u64;
    const { assert!(N <= 20) };
    let a = |i: usize| args.get(i).copied().unwrap_or(0);
    unsafe {
        if N <= 4 {
            return std::mem::transmute::<u64, Few>(f)(a(0), a(1), a(2), a(3));
        }
        if N <= 8 {
            return std::mem::transmute::<u64, Some>(f)(a(0), a(1), a(2), a(3), a(4), a(5), a(6), a(7));
        }
        std::mem::transmute::<u64, Many>(f)(
            a(0), a(1), a(2), a(3), a(4), a(5), a(6), a(7), a(8), a(9), a(10), a(11), a(12), a(13), a(14), a(15),
            a(16), a(17), a(18), a(19),
        )
    }
}

/// Calls a filter or termination handler, for a function with this frame and these registers.
///
/// # Safety
/// `f` comes from the function's table of handlers.
pub unsafe fn funclet(f: u64, a: u64, frame: u64, _: &Registers) -> u64 {
    unsafe { call(f, [a, frame]) }
}

/// The function of a table with an offset in the image, and what the unwinder wants of it.
pub fn function(base: u64, (rva, size): (u32, u32), at: u32) -> Option<u64> {
    let table = unsafe { std::slice::from_raw_parts((base + u64::from(rva)) as *const [u32; 3], size as usize / 12) };
    let i = table.partition_point(|f| f[0] <= at).checked_sub(1)?;
    (at < table[i][1]).then_some(&raw const table[i] as u64)
}

/// The first function that the code at an address calls.
pub fn first_call(code: &[u8], at: u64) -> Option<u64> {
    relative(code, at, &[0xE8])
}
/// The first address of a variable that the code at an address takes.
pub fn first_variable(code: &[u8], at: u64) -> Option<u64> {
    // lea rax, [rip+x]
    relative(code, at, &[0x48, 0x8D, 0x05])
}
fn relative(code: &[u8], at: u64, op: &[u8]) -> Option<u64> {
    let i = code.windows(op.len()).position(|w| w == op)? + op.len();
    let d = i32::from_le_bytes(*code.get(i..)?.first_chunk()?);
    Some((at + i as u64 + 4).wrapping_add_signed(d.into()))
}
/// Whether code loads a register from a field of what a function has returned.
pub fn loads_field(code: &[u8], field: u32) -> bool {
    // mov r9, [rax+x]
    code.windows(7).any(|w| w[..3] == [0x4C, 0x8B, 0x88] && w[3..] == field.to_le_bytes())
}

/// All that the table of functions of an image in `m` has.
pub fn functions(m: &[u8], (rva, size): (u32, u32)) -> Vec<Part> {
    let word = |at: u32| m.get(at as usize..at as usize + 4).map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap()));
    let parts = (rva..rva + size).step_by(12).map(|at| {
        let (start, end, mut function, mut unwind) = (word(at), word(at + 4), word(at), word(at + 8));
        // The description of a further part ends with the entry of the one before.
        for _ in 0..32 {
            let Some(&[flags, _, codes, _]) = m.get(unwind as usize..unwind as usize + 4) else { break };
            if flags >> 3 & 4 == 0 {
                break;
            }
            let next = unwind + 4 + 2 * (u32::from(codes) + 1 & !1);
            (function, unwind) = (word(next), word(next + 8));
        }
        Part { start, end, function }
    });
    parts.filter(|p| p.start < p.end && p.end as usize <= m.len()).collect()
}

/// The function that has most to do with others that have a number in their code, and with how
/// many. Here that is the one with the number most often.
pub fn centre(m: &[u8], parts: &[Part], tag: [u8; 4]) -> Option<(u32, usize)> {
    let mut counts: HashMap<u32, usize> = HashMap::new();
    for p in parts {
        let n = m[p.start as usize..p.end as usize].windows(tag.len()).filter(|w| *w == tag).count();
        if n > 0 {
            *counts.entry(p.function).or_default() += n;
        }
    }
    counts.into_iter().max_by_key(|c| c.1)
}
/// Where a function stores the address of one thing and, 24 bytes further on, what is in another.
/// All are offsets in the image, as is where the function is.
pub fn stored_together(code: &[u8], at: u32, thing: u32, variable: u32) -> Option<u32> {
    const LEA: [u8; 3] = [0x48, 0x8D, 0x05];
    const LOAD: [u8; 3] = [0x48, 0x8B, 0x05];
    const STORE: [u8; 3] = [0x48, 0x89, 0x05];
    // What an instruction of these, which have 7 bytes, concerns.
    let target = |i: usize, opcode: [u8; 3]| {
        let c = code.get(i..i + 7).filter(|c| c[..3] == opcode)?;
        Some((at + i as u32 + 7).wrapping_add_signed(i32::from_le_bytes(c[3..].try_into().unwrap())))
    };
    (0..code.len()).filter(|i| target(*i, LEA) == Some(thing)).find_map(|i| {
        (i + 7..i + 7 + 24).find_map(|j| {
            let to = target(j, STORE)?;
            let loads = |p: &usize| target(*p, LOAD) == Some(variable);
            let stores = |p: usize| (p + 7..p + 7 + 16).any(|q| target(q, STORE) == Some(to.wrapping_add(0x18)));
            (j + 7..j + 7 + 80).filter(loads).any(stores).then_some(to)
        })
    })
}

/// A function that makes system call `n` for the kernel.
pub fn call_stub(n: u32) -> Vec<u8> {
    numbered(n, wk_zw as *const () as u64)
}

/// A function that drivers call and that gets its caller's CONTEXT.
pub type Captured = extern "C" fn(ctx: &mut Context) -> u64;

pub fn capture_stub(f: Captured) -> Vec<u8> {
    let mut c = vec![0x48, 0xB8];
    c.extend((f as *const () as u64).to_le_bytes());
    c.extend(jump(wk_capture as *const () as u64));
    c
}
/// The same with a number that `f` finds with `Context::number`.
pub fn numbered_stub(n: u32, f: Captured) -> Vec<u8> {
    // mov r10d, n
    let mut c = vec![0x41, 0xBA];
    c.extend(n.to_le_bytes());
    c.extend(capture_stub(f));
    c
}

/// # Safety
/// Nothing between here and the frame that `c` belongs to has to be dropped, and `c` lies
/// below it.
pub unsafe fn restore(c: &Context) -> ! {
    unsafe { wk_restore(c) }
}

impl Context {
    pub fn number(&self) -> u32 {
        self.get(0xC8) as u32
    }
    /// Arguments of the function that was called with this context.
    pub fn args(&self) -> [u64; 4] {
        [0x80, 0x88, 0xB8, 0xC0].map(|r| self.get(r))
    }
    /// The fifth, which follows the home area of the others.
    pub fn arg4(&self) -> u64 {
        unsafe { ((self.sp() + 0x20) as *const u64).read() }
    }
}

impl Frame {
    /// Carries out an instruction that only means something to a processor's kernel mode:
    /// there is no interrupt request level here, and interrupts are not ours to hold.
    pub fn privileged(&mut self, sig: i32) -> bool {
        if sig != SIGSEGV {
            return false;
        }
        const NUMBERS: [i32; 16] = [
            REG_RAX, REG_RCX, REG_RDX, REG_RBX, REG_RSP, REG_RBP, REG_RSI, REG_RDI, REG_R8, REG_R9, REG_R10, REG_R11,
            REG_R12, REG_R13, REG_R14, REG_R15,
        ];
        let code: [u8; 5] = unsafe { std::ptr::read(self.pc() as *const _) };
        let n = match code {
            // cli, sti, hlt
            [0xFA | 0xFB | 0xF4, ..] => 1,
            // mov between cr8 and another register
            [rex @ (0x44 | 0x45), 0x0F, op @ (0x20 | 0x22), rm, _] if rm & 0xF8 == 0xC0 => {
                if op == 0x20 {
                    self.set_reg(NUMBERS[usize::from(rm & 7 | (rex & 1) << 3)], 0);
                }
                4
            }
            _ => return false,
        };
        self.set_pc(self.pc() + n);
        true
    }

    /// Goes on with a function that gets the state at the fault, on the same stack.
    pub fn divert(&mut self, f: extern "C" fn(&mut Context, u64) -> !, record: &[u64]) {
        let size = CONTEXT_SIZE + 0x100;
        let at = ((self.sp() - size as u64) & !0xF) as *mut u8;
        unsafe {
            std::ptr::write_bytes(at, 0, size);
            self.save_context(at);
            let r = at.add(CONTEXT_SIZE);
            std::ptr::copy_nonoverlapping(record.as_ptr(), r.cast(), record.len());
            self.set_reg(REG_RDI, at as u64);
            self.set_reg(REG_RSI, r as u64);
        }
        self.set_reg(REG_RIP, f as *const () as u64);
        self.set_reg(REG_RSP, at as u64 - 0x88);
    }
}

/// Where a thread was when it let the guest run.
struct Callout {
    save: u64,
    entry: *mut Entry,
}
thread_local! {
    static CALLOUTS: std::cell::RefCell<Vec<Callout>> = const { std::cell::RefCell::new(vec![]) };
}

/// The guest's stack pointer when it entered the kernel.
pub fn guest_sp() -> u64 {
    unsafe { (*stack()).gregs[REG_RSP as usize] as u64 }
}

/// Runs guest code at `pc` until `end_callout`, whose value this returns.
pub fn callout(pc: u64, sp: u64) -> u64 {
    let old = stack();
    let mut save = 0u64;
    let here = &raw mut save;
    CALLOUTS.with_borrow_mut(|c| c.push(Callout { save: here as u64, entry: old }));
    // The compiler's red zone and the registers that are pushed fit in between.
    set_stack(here as usize - 1024);
    let e = stack();
    {
        let e = unsafe {
            std::ptr::write_bytes(e, 0, 1);
            &mut *e
        };
        e.whole = 1;
        e.gregs[REG_RIP as usize] = pc as i64;
        e.gregs[REG_RSP as usize] = sp as i64;
        e.gregs[REG_EFL as usize] = 0x202;
        e.gregs[REG_CSGSFS as usize] = super::SEGMENTS;
        e.fp[..2].copy_from_slice(&0x27Fu16.to_le_bytes());
        e.fp[24..28].copy_from_slice(&0x1F80u32.to_le_bytes());
    }
    unsafe { wk_callout(here, e) }
}

/// Ends the innermost `callout`. Returns only if there is none.
pub fn end_callout(value: u64) {
    let Some(c) = CALLOUTS.with_borrow_mut(Vec::pop) else { return };
    unsafe {
        let save = (c.save as *const u64).read();
        // `set_stack` aligns down from the end of the entry.
        set_stack(c.entry as usize + size_of::<Entry>());
        wk_callout_return(save, value)
    }
}

/// Lays out what KiUserCallbackDispatcher expects on the guest's stack.
pub fn callback_frame(number: u32, input: &[u8]) -> u64 {
    let old = guest_sp();
    let buffer = (old - 0x80 - input.len() as u64) & !0xF;
    let sp = buffer - 0x60;
    crate::nt::thread::reach_stack(old, sp);
    unsafe {
        vm::store(buffer, input);
        let pc = (*stack()).gregs[REG_RIP as usize] as u64;
        let w = |at: u64, v: u64| vm::write(sp + at, v);
        w(0x20, buffer);
        w(0x28, input.len() as u64 | u64::from(number) << 32);
        // MACHINE_FRAME
        w(0x30, pc);
        w(0x38, 0x33);
        w(0x40, 0x202);
        w(0x48, old);
        w(0x50, 0x2B);
    }
    sp
}

const _: () = assert!(CTX_FLAGS == 0x30 && CTX_FLTSAVE == 0x100 && REGS[4].0 == 0x98);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_what_functions_have_in_common() {
        let m = b"..Tag Tag ..Tag ....Tag Tag ....".to_vec();
        let part = |start, end, function| Part { start, end, function };
        // The second has less in each part, but more in both.
        let parts = [part(2, 10, 0), part(10, 16, 10), part(18, 30, 10)];
        assert_eq!(centre(&m, &parts, *b"Tag "), Some((10, 3)));
        assert_eq!(centre(&m, &parts, *b"None"), None);
    }

    #[test]
    fn finds_what_is_stored_together() {
        // lea rax, [thing]; mov [table], rax; mov rax, [variable]; mov [table+0x18], rax
        let code = |thing: u32, second: u32| {
            let (mut c, at) = (vec![0x90], 0x1000u32);
            for (op, to) in [(0x8D, thing), (0x89, 0x8000), (0x8B, 0x9000), (0x89, second)] {
                let next = at + c.len() as u32 + 7;
                c.extend([0x48, op, 5]);
                c.extend(to.wrapping_sub(next).to_le_bytes());
            }
            c
        };
        let find = |c: &[u8]| stored_together(c, 0x1000, 0x500, 0x9000);
        assert_eq!(find(&code(0x500, 0x8018)), Some(0x8000));
        assert_eq!((find(&code(0x500, 0x8010)), find(&code(0x501, 0x8018))), (None, None));
        assert_eq!(stored_together(&code(0x500, 0x8018), 0x1000, 0x500, 0x9008), None);
    }

    #[test]
    fn parts_of_functions() {
        let mut m = vec![0; 0x400];
        let mut put = |at: usize, v: &[u32]| v.iter().enumerate().for_each(|(i, v)| m[at + 4 * i..][..4].copy_from_slice(&v.to_le_bytes()));
        put(0x100, &[0x10, 0x20, 0x200, 0x30, 0x40, 0x280, 0x50, 0x60, 0x220, 0x70, 0x900, 0x200]);
        // No codes; one code and the part before; none, and that one before.
        put(0x200, &[1]);
        put(0x280, &[0x01_0021, 0, 0x10, 0x20, 0x200]);
        put(0x220, &[0x21]);
        put(0x224, &[0x30, 0x40, 0x240]);
        put(0x240, &[0x21, 0x10, 0x20, 0x200]);
        let all: Vec<_> = functions(&m, (0x100, 48)).iter().map(|p| (p.start, p.end, p.function)).collect();
        // The last does not lie in the image.
        assert_eq!(all, [(0x10, 0x20, 0x10), (0x30, 0x40, 0x10), (0x50, 0x60, 0x10)]);
    }
}
