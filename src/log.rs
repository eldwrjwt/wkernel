use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

static TRACE: AtomicBool = AtomicBool::new(false);
static STRICT: AtomicBool = AtomicBool::new(false);

/// A system call whose callers are traced too, `Name` or `Name@part of the command line`.
static CALLERS: std::sync::OnceLock<String> = std::sync::OnceLock::new();

pub fn set_callers(name: String) {
    let _ = CALLERS.set(name);
}
pub fn wants_callers(name: &str, program: impl Fn() -> String) -> bool {
    fits(&CALLERS, name, program)
}
/// Whether an option is about this system call in this program.
fn fits(option: &std::sync::OnceLock<String>, name: &str, program: impl Fn() -> String) -> bool {
    let Some(o) = option.get() else { return false };
    let (call, part) = o.split_once('@').unwrap_or((o, ""));
    call == name && program().contains(part)
}
/// The system call after which its thread is followed, in the same form.
static FOLLOW: std::sync::OnceLock<String> = std::sync::OnceLock::new();

pub fn set_follow(name: String) {
    let _ = FOLLOW.set(name);
}
pub fn wants_follow(name: &str, program: impl Fn() -> String) -> bool {
    /// `#N` after the name leaves out the first N such calls of a process.
    static SKIPPED: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let Some(o) = FOLLOW.get() else { return false };
    let (call, part) = o.split_once('@').unwrap_or((o, ""));
    let (call, skip) = call.split_once('#').unwrap_or((call, "0"));
    call == name && program().contains(part) && SKIPPED.fetch_add(1, Relaxed) >= skip.parse().unwrap_or(0)
}
pub fn set_trace() {
    TRACE.store(true, Relaxed)
}
/// Until when there is no trace yet.
static FROM: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();

/// Traces only what comes after some seconds.
pub fn set_trace_from(seconds: f64) {
    let _ = FROM.set(std::time::Instant::now() + std::time::Duration::from_secs_f64(seconds));
    set_trace();
}
/// The part of the command line of the only programs that are traced.
static PROGRAM: std::sync::OnceLock<String> = std::sync::OnceLock::new();
/// The host's number of the process that `look` was last called in, times two, and one more if it
/// is traced: what a new process finds here is its parent's.
static HERE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Traces only programs with this in their command line.
pub fn set_trace_in(program: String) {
    let _ = PROGRAM.set(program);
    set_trace();
}
/// At a system call: whether this process is one to trace.
#[inline]
pub fn look(program: impl Fn() -> String) {
    let Some(part) = PROGRAM.get() else { return };
    let me = u64::from(std::process::id()) * 2;
    if HERE.load(Relaxed) & !1 != me {
        HERE.store(me | u64::from(program().contains(part)), Relaxed);
    }
}
#[inline]
pub fn trace() -> bool {
    TRACE.load(Relaxed)
        && FROM.get().is_none_or(|t| std::time::Instant::now() >= *t)
        && (PROGRAM.get().is_none() || HERE.load(Relaxed) == u64::from(std::process::id()) * 2 + 1)
}
pub fn set_strict() {
    STRICT.store(true, Relaxed)
}
pub fn strict() -> bool {
    STRICT.load(Relaxed)
}

/// Writes a line at once, so that lines of several processes do not mix.
pub fn line(a: std::fmt::Arguments) {
    let s = a.to_string();
    unsafe { libc::write(2, s.as_ptr().cast(), s.len()) };
}

/// Prints a line, always.
#[macro_export]
macro_rules! say {
    ($($t:tt)*) => { $crate::log::line(format_args!("{}\n", format_args!($($t)*))) };
}
/// Logs a detail of the system call being traced.
/// What it is given is only evaluated while tracing, so it must not do anything.
#[macro_export]
macro_rules! note {
    ($($t:tt)*) => { if $crate::log::trace() { $crate::log::line(format_args!("    [{:x}] {}\n", $crate::kernel::tid(), format_args!($($t)*))) } };
}
/// Logs something the kernel cannot do yet, always.
#[macro_export]
macro_rules! gap {
    ($($t:tt)*) => { $crate::log::line(format_args!("wkernel: gap: {}\n", format_args!($($t)*))) };
}
