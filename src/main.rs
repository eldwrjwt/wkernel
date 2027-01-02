#![allow(dead_code)]
#[macro_use]
mod log;

mod arch;
mod boot;
mod catalog;
mod clock;
mod fs;
mod gpu;
mod guard;
mod heap;
mod kernel;
mod km;
mod large;
#[cfg(not(target_os = "android"))]
mod libc {
    pub use ::libc::*;

    /// As `fork`, with more in common, as `flags` of `clone` say.
    pub unsafe fn fork_with(flags: c_int) -> c_int {
        unsafe { syscall(SYS_clone, flags | SIGCHLD, 0, 0, 0, 0) as c_int }
    }
}
#[cfg(target_os = "android")]
#[path = "bionic.rs"]
mod libc;
mod lock;
mod nt;
mod ob;
mod pe;
mod screen;
mod stack;
mod status;
mod tick;
mod trap;
mod vm;
mod vnc;
mod win32k;

use std::path::PathBuf;

const USAGE: &str = "usage: wkernel --root DIR [--trace] [--trace-from SECONDS] [--trace-in PROGRAM] [--clock] [--clock-long MS] [--callers SYSCALL] [--follow SYSCALL] [--strict] [--slow] [--host-lrcpc] [--pku] [--run COMMAND]
               [--input PATH] [--shut-down SECONDS] [--screen FILE] [--screen-size WxH[@DPI]] [--own-display] [--vnc PLACE] [--net] [--vulkan LIBRARY] [--changes DIR] [--files TABLE] [--refuse LIST] [--bare]
               [PROGRAM [ARGS...]]
  --root DIR, --system-dir DIR
              host directory that is drive C:
  --changes DIR
              leave the directory of --root as it is and keep what changes in this one, which may be new.
              It has to be on a file system with symbolic links and extended attributes
  --files TABLE
              attributes and short names of the files that came with the image; docs/running.md
              says how to make such a table
  --refuse LIST
              what is refused to who may not have it, and only logged if it is not in the list:
              processes (who opens processes and threads), rights (calls by a handle that was
              opened without the right), tokens (who opens them), objects (named ones such as
              events, sections and ports, and what is made in a directory), keys (of the
              registry), files, devices (and named pipes), windows (stations and desktops), or none of
              it. With told, what is refused is logged too, once by each process.
              All of these, if the option is not given
  --trace     log every system call
  --trace-from SECONDS
              as --trace, but only from so long after the start
  --trace-in PROGRAM
              as --trace, but only programs with PROGRAM in their command line
  --clock     tell when programs start and end, which system calls take long, and at the end how
              often each was made and how long all took
  --clock-long MS
              as --clock, where long is MS milliseconds and not 250
  --callers SYSCALL
              with --trace: show who makes this system call
  --follow SYSCALL[#N][@PROGRAM]
              log every function call a thread makes after its first such system call, or the
              first after N of them, in programs with PROGRAM in their command line (x86-64; implies --slow)
  --set KEY\\NAME=VALUE
              change a registry value, under HKEY_LOCAL_MACHINE, before the system starts
  --merge HIVE DELTA
              only merge a differencing hive of a container image with the hive of the layer below
  --strict    stop at the first system call that is not implemented
  --slow      let every system call trap instead of rewriting the stubs of images
  --host-lrcpc
              on ARM64: tell programs that the processor has ldapur (FEAT_LRCPC2) also where that is slow
  --pku       keep guest code out of the kernel's heap with a memory protection key
  --run COMMAND
              with smss.exe as PROGRAM: start this in a console on the terminal when the system is up;
              needs terminal.exe in System32
  --kill NAME@SECONDS[:SIGNAL]
              end the first process of a program NAME so long after it has started: in order, or by
              a signal of the host's; to see what becomes of the others
  --shut-down SECONDS
              when the host wants the system to end (SIGTERM), have Windows shut down, which may
              take so long; without it, or after that, or with a second signal, it ends at once,
              and only what was changed in the registry is still written
  --screen FILE
              keep a picture of the screen in this PNG file
  --screen-size WIDTHxHEIGHT[@DPI]
              what the screen measures in pixels, from 640x480 to 4095x4095; 1280x800 without it.
              DPI is how many of them are in an inch, for --own-display
  --own-display
              show the screen through a display driver of wkernel's own instead of Microsoft's basic
              one. It has a monitor with the size of the screen, so Windows uses all of it, and
              chooses how large things are by its DPI
  --vnc PLACE let VNC viewers show the screen and give keyboard and mouse. PLACE is a path with a
              slash, for a Unix socket that only you can open, or :N or ADDRESS:PORT for a port of
              the loopback interface, which everybody on this machine can use
  --net       let guests open connections to other machines and resolve names as the host does;
              without it they only reach each other.
              The host itself and link-local addresses stay out of reach. Datagrams are only
              received from the address last sent to
  --vulkan LIBRARY
              let guests use this Vulkan loader of the host's, such as libvulkan.so.1, through the
              vulkan-1.dll made from guest/vulkan
  --input PATH
              take input from a file, or a named pipe that stays in use, in lines such as:
              key 1e down | key e048 up (scan codes of set 1) | move 640 400 (pixels) |
              move by -5 0 | button left down (right, middle, x1, x2) | wheel -120 | hwheel 120 |
              sleep 500 (ms) | wait keyboard, wait mouse (until the system reads from it) |
              screen 1080x2340@420 (another size from now on; needs --own-display)
  --bare      start at the program's entry point, without ntdll. For tests/guest/bare.c there need not be one
  PROGRAM     a Windows path (C:\\...) or a host path; the whole system, which is
              C:\\Windows\\System32\\smss.exe, if there is none
The exit code is 0 when Windows was shut down, 75 when it wants to be started again, 79 when it could
not go on because somebody else killed processes of it, 80 when one that it needs ended by itself, and
otherwise that of PROGRAM";

pub struct Options {
    pub root: PathBuf,
    pub changes: Option<PathBuf>,
    pub files: Option<PathBuf>,
    pub bare: bool,
    pub kill: Option<String>,
    pub net: bool,
    pub input: Option<String>,
    pub vnc: Option<String>,
    pub program: String,
    pub args: Vec<String>,
}

/// Hands the terminal to the guest: keys arrive one by one and are not echoed. This process
/// stays behind to put things right again when the system has ended, however that happens.
fn lend_terminal() {
    unsafe {
        let mut old: libc::termios = std::mem::zeroed();
        if libc::isatty(1) == 0 || libc::tcgetattr(0, &mut old) != 0 {
            return;
        }
        let parent = libc::getpid();
        let child = libc::fork();
        if child == 0 {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            if libc::getppid() != parent {
                libc::_exit(1);
            }
        }
        if child <= 0 {
            return;
        }
        let mut raw = old;
        libc::cfmakeraw(&mut raw);
        libc::tcsetattr(0, libc::TCSANOW, &raw);
        let mut status = 0;
        while libc::waitpid(child, &mut status, 0) < 0 {}
        libc::tcsetattr(0, libc::TCSADRAIN, &old);
        std::process::exit(if libc::WIFEXITED(status) { libc::WEXITSTATUS(status) } else { 255 });
    }
}

fn main() {
    trap::expect_filters();
    large::own_code();
    if let Err(why) = vm::check_host(unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64) {
        eprintln!("wkernel: {why}");
        std::process::exit(1);
    }
    if arch::CODE_IS_SEPARATE && !lock::can_fence_threads() {
        eprintln!("wkernel: this host refuses membarrier and sched_setaffinity, so threads could run old code after a change of it");
        std::process::exit(1);
    }
    // What is shared takes the host minutes to write, and a dead process keeps its locks until then.
    let _ = std::fs::write("/proc/self/coredump_filter", "0x1");
    let mut o = Options { root: "/".into(), changes: None, files: None, bare: false, kill: None, net: false, input: None, vnc: None, program: String::new(), args: vec![] };
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--refuse" => nt::security::set_held(&it.next().unwrap_or_default()),
            "--root" | "--system-dir" => o.root = it.next().unwrap_or_default().into(),
            "--changes" => o.changes = it.next().map(Into::into),
            "--files" => o.files = it.next().map(Into::into),
            "--trace" => log::set_trace(),
            "--clock" => clock::set(250),
            "--clock-long" => clock::set(it.next().and_then(|s| s.parse().ok()).unwrap_or(250)),
            "--trace-from" => log::set_trace_from(it.next().and_then(|s| s.parse().ok()).unwrap_or(0.0)),
            "--trace-in" => log::set_trace_in(it.next().unwrap_or_default()),
            "--callers" => log::set_callers(it.next().unwrap_or_default()),
            "--follow" => {
                log::set_follow(it.next().unwrap_or_default());
                trap::set_slow();
            }
            "--strict" => log::set_strict(),
            // For finding faults in drivers.
            "--break" => km::debug::want(&it.next().unwrap_or_default()),
            "--walk" => km::debug::want_walk(&it.next().unwrap_or_default()),
            "--stop" => km::debug::set_stop(),
            "--slow" => trap::set_slow(),
            "--host-lrcpc" => {
                #[cfg(target_arch = "aarch64")]
                arch::tell_host_level()
            }
            "--pku" => {
                if !heap::protect() {
                    eprintln!("wkernel: no memory protection keys here, going on without");
                }
            }
            "--run" => {
                nt::registry::set_program(it.next().unwrap_or_default());
                lend_terminal();
            }
            "--screen" => screen::want(it.next().unwrap_or_default()),
            "--screen-size" => {
                let size = it.next().unwrap_or_default();
                if !screen::measure(&size) {
                    eprintln!("wkernel: no screen measures {size:?}");
                    std::process::exit(1);
                }
            }
            "--own-display" => screen::want_own(),
            "--set" => nt::registry::set_value(it.next().unwrap_or_default()),
            "--merge" => {
                let (hive, delta) = (it.next().unwrap_or_default(), it.next().unwrap_or_default());
                if let Err(e) = nt::registry::merge(&hive, &delta) {
                    eprintln!("wkernel: cannot merge {delta} into {hive}: {e}");
                    std::process::exit(1);
                }
                return;
            }
            "--kill" => o.kill = it.next(),
            "--net" => o.net = true,
            "--port-forward" => {
                eprintln!("wkernel: --port-forward is not there yet: no port of the host's leads to guests");
                std::process::exit(1);
            }
            "--vulkan" => gpu::want(it.next().unwrap_or_default()),
            gpu::host::OPTION => return gpu::host::tell(&it.next().unwrap_or_default()),
            gpu::time::OPTION => return gpu::time::tell(&it.next().unwrap_or_default()),
            "--input" => o.input = it.next(),
            "--shut-down" => kernel::set_patience(it.next().and_then(|s| s.parse().ok()).unwrap_or(0)),
            "--vnc" => o.vnc = it.next(),
            "--bare" => o.bare = true,
            _ => {
                o.program = a;
                o.args = it.collect();
                break;
            }
        }
    }
    if o.program.is_empty() {
        if std::env::args().len() < 2 {
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
        o.program = r"C:\Windows\System32\smss.exe".into();
    }
    match boot::start(&o) {
        Ok(never) => match never {},
        Err(s) => {
            eprintln!("wkernel: cannot start {}: {s:#010x}", o.program);
            std::process::exit(1);
        }
    }
}
