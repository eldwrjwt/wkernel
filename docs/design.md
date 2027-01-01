# How it works

- Each guest process is a host process, each guest thread a host thread. They share the kernel's
  heap at one address, so the kernel has no process of its own and a system call needs no
  switch to another one. Waiting is done with futexes.
- System call stubs are rewritten when an image is loaded and call the kernel directly. Seccomp
  catches every other system call instruction. With `--pku` a memory protection key keeps guest
  code out of the kernel's heap.
  This is against mistakes, not against code that means to get in: the instructions that open the
  lock or set the base of a segment are free for all, so a guest can take the thread data of the
  kernel (FS) from it or give it other. In a process with 32-bit code the address of these data
  is even in the TEB (offset 0x180), as FS belongs to the guest while that runs.
- Memory is the host's: `mmap` and `mprotect`, no page tables in software. Images are laid out
  once and mapped by all processes, copied only where they are written to.
- Drive `C:` is a host directory, with no layer in between.
- Drivers of Windows run in the same way as programs do. What they expect of the kernel is in
  `src/km`. Some plain library functions, such as those for strings and trees, are used from the
  guest's own `ntoskrnl.exe` as a library; it is never started.

| Directory | |
|---|---|
| `src/arch` | all that depends on the processor |
| `src/boot.rs`, `src/kernel.rs` | the first process; what processes share |
| `src/trap.rs`, `src/guard.rs` | ways into the kernel; faults within it |
| `src/ob.rs`, `src/vm.rs`, `src/fs.rs` | objects and handles; address space; files |
| `src/nt` | the system calls |
| `src/km` | the kernel's interface for drivers |
| `src/win32k` | names of the system calls for windows and graphics |
| `crates/wk-registry` | registry hives |
| `guest` | the terminal service |
| `scripts`, `tests` | building, starting, testing |
