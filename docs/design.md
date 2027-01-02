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
- Drive `C:` is a host directory. With `--changes` it stays as it is, and what is new or changed is
  in another one: see "The drive and its changes".
- Drivers of Windows run in the same way as programs do. What they expect of the kernel is in
  `src/km`. Some plain library functions, such as those for strings and trees, are used from the
  guest's own `ntoskrnl.exe` as a library; it is never started.

| Directory | |
|---|---|
| `src/arch` | all that depends on the processor |
| `src/boot.rs`, `src/kernel.rs` | the first process; what processes share |
| `src/trap.rs`, `src/guard.rs` | ways into the kernel; faults within it |
| `src/ob.rs`, `src/vm.rs`, `src/fs` | objects and handles; address space; files |
| `src/nt` | the system calls |
| `src/km` | the kernel's interface for drivers |
| `src/win32k` | names of the system calls for windows and graphics |
| `crates/wk-registry` | registry hives |
| `guest` | the terminal service |
| `scripts`, `tests` | building, starting, testing |

## The drive and its changes

`src/fs/layer.rs` needs neither a mount nor a namespace of the host's. Changed and new files are plain
files in `up`, by the names that the guest sees. Symbolic links with a backslash, which no name of the
guest's can have, say what of the image is not seen, or is seen elsewhere. So a file or a whole
directory of the image is deleted or moved without copying it, in one step of the host's. The
processes share an index of `up`, which is read at the start. Only one system at a time can have a
directory of changes, but several can share an image.

- A file is copied before the first write to it, or when its attributes, times or descriptor change. It
  keeps its number, also if it has moved. A handle that could write, but does not, causes no copy.
- All names of a file get the same copy, those that the image has for it and those that came later. To know
  the image's, all its directories are read once, when the host is idle or the first such file changes, and the result is kept.
- Who has the file open sees what is written to the copy: the processes share one table of descriptors, and the
  copy is put in the place of each one that is open. Views of the file are made views of the copy in all processes,
  but those that are or were copy-on-write: they go on showing what the image has.
- If power is lost, a copy whose contents the disk may not have gives way to the image's file. Who wants a file
  to be on the disk flushes it, as on Windows. If only the system ends, nothing is lost as long as the host is
  not started anew before the next start: how the host ended is not known, so copies of the last second count as lost then.

## What is refused to whom

Processes, threads, tokens and named objects have security descriptors with integrity labels. Who opens
one gets what these give to their token, as on Windows: a program with low integrity cannot write to the memory
of one with more, and only who has the privilege to debug, and high integrity, gets around the descriptor of
a process. Protected processes give others little more than their name and state. Each call by a handle looks at
the rights the handle was opened with.

A new object has the descriptor that its maker gives, or the entries that its directory hands on, or what
the maker's token says. Names of the kernel itself have those of Windows 11. To pass through a directory without
the right for it takes a privilege that sandboxes give up, and making something in one takes the right to do so.
Registry keys have the descriptors of their hives, and new ones inherit in the same way.
Files have those of the table that came with the image, or what programs gave them since; one that came by another
way has what its directory hands on. The last ones found are kept by the host's number of the file and its time of
change, so that opening a file again asks the host nothing more. What the attributes and the directory of a file say
counts too, as on NTFS: who may list a directory may read the attributes of what is in it.
Devices have those that Windows 11 shows. They count for the device itself, and for a few also for the names in
it; behind the others is who decides alone, as for sockets, and only who gave up the privilege to pass through
directories is asked. All instances of a named pipe have the one that the first was made with.
Window stations and desktops have what win32k and the logon give them: a new desktop inherits from its station. Which
messages and hooks a window takes from a program with less integrity is for win32k to say, which asks the token.

What is refused can be switched off by kind while it is young (`--refuse`); then it is only logged.

So the processes that a browser makes for web pages get from the calls of Windows what their token, job and desktop
leave them. Some of what a browser asks for besides does not hold yet, and is logged as a gap or noted:

- policies of a process but those below: only signed libraries, no requests to file systems, which
  calls for windows it may make, names of its own;
- containers of apps with fewer rights (LPAC): what all apps may use is theirs too;
- limits of a job on its share of the processor, working sets, priorities, and memory together with what is shared.
  Those on the number of processes, on memory, on time and on windows hold.

A process can forbid itself new code, calls to win32k, and children, or is made that way, and then it is refused
them with the answers of Windows (`nt/policy.rs`). It can also have a system call raise an exception that is
given a handle which the process does not have; calls for windows do not do that yet. New code is executable memory that is in no image. A program that
is translated can ask for the first and is told that it has it, as Windows would, but it does not hold there, since the
translator makes code; a question for it answers that it is off.

A job limits what its processes commit, each and together (`nt/quota.rs`): who wants more is told that there is none
(`STATUS_COMMITMENT_LIMIT`), and the port of the job hears of it once for each process. Its limits of user time end a
process, or all. A host thread waits for that, and only while such a limit is set. It is not exact: it looks no more
than twice a second.

Our kernel lives in the address space of each guest process. A sandboxed process that runs its own
machine code to call Linux, or to change the kernel's shared memory, is not stopped by this. So a sandbox
keeps the rules of Windows here, but is no protection against hostile native code, until that border is closed separately.
A system call instruction in the guest's own code is caught by seccomp and taken for one of Windows; but
code of the guest can jump into ours, and write to the shared memory, with `--pku` once it has opened
that lock.

None of what would close the border is begun. Either the kernel stays where it is, and then it takes all of these:

- host calls only from one place in our code that the guest cannot use by jumping into it, and for a sandboxed
  process only those calls and arguments that it can need; today's filter looks at the address alone;
- our memory and stacks behind a protection key, in every process and not only with `--pku`, and no instruction
  that opens the lock in anything the guest may execute, also in what it writes itself.

Or what is shared moves into a helper process, for sandboxed processes at least. These keep no file, memory or right
of the host's but a channel to the helper, and a filter that allows little else. That needs no protection keys, which
ARM64 processors mostly lack, but every call that looks at shared state then costs a change of process.
