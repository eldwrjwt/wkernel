# Building, running, testing

## Building

A current stable Rust is all that the kernel needs:

    cargo build

The test programs and the terminal service for the guest also need `clang`, `lld` and the LLVM
tools.

## Running

There is nothing of Windows in this repository. You need an installation or image of your own,
with a licence that lets you use it, unpacked into a directory that stands for drive `C:`.

One program, in the terminal:

    target/debug/wkernel --root DIR program.exe

A whole system, with `cmd.exe` in the terminal. `terminal.exe` is a small service of ours and has
to be in `System32`:

    scripts/terminal.sh build x64 DIR/Windows/System32
    cp build/terminal.exe DIR/Windows/System32/
    scripts/boot.sh DIR STATE --run 'C:\Windows\System32\cmd.exe'

A system with a screen:

    scripts/boot.sh DIR STATE --screen screen.png --input keys

Images of Server Core that are made for containers start no session with a screen by themselves,
and the picture stays black. They need one more option:

    --set 'SYSTEM\ControlSet001\Control\Session Manager\NumberOfInitialSessions=2'

`boot.sh` leaves `DIR` as it is and keeps all changes in `STATE`; it needs user namespaces. Paths
in the options count from `STATE`. Guests reach no other machine unless `--net` is given.
`wkernel` without arguments lists all options.

For finding out what goes wrong there are `--trace` (every system call; slow), `--clock` (where
the time goes) and breakpoints in the drivers, which `src/km/debug.rs` describes.

When a service or program of Windows itself crashes, let Windows Error Reporting write a dump:

    --set 'SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\DumpType=1'
    --set 'SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\DumpFolder=C:\dumps'

    scripts/dump.py STATE/up/dumps/NAME.dmp DIR

prints the exception, the registers and the exact stack (x86-64). That needs Windows 11 or a
Server with Windows Error Reporting; programs that end themselves leave no dump. Dumps contain
memory of the guest: treat them like the files of Windows. Which services fail, and with which
error, is in the guest's own event log, `Windows/System32/winevt/Logs/System.evtx`.

## Tests

    scripts/test.sh NANO OUT [CORE]

runs the unit tests and then programs inside a guest. `NANO` and `CORE` are directories with Nano
Server and Server Core for x64.
