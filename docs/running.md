# Building, running, testing

## Building

A current stable Rust is all that the kernel needs:

    cargo build

The test programs and the terminal service for the guest also need `clang`, `lld` and the LLVM
tools.

### For Android

For 64-bit ARM from API level 29 (Android 10) on, with the Android NDK, which has the linker and the C library. We use
version r30. With `NDK` for its directory, on Linux:

    rustup target add aarch64-linux-android
    export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android29-clang
    cargo build --release --target aarch64-linux-android

That makes one program, `target/aarch64-linux-android/release/wkernel`, which needs only libraries that Android has.
Apps may start programs only from the directory of their native libraries, and there only what is named like one: as
`libwkernel.so`, and with the libraries unpacked at the installation (`android:extractNativeLibs`). An app starts it
with `--system-dir DIR`, a directory of its own with Windows in it. The kernel has to have pages of 4 KiB.

To see whether it runs at all, no Windows is needed: `scripts/bare.sh OUT arm64` builds `bare.exe`, a small program of
ours, and `wkernel --bare --system-dir DIR bare.exe` starts it from a directory that has nothing else. It tries what a
system may refuse to apps (new code, changed code, shared memory, a second process, waiting for it) and writes a line
for each. If all went well it ends with code 42. Without `ntdll.dll` in `DIR` only the system calls of this program are
known, and another one ends the program with a message.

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

It measures 1280x800 pixels, or what `--screen-size 1920x1080` says. Windows keeps the size it first
had for this screen: if the changes in STATE come from a start with another one, the picture has
bars. With `--own-display` each size is a monitor of its own and there are none. The size can then
change while Windows runs: a line such as `screen 1080x2340@420` in the input (`--input`) takes the
monitor away and plugs in another one. The old picture stays until the new one is drawn.
Viewers see the new size, and those of VNC that can ask for one, as TigerVNC does when its window
changes, get it.

Its screen in a window on this machine, with keyboard and mouse. The window is a program of its
own, for which SDL 2 has to be there (`brew install sdl2`, `apt install libsdl2-dev`); with
`--no-default-features --features bundled` cargo builds SDL too, and needs cmake for it:

    cargo build --release --manifest-path window/Cargo.toml
    scripts/window.sh DIR STATE

Closing the window ends the system. Ctrl+Alt+F is for the full screen, Ctrl+Alt+G frees the
keyboard, so that keys like Alt+Tab are for your own desktop again, and Ctrl+Alt+End is
Ctrl+Alt+Delete for the guest.

The system and the window may be on two machines. `wkernel` shows the screen to any VNC viewer that
needs no password, and ssh brings it to the other machine, where only the window has to be built:

    scripts/boot.sh DIR STATE --vnc ./vnc.sock                      # with the system
    ssh -N -L 127.0.0.1:5901:/path/of/STATE/vnc.sock MACHINE        # with the window
    window/target/release/wkernel-window :1                         # or a viewer, for port 5901

Only the user who started the system can open `vnc.sock`. `--vnc :1` listens on port 5901 instead,
for this machine only, but then for all its users. Other addresses are refused, as there is neither
a password nor encryption.

Windows keeps more of a file than a host's directory can hold: whether it is hidden or belongs to the
system, its short name, and its security descriptor. Unpacking an image loses them. A table brings
them back, which is made once from the image (with `wimlib-imagex` of wimlib; 1 is the number of the
edition in it):

    wimlib-imagex dir install.wim 1 --detailed | scripts/files.py win11.files
    scripts/boot.sh DIR STATE --files /path/of/win11.files

What programs change is kept with the files in `STATE` and counts more than the table: attributes in
the extended attribute `user.DOSATTRIB`, as text such as `0x26`, and the data of reparse points in
`user.SmbReparse`. Samba reads both. It writes the first in another form, which `wkernel` takes for
none, so change attributes from one side only. Security descriptors are in `user.wkernel.security`, in the
self-relative form of Windows. Without a table nobody is refused a file of the image, as nothing says who may
have it. The table, in little endian:

| offset | size | |
|---|---|---|
| 0 | 8 | `wkfiles1` |
| 8 | 4 | number of files, n |
| 12 | 4 | number of descriptors, d |
| 16 | 8 | size of the table |
| 24 | 32 n | the files, in the order of their first field: FNV-1a hash (8) of the path in lower case, as in `/windows/system32`; attributes (4); number of the descriptor, from 1, or 0 (4); short name, filled up with zeros (12); zero (4) |
| | 8 d | the descriptors: offset (4) and size (4), then their bytes |

On Windows 11 the questions at a user's first sign-in do not get to their end yet. Without them the
desktop comes up at once:

    --set 'SOFTWARE\Microsoft\Windows\CurrentVersion\OOBE\LaunchUserOOBE=0'

Images of Server Core that are made for containers start no session with a screen by themselves,
and the picture stays black. They need one more option:

    --set 'SYSTEM\ControlSet001\Control\Session Manager\NumberOfInitialSessions=2'

When `wkernel` gets a SIGTERM, it writes the registry and ends. Programs and services hear nothing of
it. With `--shut-down 60` Windows is shut down instead and has 60 seconds for that: programs are
closed and services stopped. What is still there then ends as without the option, and a second
SIGTERM does not wait. Windows waits for each of them that does not answer: an evaluation of Windows
11 with a desktop took 36 s, 10 of them for its telemetry service, which can be left out with
`--set 'SYSTEM\ControlSet001\Services\DiagTrack\Start=4'`.

When Windows is shut down, `wkernel` ends with exit code 0. When it wants to start again, as its setup
does and `shutdown /r`, the code is 75, and `boot.sh` starts `wkernel` once more with the same options,
until Windows or the host ends it for good. `window.sh` then opens a new window.

When the host kills a process of Windows, the log says which one. If Windows cannot go on without it, the exit code is
79; which ones it needs, Windows says itself (`ProcessBreakOnTermination`). A host kills processes when it is out of
memory, and Android also when apps have more than 32 of their own, of which a desktop needs some 80. That can be
switched off in Android's developer options (*Disable child process restrictions*), or before Android 14 by
`adb shell settings put global settings_enable_monitor_phantom_procs false`.
It is fewer processes, some 65, when services share them, as Windows has it on computers with little memory: with
`--set 'SYSTEM\ControlSet001\Control\SvcHostSplitThresholdInKB=67108864'`, a limit above what the host has.

If a process that Windows needs ends by itself, where a PC shows a blue screen with `CRITICAL_PROCESS_DIED`, the log
names it and the exit code is 80.

`boot.sh` leaves `DIR` as it is and keeps all changes in `STATE`: it starts `wkernel --root DIR --changes
STATE`, and paths in the options count from `STATE`. Several systems can have the same `DIR` at once, each
with a `STATE` of its own. Nothing else may change either directory meanwhile. A `STATE` from when `boot.sh`
mounted an overlay of Linux can be used further.

Sockets, also those of the loopback interface, need a network namespace. `wkernel` makes one, for which the
host has to allow user namespaces; without them Windows starts, but has no network at all. `wkernel` without
arguments lists all options.

An image that was never started first runs its own setup, which starts Windows again once or more. On
Windows 11 it gives up when it finds no boot manager to enter itself in, unless it is told that others
see to that:

    --set 'SYSTEM\Setup\Image Based Setup\BcdHandledExternally=1'

`--run` ends the system when its program
ends; if the setup was not done by then, the next start shows only its message "Install Windows", and
`--run` starts nothing. Let the setup end first, or begin with a new `STATE`.

Windows's own H.264 decoder does not run.

## Network

Guests reach no other machine unless `--net` is given: they have the loopback interface only. With it,

- programs of the guest open connections to any machine that the host reaches, with the host's
  addresses. Nothing listens for others, and the host's own services and its link-local addresses
  stay refused;
- there is a network adapter with the addresses, the gateway and the MTU of the host's default
  interface, so guests can read these. Its hardware address is made up. When the host's addresses or
  routes change, so does the adapter, and it is disconnected while the host has no default route of
  IPv4;
- names are resolved by the first IPv4 name server in the host's `/etc/resolv.conf`. Guests see it as
  192.0.2.53, of which only port 53 answers. **Names that only the host's network knows can be
  resolved too**, and the machines behind them reached. The host's search domains are not passed on.

Windows itself then uses the network as on any other machine. To learn whether it has Internet
access, it asks for `www.msftconnecttest.com` and `dns.msftncsi.com`, which are Microsoft's, and what
else the image has, such as the updater of Edge, may look for its makers too.

Performance counters and `netstat -s` tell of the connections that were made, of those there are, and of
the segments, datagrams and echoes exchanged with other machines. What is not counted stays 0: packets
of IP itself, the bytes of the adapter, resets, errors, and what guests send each other.

`ping` and `tracert` use the host's own sockets for echoes, which the host allows only for the groups
named in `net.ipv4.ping_group_range`; for others they fail, and a line in the log says so. The system
only reports this and never changes it. What is not there yet: options such as `-r`. Windows'
firewall by default drops what machines on the way say, so `tracert` shows them only after a rule for
ICMPv4 type 11 (ICMPv6 type 3) lets that in.

## Vulkan and Direct3D 11

With `--vulkan libvulkan.so.1` guests use the host's Vulkan, through a `vulkan-1.dll` of ours that
lies beside the program:

    guest/vulkan/build.sh OUT x64       # or arm64

Vulkan has no surfaces and swapchains yet: its programs can draw, but not present. Direct3D 11 works the
same way on top of it, with DXVK, which the script fetches:

    guest/d3d11/build.sh DIR            # and arm64, for guests on ARM64

`DIR/out/triangle.exe` and `vulkan-1.dll` then belong in one directory of the guest and `DIR/out/dxvk`
below it. In a Server Core image, `compare.py` says whether the picture is right:

    triangle.exe C:\test\dxvk\d3d11.dll hardware C:\test\picture.raw
    guest/d3d11/compare.py picture.raw

`DIR/out/wkgpu.dll` is a driver for Windows's own `d3d11.dll`, with DXVK inside. With it and
`vulkan-1.dll` in the guest's `System32`, and `--vulkan`, guests have a graphics adapter with the name
of the host's GPU, and programs that ask for "hardware" draw with it:

    triangle.exe C:\Windows\System32\d3d11.dll hardware C:\test\picture.raw
    guest_test.exe C:\test\dxvk\d3d11.dll

The second draws several scenes both ways and compares them; `bench` behind it measures. The driver
presents to windows and shares images between devices and processes ([present.md](present.md)). It lacks
video. Those that draw for the desktop it refuses, so that they take Windows's own renderer: do not
install it for daily use. A program with a page for graphics in Windows's settings, as Chrome, gets it with "high
performance" there.
`WKGPU_LOG` in the environment names a file, or a directory with `\` at its end, for what the driver
is asked and cannot do.

The script also builds DXVK and the driver's core for Linux. There the core draws without a guest:

    guest/d3d11/test.sh DIR LIBVULKAN
    guest/d3d11/test.sh DIR LIBVULKAN bench

draws several scenes through the driver's functions and through DXVK's Direct3D, compares them, and
checks that long runs do not use up the process's mappings. `bench` measures what the driver's
functions cost. With `TEST=present_test` before it, `test.sh` tests presenting instead. `LIBVULKAN` is
the path of the host's `libvulkan.so.1`.

`guest/vulkan/test/run.sh` runs the tests of the bridge itself.

## Address space on ARM64

Programs have half of the addresses that the host's kernel has for a process, and are told so: 64 TB as on x64, which
is the most, with 47 or 48 bits, and 256 GB with 39, as many Android kernels have. That is enough for the desktop, but
not for programs that want to reserve more. Known ones are those with V8's sandbox, for which V8 checks that there is
more than a terabyte: Chromium for ARM64 opens its window, and each page ends with `STATUS_BREAKPOINT`.

What counts is the host's kernel alone, which is asked at the start. A limit for addresses (`ulimit -v`) does not
make it less: then the first reservation that is too much fails, as on x64, and that may be the kernel's own.
`WKERNEL_39_BITS=1` in the environment has it use the small space on any host.

## Hosts that restrict code

Android and other systems with SELinux may not let a page of a file run that the process has changed (`execmod`).
Programs do change their code. Where the host refuses, such pages are replaced by copies in other memory, and only
those; the rest of a program stays shared with its file. Other hosts never come to that. `WKERNEL_NO_EXECMOD=1` in the environment has it done on any host, to try it out.

On ARM64, threads must not run old code after a change of it. That takes the host's `membarrier`; where a host refuses
it, the thread that changed the code visits each processor instead, which is slower. If that is refused too, wkernel
does not start.

## x64 programs on ARM64

Windows' own translator runs them, and learns from the registry what the processor can do. That is what the host
shows, with one exception. Some processors have the ordered loads of FEAT_LRCPC2 (`ldapur`), but let them wait for
every earlier store of release, which those of FEAT_LRCPC (`ldapr`) need not. The translator would use `ldapur`, and
programs take twice as long. So at the start both are measured, and if `ldapur` takes four times as long as `ldapr`,
the guest hears of FEAT_LRCPC only: less than there is, but nothing that is not there. The log says what was
measured and told.
With `--host-lrcpc` the guest hears what the host has.

## When something goes wrong

For finding out what goes wrong there are `--trace` (every system call; slow), `--trace-in` (those of
some programs), `--clock` (where the time goes, and how many calls
of Vulkan's a frame has) and breakpoints in the drivers, which `src/km/debug.rs` describes.

Who opens a process, a thread, a token, a named object, a registry key, a file, a device, a pipe, a window station or a
desktop needs the rights that its descriptor and label give, and a handle is good only for what it was opened
with. If a program fails with "access denied", `--refuse none` shows whether that is why: then nothing of this is refused, and each case
is logged once per process, with who wanted what.
`--refuse processes,rights,tokens,objects,keys,files,devices` refuses all but window stations and desktops, which are then
only logged.
With `told` in the list, what is refused is logged in the same way.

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
Server and Server Core for x64. Devices, sessions, notification states and 32-bit programs are tested only with the latter,
and 32-bit programs only if it has `Windows/SysWOW64`; `test.sh` says so when it leaves them out.

`tests/arm64` runs them on an emulated ARM64 machine, see the README there.
