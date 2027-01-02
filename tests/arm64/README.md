# wkernel on ARM64, in an emulated machine

    KERNEL=vmlinuz LINUX=linux tests/arm64/run.sh NANO OUT [TEST...]

builds wkernel, its unit tests and the guest programs for ARM64 and runs them in a machine of
`qemu-system-aarch64`. The machine has no network, and keeps its files in memory. Nothing needs root.

- `NANO` is a directory with Nano Server for ARM64, unpacked, as drive `C:`. As everywhere here you
  need an image and a licence of your own. The directory is only read.
- `OUT` is a directory for what is built. An archive with a copy of `NANO` stays there, for the next
  time; remove `OUT/windows.size` after `NANO` has changed. Do not pass it on.
- `KERNEL` is a Linux kernel for ARM64 with pages of 4 KiB and, built in, seccomp, devtmpfs and the
  PL011 console. The "virt" kernels of distributions will do.
- `LINUX` is a directory with the little that the machine's Linux consists of: a static ARM64
  `bin/busybox`, and in `lib` the C library that wkernel was linked with (`ld-linux-aarch64.so.1`,
  `libc.so.6`, `libm.so.6` and `libgcc_s.so.1`).

The build needs what `docs/running.md` names, Rust's target `aarch64-unknown-linux-gnu`, and a linker
for it: `aarch64-linux-gnu-gcc`, or what `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER` and
`..._RUSTFLAGS` say.

The tests are `unit`, `hello`, `system`, `faults`, `entry`, `pipes`, `tokens`, `unwind`, `access`,
`names` and `driver`, which need wkernel only; `jobs`, `devmake`, `transact`, `writes`, `conopen`, `counters`,
`ports`, `disconnect`, `stubs`, `places`, `deletes`, `mapped`, `attributes`, `descriptors`, `handles`, `locks`
and `sockets`, for which Windows starts each time; and `last`, which looks for what a program writes right
before it ends. Without names all are run. The machine's console is in `OUT/machine.txt`.

More in the environment: `OPTS` for options of wkernel such as `--slow`, `SECONDS_MAX` for all tests
together, and `QEMU`, `CPU`, `SMP`, `MEM` and `APPEND` (for the kernel's command line), see `vm.sh`.

On an ARM64 host the same command runs the tests without a machine, in a root directory of its own, and
needs neither `KERNEL` nor `LINUX`, but user namespaces. `scripts/test.sh` works there as well.

## A machine with disks

Windows 11 does not fit into memory. For it there is a machine that keeps its files on disks:

    mkfs.erofs -zlz4hc windows.erofs DIR
    KERNEL=vmlinuz LINUX=linux tests/arm64/disk.sh windows.erofs OUT SECONDS [OPTION...]

- `windows.erofs` holds drive `C:` as the image brought it. It is only read.
- `OUT/state.img` holds what Windows changes, and is made if it is not there. Copy it to keep a state,
  such as the one after setup; remove it to begin anew. `SEED` names a directory with what is in it at
  first: answers for setup go to `SEED/up/Windows/Panther/unattend.xml`.
- `FILES` is a table for `--files`, see `docs/running.md`, and `OPTION`s are wkernel's. Setup needs
  `--set 'SYSTEM\Setup\Image Based Setup\BcdHandledExternally=1'`.
- `LINUX` needs the modules of the kernel that are not built in: in `mod`, with the names of their
  files in the order of loading in `mod/list`. The machine uses `virtio_blk`, `erofs`, `ext4` and
  `overlay`, with what these need, and `virtio_console` for `ask.py`.

While it runs, `tests/arm64/ask.py OUT/control COMMAND` runs a command in the machine, where wkernel's
log is `/tmp/log` and its picture `/tmp/screen.png`. At the end both go to the root of the state's disk.
This ends Windows in a way that keeps the changes of the registry:

    tests/arm64/ask.py OUT/control 'kill -TERM $(pgrep -o wkernel)'

Setup ends by itself when it wants to start again: call `disk.sh` once more then.

## What this cannot show

Emulated, times, and mistakes in the order of memory accesses, which real ARM64 processors make visible
and an emulator on x86-64 mostly hides. On an ARM64 host both can be seen.

One case nothing has shown so far: before ARMv8.4 a write of 8 bytes that is not aligned to 8 may be seen
in parts, and the time of day in the shared page is at such an address. Later processors write it at
once, and so does the emulator on x86-64, even as a Cortex-A72: the unit test `nobody_finds_half_a_time`
passes there with a plain write too. That wkernel's own way to write it is right on such a processor
follows from the architecture, not from a test.
