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

The tests are `unit`, `hello`, `system`, `faults`, `entry`, `pipes` and `driver`, which need wkernel
only; `jobs`, `devmake`, `transact`, `writes`, `conopen`, `counters`, `ports`, `disconnect` and
`sockets`, for which Windows starts each time; and `last`, which looks for what a program writes right
before it ends. Without names all are run. The machine's console is in `OUT/machine.txt`.

More in the environment: `OPTS` for options of wkernel such as `--slow`, `SECONDS_MAX` for all tests
together, and `QEMU`, `CPU`, `SMP`, `MEM` and `APPEND` (for the kernel's command line), see `vm.sh`.

What this cannot show: times, as the processor is emulated, and mistakes in the order of memory
accesses, which real ARM64 processors make visible and an emulator on x86-64 mostly hides.
