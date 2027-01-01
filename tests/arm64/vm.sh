#!/bin/bash
# Starts an emulated ARM64 machine without a network: $1 is the time it gets in seconds, $2 a
# directory with what is put on top of its root directory, among it inside.sh, which is run, and $3,
# if given, an archive of windows.sh, to be found as /win. Its console goes to standard output.
# The environment names KERNEL and LINUX, see README.md, and may set QEMU, CPU, SMP, MEM and APPEND.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
[ -v QEMU ] || QEMU=qemu-system-aarch64
[ -v CPU ] || CPU=max,pauth-impdef=on
[ -v SMP ] || SMP=4
[ -v MEM ] || MEM=5G
# Without force_override some kernels refuse what write watches need, see `can_force` in src/vm.rs.
[ -v APPEND ] || APPEND=proc_mem.force_override=always
: "$KERNEL" "$LINUX"
pack() { (cd "$1" && find . | cpio -o -H newc --quiet); }
if [ $# -gt 2 ]; then
  # The archive is large. So the rest is written behind it, and cut off again afterwards.
  archive=$(realpath "$3"); exec 9< "$archive"; flock 9
  size=$(cat "$archive.size")
  [ "$(stat -c %s "$archive")" -ge "$size" ] || { echo "$archive is not whole: make it again"; exit 1; }
  truncate -s "$size" "$archive"; trap 'truncate -s "$size" "$archive"' EXIT
else
  archive=$(realpath "$2").cpio; truncate -s 0 "$archive"
fi
cp "$here/init" "$2/init"; chmod +x "$2/init"
mkdir -p "$2/proc" "$2/sys" "$2/dev" "$2/tmp" "$2/root"
{ pack "$LINUX"; pack "$2"; } >> "$archive"
timeout -k 5 "$1" "$QEMU" -M virt -cpu "$CPU" -accel tcg,thread=multi -smp "$SMP" -m "$MEM" \
  -nic none -display none -monitor none -serial stdio -no-reboot -kernel "$KERNEL" -initrd "$archive" \
  -append "console=ttyAMA0 quiet panic=-1 $APPEND" < /dev/null 9<&- | sed -u 's/\r//g'
