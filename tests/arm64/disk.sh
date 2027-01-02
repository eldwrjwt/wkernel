#!/bin/bash
# Boots a large Windows, such as Windows 11, in an emulated ARM64 machine with disks: $1 is an EROFS
# image of drive C:, $2 a directory for what is built and for what Windows changes, $3 the time it
# gets in seconds, and the rest options of wkernel. See README.md.
set -eu
here=$(cd "$(dirname "$0")" && pwd); top=$(cd "$here/../.." && pwd); umask 077
windows=$(realpath "$1"); mkdir -p "$2/root"; out=$(realpath "$2"); seconds=$3; shift 3
[ -v SMP ] || export SMP=6
[ -v MEM ] || export MEM=8G
[ -v CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER ] || export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
: "$KERNEL" "$LINUX"
exec 8> "$out/lock"; flock -n 8 || { echo "a machine runs in $out"; exit 1; }

(cd "$top" && cargo build --release --target aarch64-unknown-linux-gnu)
llvm-strip -S -o "$out/root/wkernel" "$top/target/aarch64-unknown-linux-gnu/release/wkernel"
if [ ! -e "$out/state.img" ]; then
  [ -v SEED ] || { SEED=$out/seed; mkdir -p "$SEED"; }
  truncate -s 12G "$out/state.new"
  mke2fs -q -F -t ext4 -O ^has_journal -E root_owner=0:0,lazy_itable_init=1 -d "$SEED" "$out/state.new"
  mv "$out/state.new" "$out/state.img"
fi
if [ -v FILES ]; then cp "$FILES" "$out/root/files"; set -- --files /files "$@"; fi
set -- /wkernel --clock --screen /tmp/screen.png "$@" --root /root 'C:\Windows\System32\smss.exe'
{
  printf '%q ' "$@"; echo '> /tmp/out 2> /tmp/log'
  echo 'echo "wkernel ended with $?"; cp /tmp/log /tmp/out /tmp/screen.png /state/'
} > "$out/root/inside.sh"
WINDOWS=$windows STATE=$out/state.img CONTROL=$out/control "$here/vm.sh" "$seconds" "$out/root"
