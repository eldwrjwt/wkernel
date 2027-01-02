#!/bin/bash
# Builds wkernel and the tests for ARM64 and runs them in an emulated machine: $1 is a directory with
# Nano Server (ARM64) as drive C:, $2 a directory for what is built, and the rest the tests, all if
# there is none. See README.md.
set -eu
here=$(cd "$(dirname "$0")" && pwd); top=$(cd "$here/../.." && pwd); nano=$(realpath "$1"); mkdir -p "$2"; out=$(realpath "$2"); shift 2
[ -v OPTS ] || OPTS=
[ -v SECONDS_MAX ] || SECONDS_MAX=3000
[ "$(uname -m)" = aarch64 ] || [ -v CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER ] || export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
host=$(uname -m); [ "$host" = aarch64 ] || : "$KERNEL" "$LINUX"
systems="jobs devmake transact writes conopen counters ports disconnect stubs places deletes mapped attributes descriptors handles locks sockets"
[ $# -gt 0 ] || set -- unit hello system faults entry pipes tokens unwind access names driver $systems last
files=$out/root/files; system=$nano/Windows/System32; target=aarch64-unknown-linux-gnu; mkdir -p "$files" "$out/tests"

cd "$top"
cargo build --target $target
cargo test --no-run --workspace --target $target 2>&1 | tee "$out/build.txt" | grep -E '^(error|warning)' -A9 || :
llvm-strip -S -o "$out/root/wkernel" target/$target/debug/wkernel
sed -n 's/^ *Executable .*(\(.*\))$/\1/p' "$out/build.txt" | while read -r f; do
  name=$(basename "$f"); name=unit-$(echo "$name" | sed 's/-[0-9a-f]*$//'); llvm-strip -S -o "$files/$name" "$f"; echo "$name"
done > "$files/units"
[ -s "$files/units" ] || { cat "$out/build.txt"; exit 1; }

scripts/guests.sh "$out/guests" arm64 "$system/ntdll.dll"
scripts/terminal.sh "$out/terminal" arm64 "$system"
libs=
for l in KernelBase kernel32legacy cfgmgr32 ws2_32 ntdll; do
  { echo "LIBRARY $l.dll"; echo EXPORTS; llvm-readobj --coff-exports "$system/$l.dll" | sed -n 's/^ *Name: \([A-Za-z_].*\)/\1/p'; } > "$out/tests/$l.def"
  llvm-dlltool -m arm64 -d "$out/tests/$l.def" -l "$out/tests/$l.lib"; libs="$libs $out/tests/$l.lib"
done
for t in $systems; do
  clang --target=aarch64-pc-windows-msvc -O1 -ffreestanding -fno-stack-protector -fno-builtin -mno-stack-arg-probe -c "tests/guest/$t.c" -o "$out/tests/$t.obj"
  lld-link /nologo /nodefaultlib /entry:start /subsystem:console /out:"$files/$t.exe" "$out/tests/$t.obj" $libs
done
cp "$out/terminal/terminal.exe" "$files/"
for t in hello system faults entry pipes tokens unwind access names contend; do cp "$out/guests/$t.exe" "$files/"; done
cp "$out/guests/load.exe" "$out/guests/driver.sys" scripts/driver.sh "$files/"

[ "$host" = aarch64 ] || [ -e "$out/windows.size" ] || "$here/windows.sh" "$nano" "$out/windows"
echo "$*" > "$files/tests"; { echo "OPTS='$OPTS'"; cat "$here/inside.sh"; } > "$out/root/inside.sh"
machine() {
  if [ "$host" = aarch64 ]; then "$here/native.sh" "$SECONDS_MAX" "$out/root" "$nano" 2>&1; else "$here/vm.sh" "$SECONDS_MAX" "$out/root" "$out/windows"; fi
}
machine | tee "$out/machine.txt" | grep --line-buffered -aE '^(ok|FAILED|  \||all done)' || :
grep -aq '^all done, 0 failed' "$out/machine.txt" || { echo "not all passed, see $out/machine.txt"; exit 1; }
