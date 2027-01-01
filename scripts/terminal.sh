#!/bin/bash
# Builds the terminal service into $1 for the architecture $2 (x64 or arm64), linking against
# the system libraries in $3.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd); out=$1; arch=$2; system=$3
case $arch in x64) t=x86_64;; arm64) t=aarch64;; esac
mkdir -p "$out"; libs=
for l in ntdll KernelBase sechost; do
  { echo "LIBRARY $l.dll"; echo EXPORTS; llvm-readobj --coff-exports "$system/$l.dll" | sed -n 's/^ *Name: \([A-Za-z_].*\)/\1/p'; } > "$out/$l.def"
  llvm-lib /def:"$out/$l.def" /machine:$arch /out:"$out/$l.lib" >/dev/null; libs="$libs $out/$l.lib"
done
clang --target=$t-pc-windows-msvc -O1 -ffreestanding -fno-stack-protector -fno-builtin -mno-stack-arg-probe \
  -c "$here/guest/terminal.c" -o "$out/terminal.obj"
lld-link /nologo /nodefaultlib /entry:start /subsystem:console /out:"$out/terminal.exe" "$out/terminal.obj" $libs
