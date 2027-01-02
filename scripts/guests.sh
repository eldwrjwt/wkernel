#!/bin/bash
# Builds the test guests into $1 for the architecture $2 (x64 or arm64). $3 is the ntdll to
# link against.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd); out=$1; arch=$2; ntdll=$3
case $arch in x64) t=x86_64 m=x64;; arm64) t=aarch64 m=arm64;; esac
mkdir -p "$out"
{ echo "LIBRARY ntdll.dll"; echo EXPORTS; llvm-readobj --coff-exports "$ntdll" | sed -n 's/^ *Name: \([A-Za-z_].*\)/\1/p'; } > "$out/ntdll.def"
llvm-lib /def:"$out/ntdll.def" /machine:$m /out:"$out/ntdll.lib" >/dev/null
cflags="--target=$t-pc-windows-msvc -O1 -ffreestanding -fno-stack-protector -fno-builtin -fasynchronous-unwind-tables -mno-stack-arg-probe"
clang $cflags -c "$here/tests/guest/bare.S" -o "$out/bare.obj"
lld-link /nologo /nodefaultlib /entry:start /subsystem:console /out:"$out/bare.exe" "$out/bare.obj"
names="hello bench pipes load faults entry system tokens unwind access names"; if [ $arch = x64 ]; then names="$names pku"; fi
names="$names contend"
for n in $names; do
  clang $cflags -c "$here/tests/guest/$n.c" -o "$out/$n.obj"
  lld-link /nologo /nodefaultlib /entry:start /subsystem:native /out:"$out/$n.exe" "$out/$n.obj" "$out/ntdll.lib"
done
# A driver, and the kernel's exports it is linked against.
kernel=$(dirname "$ntdll")/ntoskrnl.exe
{ echo "LIBRARY ntoskrnl.exe"; echo EXPORTS; llvm-readobj --coff-exports "$kernel" | sed -n 's/^ *Name: \([A-Za-z_].*\)/\1/p'; } > "$out/ntoskrnl.def"
llvm-lib /def:"$out/ntoskrnl.def" /machine:$m /out:"$out/ntoskrnl.lib" >/dev/null
clang --target=$t-pc-windows-msvc -O1 -ffreestanding -fno-stack-protector -mno-stack-arg-probe -c "$here/tests/guest/driver.c" -o "$out/driver.obj"
lld-link /nologo /nodefaultlib /driver /entry:entry /subsystem:native /out:"$out/driver.sys" "$out/driver.obj" "$out/ntoskrnl.lib"
# A program for the 32-bit ntdll, if there is one. Names of functions have the size of the arguments.
narrow=$(dirname "$ntdll")/../SysWOW64/ntdll.dll
if [ $arch = x64 ] && [ -e "$narrow" ]; then
  clang --target=i686-pc-windows-msvc -O1 -ffreestanding -fno-stack-protector -fno-builtin -mno-stack-arg-probe -c "$here/tests/guest/narrow.c" -o "$out/narrow.obj"
  { echo "LIBRARY ntdll.dll"; echo EXPORTS; llvm-nm -u "$out/narrow.obj" | sed -n 's/^ *U __imp__//p'; } > "$out/narrow.def"
  llvm-dlltool -m i386 -k -d "$out/narrow.def" -l "$out/narrow.lib"
  lld-link /nologo /nodefaultlib /machine:x86 /safeseh:no /entry:start /subsystem:native /out:"$out/narrow.exe" "$out/narrow.obj" "$out/narrow.lib"
fi
