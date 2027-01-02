#!/bin/bash
# Builds test.exe into $1, where ../build.sh has put vulkan-1.lib, and libfake.so and sandbox for
# the host.
# $2: Vulkan's headers, $3: an ntdll.dll to link with. Needs spirv-as in the path.
set -eu
here=$(cd "$(dirname "$0")" && pwd); out=$1; inc=$2; ntdll=$3
spirv-as --target-env vulkan1.3 "$here/square.spvasm" -o "$out/square.spv"
od -An -v -tx4 "$out/square.spv" | sed 's/ \([0-9a-f]\{8\}\)/0x\1,/g' > "$out/square.h"
{ echo "LIBRARY ntdll.dll"; echo EXPORTS; llvm-readobj --coff-exports "$ntdll" | sed -n 's/^ *Name: \([A-Za-z_].*\)/\1/p'; } > "$out/ntdll.def"
llvm-lib /def:"$out/ntdll.def" /machine:x64 /out:"$out/ntdll.lib" >/dev/null
clang --target=x86_64-pc-windows-msvc -O1 -Wall -Wno-parentheses -ffreestanding -fno-stack-protector -mno-stack-arg-probe \
  -I"$out" -I"$inc" -c "$here/test.c" -o "$out/test.obj"
lld-link /nologo /nodefaultlib /entry:start /subsystem:native /out:"$out/test.exe" "$out/test.obj" "$out/vulkan-1.lib" "$out/ntdll.lib"
gcc -shared -fPIC -O1 -Wall -I"$inc" "$here/fake.c" -o "$out/libfake.so"
gcc -O1 -Wall "$here/sandbox.c" -o "$out/sandbox"
