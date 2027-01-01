#!/bin/bash
# Builds vulkan-1.dll for guests, and vulkan-1.lib to link with it, into $1. $2: x64 or arm64.
set -eu
here=$(cd "$(dirname "$0")" && pwd); mkdir -p "$1"; out=$(cd "$1" && pwd)
case ${2:-x64} in x64) cpu=x86_64;; arm64) cpu=aarch64;; *) echo "x64 or arm64?" >&2; exit 2;; esac
clang=(clang --target=$cpu-pc-windows-msvc -O2 -Wall -ffreestanding -fno-stack-protector)
"${clang[@]}" -c "$here/vulkan.c" -o "$out/vulkan.obj"
"${clang[@]}" -c "$here/stubs-${2:-x64}.S" -o "$out/stubs.obj"
lld-link /nologo /dll /nodefaultlib /entry:start /machine:"${2:-x64}" /def:"$here/vulkan-1.def" \
  /out:"$out/vulkan-1.dll" /implib:"$out/vulkan-1.lib" "$out/vulkan.obj" "$out/stubs.obj"
