#!/bin/bash
# Builds bare.exe into the directory $1 for the architecture $2 (x64 or arm64), a program that needs nothing of
# Windows. With a wkernel binary as $3 it is run, in a root that has nothing else.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd); mkdir -p "$1"; out=$(realpath "$1")
case $2 in x64) t=x86_64;; arm64) t=aarch64;; esac
clang --target=$t-pc-windows-msvc -O1 -ffreestanding -fno-stack-protector -fno-builtin -mno-stack-arg-probe -c "$here/tests/guest/bare.c" -o "$out/bare.obj"
lld-link /nologo /nodefaultlib /entry:start /subsystem:console /out:"$out/bare.exe" "$out/bare.obj"
[ $# -gt 2 ] || exit 0
rm -rf "$out/bare"; mkdir "$out/bare"; cp "$out/bare.exe" "$out/bare/"; code=0
"$3" --bare --root "$out/bare" bare.exe || code=$?
[ $code = 42 ]
