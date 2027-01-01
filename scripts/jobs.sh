#!/bin/bash
# Builds and runs the test of jobs: $1 is the wkernel binary, $2 a new directory for what is
# built, $3 the root directory with Windows (x64), $4 terminal.exe. Needs user namespaces.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd); exe=$(realpath "$1"); mkdir -p "$2"; out=$(realpath "$2"); win=$(realpath "$3")/Windows; terminal=$(realpath "$4")
cd "$out"
for l in KernelBase kernel32legacy; do
  { echo "LIBRARY $l.dll"; echo EXPORTS; llvm-readobj --coff-exports "$win/System32/$l.dll" | sed -n 's/^ *Name: \([A-Za-z_].*\)/\1/p'; } > $l.def
  llvm-lib /def:$l.def /machine:x64 /out:$l.lib > /dev/null
done
clang --target=x86_64-pc-windows-msvc -O1 -ffreestanding -fno-stack-protector -fno-builtin -mno-stack-arg-probe -c "$here/tests/guest/jobs.c" -o jobs.obj
lld-link /nologo /nodefaultlib /entry:start /subsystem:console /out:jobs.exe jobs.obj KernelBase.lib kernel32legacy.lib
chmod -R u+rwX up work 2> /dev/null || :; rm -rf up work root; mkdir -p up work root
export exe win terminal
# The system libraries need a session, so the system starts and runs it on its terminal.
unshare -Urm bash -c 'mount -t overlay overlay -o lowerdir="$win/..",upperdir=up,workdir=work,userxattr root &&
  cp jobs.exe root/ && cp "$terminal" root/Windows/System32/ &&
  sleep 60 | timeout -k 5 50 "$exe" ${OPTS:-} --run "C:\\jobs.exe" --root root "C:\\Windows\\System32\\smss.exe" 2>&1 | cat'
