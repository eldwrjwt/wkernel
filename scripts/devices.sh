#!/bin/bash
# Builds and runs the test of searches for devices, or the one that TEST names: $1 is the wkernel binary, $2 a new directory for what is
# built, $3 the root directory with Server Core for this processor, for its drivers, $4 terminal.exe. Needs user namespaces.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd); exe=$(realpath "$1"); mkdir -p "$2"; out=$(realpath "$2"); win=$(realpath "$3")/Windows; terminal=$(realpath "$4")
export test=${TEST:-devices}
case ${ARCH:-$(uname -m)} in aarch64) t=aarch64 m=arm64;; *) t=x86_64 m=i386:x86-64;; esac
cd "$out"
for l in ntdll KernelBase cfgmgr32 wtsapi32 user32 sechost; do
  { echo "LIBRARY $l.dll"; echo EXPORTS; llvm-readobj --coff-exports "$win/System32/$l.dll" | sed -n 's/^ *Name: \([A-Za-z_].*\)/\1/p'; } > $l.def
  llvm-dlltool -m $m -d $l.def -l $l.lib
done
clang --target=$t-pc-windows-msvc -O1 -ffreestanding -fno-stack-protector -fno-builtin -mno-stack-arg-probe -c "$here/tests/guest/$test.c" -o $test.obj
lld-link /nologo /nodefaultlib /entry:start /subsystem:console /out:$test.exe $test.obj ntdll.lib KernelBase.lib cfgmgr32.lib wtsapi32.lib user32.lib sechost.lib
chmod -R u+rwX up work 2> /dev/null || :; rm -rf up work root; mkdir -p up work root
export exe win terminal sessions='SYSTEM\ControlSet001\Control\Session Manager\NumberOfInitialSessions=2'
# The system libraries need a session, so the system starts and runs it on its terminal.
# With APART=1 the changes to the drive are kept apart by wkernel.
if [ "${APART:-}" ]; then
  mkdir -p up/Windows/System32; cp $test.exe up/; cp "$terminal" up/Windows/System32/
  sleep 100 | timeout -k 5 60 "$exe" ${OPTS:-} --set "$sessions" --run "C:\\$test.exe" --root "$win/.." --changes . "C:\\Windows\\System32\\smss.exe" 2>&1 | cat
  exit
fi
unshare -Urm bash -c 'mount -t overlay overlay -o lowerdir="$win/..",upperdir=up,workdir=work,userxattr,volatile root &&
  cp $test.exe root/ && cp "$terminal" root/Windows/System32/ &&
  sleep 100 | timeout -k 5 60 "$exe" ${OPTS:-} --set "$sessions" --run "C:\\$test.exe" --root root "C:\\Windows\\System32\\smss.exe" 2>&1 | cat'
