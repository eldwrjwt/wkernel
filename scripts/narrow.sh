#!/bin/bash
# Runs 32-bit programs: the test of system calls, and with a whole system those of sockets, of
# other libraries and of drawing, these for 64 bits too, and of the end of a process. $1 is the
# wkernel binary, $2 a new directory for what is built, $3 the root directory with Server Core
# (x64), $4 terminal.exe. Needs user namespaces.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd); exe=$(realpath "$1"); mkdir -p "$2"; out=$(realpath "$2"); win=$(realpath "$3")/Windows; terminal=$(realpath "$4")
"$here/scripts/guests.sh" "$out" x64 "$win/System32/ntdll.dll"
cd "$out"
names="ws2_32 bcrypt iphlpapi cfgmgr32 sspicli gdi32 user32 KernelBase ntdll"
# Builds $1.c as $2.exe for the processor $3, with the libraries in $4. The names that programs of
# 32 bits import have the size of the arguments.
build() {
  local flags= libs= machine=i386 all n
  if [ "$3" = x86_64 ]; then machine=i386:x86-64; else flags=-mrtd; fi
  clang --target=$3-pc-windows-msvc $flags -O1 -ffreestanding -fno-stack-protector -fno-builtin -mno-stack-arg-probe -c "$here/tests/guest/$1.c" -o $2.obj
  all=$(llvm-nm -u $2.obj | sed -n 's/^ *U \(__imp_\)\?//p'); [ "$3" = x86_64 ] || all=$(sed 's/^_//' <<< "$all")
  for n in $names; do
    llvm-readobj --coff-exports "$(find "$win/$4" -maxdepth 1 -iname $n.dll)" | sed -n 's/^ *Name: \([A-Za-z_].*\)/\1/p' > $n.names
    { echo "LIBRARY $n.dll"; echo EXPORTS; awk -F@ 'NR == FNR { there[$0]; next } $1 in there' $n.names - <<< "$all"; } > $2.$n.def
    llvm-dlltool -m $machine -k -d $2.$n.def -l $2.$n.lib; libs+=" $2.$n.lib"
    all=$(awk -F@ 'NR == FNR { there[$0]; next } !($1 in there)' $n.names - <<< "$all")
  done
  lld-link /nologo /nodefaultlib /safeseh:no /entry:start /subsystem:console /out:$2.exe $2.obj $libs
}
build libraries libraries64 x86_64 System32
build libraries libraries32 i686 SysWOW64
build drawing drawing64 x86_64 System32
build drawing drawing32 i686 SysWOW64
build sockets sockets32 i686 SysWOW64
build detach detach32 i686 SysWOW64
lld-link /nologo /nodefaultlib /safeseh:no /dll /entry:library /out:detached.dll detach32.obj detach32.*.lib
chmod -R u+rwX up work 2> /dev/null || :; rm -rf up work root; mkdir -p up work root
export exe win terminal
unshare -Urm bash -c 'mount -t overlay overlay -o lowerdir="$win/..",upperdir=up,workdir=work,userxattr,volatile root &&
  cp narrow.exe libraries64.exe libraries32.exe drawing64.exe drawing32.exe sockets32.exe detach32.exe detached.dll root/ && cp "$terminal" root/Windows/System32/ &&
  timeout -k 5 60 "$exe" ${OPTS:-} --root root "C:\\narrow.exe" < /dev/null 2>&1 | cat &&
  sleep 150 | timeout -k 5 140 "$exe" ${OPTS:-} --run "C:\\Windows\\System32\\cmd.exe /c C:\\libraries64.exe & C:\\libraries32.exe & C:\\drawing64.exe & C:\\drawing32.exe & C:\\sockets32.exe & C:\\detach32.exe" --root root "C:\\Windows\\System32\\smss.exe" 2>&1 | cat'
