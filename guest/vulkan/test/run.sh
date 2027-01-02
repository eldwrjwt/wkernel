#!/bin/bash
# run.sh WKERNEL ROOT LIBVULKAN OUT: all tests. ROOT is a drive C: that may be written to, such as
# an overlay; OUT is where the two build.sh have put what they make. Kills only programs it has
# started.
set -u
w=$1 root=$2 vulkan=$3 out=$4 bad=0 under=; log=$(mktemp); trap 'rm -f "$log"*' EXIT
cp "$out"/{test.exe,vulkan-1.dll} "$root/"
result() { if [ "$1" = "$2" ]; then echo "ok    $3"; else echo "WRONG $3: exit code $1 and not $2"; tail -5 "$log"; bad=1; fi; }
one() { # exit code, library, arguments
  timeout 60 $under "$w" --root "$root" --vulkan "$2" 'C:\test.exe' $3 > "$log" 2>&1; result $? "$1" "$under $3"
}
fds() { for f in /proc/$1/fd/*; do echo "${f##*/} $(readlink "$f")"; done | sort; }
# No descriptor of the kernel's is without the flag to be closed on exec, by which those are known
# that a library leaves behind. 02000000 is O_CLOEXEC.
flags() {
  local f n=0 none=0 v
  for f in /proc/$1/fdinfo/*; do
    v=$(sed -n 's/^flags:\t//p' "$f" 2>/dev/null); [ -n "$v" ] || continue
    n=$((n + 1)); (( 8#$v & 8#2000000 )) || { echo "WRONG without the flag: $(readlink "/proc/$1/fd/${f##*/}")"; none=1; bad=1; }
  done
  [ $none = 1 ] || echo "ok    all $n descriptors have the flag"
}
# Programs are ended by the guest and, one after the other, by the host. Afterwards the first
# process, which shares its descriptors with all others, has those it had before.
killed() { # library, its name in the maps, arguments
  timeout 150 "$w" --root "$root" --vulkan "$1" 'C:\test.exe' kill $3 > "$log" 2>&1 & local t=$! first c
  sleep 2; first=$(pgrep -P $t | head -1); fds "$first" > "$log.1"; flags "$first"
  while ! grep -aq "^killed\|FAILED" "$log" && kill -0 $t 2>/dev/null; do
    sleep .05
    for c in $(pgrep -P "$first" | shuf); do grep -q "$2" /proc/$c/maps 2>/dev/null && kill -9 $c && break; done
  done
  sleep 1; fds "$first" > "$log.2"; wait $t; result $? 0 "kill $3"
  grep -a "^killed" "$log"
  if diff "$log.1" "$log.2"; then echo "ok    $(wc -l < "$log.1") descriptors before and after"; else echo "WRONG descriptors"; bad=1; fi
}
# A whole system has more kinds of them.
if [ -e "$root/Windows/System32/smss.exe" ] && [ -e "$root/Windows/System32/csrss.exe" ]; then
  timeout 60 "$w" --root "$root" --vulkan "$vulkan" 'C:\Windows\System32\smss.exe' > "$log" 2>&1 &
  sleep 15; flags "$(pgrep -P $! | head -1)"; kill $!; wait $!
fi
one 0 "$out/libfake.so" registers
one 0 "$out/libfake.so" descriptors
killed "$out/libfake.so" libfake "100 7"
for t in "run 1 3" "run 8 20" pair refuse speed; do one 0 "$vulkan" "$t"; done
one 5 "$vulkan" bad
killed "$vulkan" libvulkan_ 100
# The same where the host stops some calls with a signal.
under=$out/sandbox
one 0 "$out/libfake.so" descriptors
for t in "run 8 20" pair refuse; do one 0 "$vulkan" "$t"; done
exit $bad
