#!/bin/bash
# A key of which a source says only that it goes down and up repeats in between, and not after that: $1 is the wkernel binary, $2 a new directory for what is built, $3 the root directory
# with Server Core for this processor. Needs user namespaces.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd); exe=$(realpath "$1"); mkdir -p "$2"; out=$(realpath "$2"); win=$(realpath "$3")/Windows
case ${ARCH:-$(uname -m)} in aarch64) a=arm64;; *) a=x64;; esac
"$here/scripts/input.sh" "$out" $a "$win/System32"
cd "$out"
chmod -R u+rwX up work 2> /dev/null || :; rm -rf up work root keys said.txt; mkdir -p up work root; mkfifo keys
export exe win sessions='SYSTEM\ControlSet001\Control\Session Manager\NumberOfInitialSessions=2'
unshare -Urm bash -c 'mount -t overlay overlay -o lowerdir="$win/..",upperdir=up,workdir=work,userxattr,volatile root &&
  rm -f root/Windows/System32/LogonUI.exe && cp input.exe root/Windows/System32/LogonUI.exe &&
  exec timeout -k 5 60 "$exe" ${OPTS:-} --set "$sessions" --screen screen.png --input keys --root root "C:\\Windows\\System32\\smss.exe"' < /dev/null > said.txt 2>&1 & system=$!
said() { until grep -aqs "input: $1" said.txt; do kill -0 $system 2> /dev/null || { echo "keys: FAILED, no \"$1\" in $out/said.txt"; exit 1; }; sleep .1; done; }
exec 3<> keys
said ready
echo 'key 1e down' >&3; sleep 2; echo 'key 1e up' >&3; sleep 1
# Both at once: there is no time for it to repeat, however slow the host is.
printf 'key 1f down\nkey 1f up\nkey 1c down\nkey 1c up\n' >&3
said text
kill $system; wait $system || :
grep -a 'input: text' said.txt
# The slowest keyboard does it twice by then.
grep -aqE 'input: text "a{3,}s"' said.txt || { echo "keys: FAILED"; exit 1; }
if sed '1,/key 41 up/d' said.txt | grep -a 'key 41'; then echo "keys: FAILED, it repeats after its end"; exit 1; fi
echo "keys: all passed"
