#!/bin/bash
# Starts Windows from $1, a directory with what is drive C:, which stays as it is: changes go to
# $2, a directory that may be new, and are there at the next start. The rest are options of
# wkernel, whose binary is $WKERNEL or target/debug/wkernel. When Windows wants to start again,
# that is done.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd); exe=$(realpath "${WKERNEL:-$here/target/debug/wkernel}"); image=$(realpath "$1")
mkdir -p "$2"; cd "$2"; shift 2

# Who ends this script means the system.
system='' over='' heard=''
for s in TERM INT HUP; do trap "over=1 heard=1; [ -z \"\$system\" ] || kill -$s \$system 2>/dev/null || :" $s; done
while :; do
  # In the background the shell would take the terminal and Ctrl+C away.
  (trap - TERM INT HUP QUIT; exec "$exe" "$@" --root "$image" --changes . 'C:\Windows\System32\smss.exe') <&0 & system=$!
  # A signal ends the wait, but not yet the system.
  while heard=''; code=0; wait $system || code=$?; [ -n "$heard" ]; do :; done
  [ $code = 75 ] || exit $code
  [ -z "$over" ] || exit 0
  echo "boot.sh: Windows starts again" >&2
done
