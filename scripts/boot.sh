#!/bin/bash
# Starts Windows from $1, a directory with what is drive C:, which stays as it is: changes go to
# $2, a directory that may be new, and are there at the next start. The rest are options of
# wkernel, whose binary is $WKERNEL or target/debug/wkernel. Needs user namespaces.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd); exe=$(realpath "${WKERNEL:-$here/target/debug/wkernel}"); image=$(realpath "$1")
mkdir -p "$2/up" "$2/work" "$2/root"; cd "$2"; shift 2
export image exe
exec unshare -Urm bash -c 'mount -t overlay overlay -o lowerdir="$image",upperdir=up,workdir=work,userxattr root &&
  exec "$exe" "$@" --root root "C:\\Windows\\System32\\smss.exe"' boot "$@"
