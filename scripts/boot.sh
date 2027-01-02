#!/bin/bash
# Starts Windows from $1, a directory with what is drive C:, which stays as it is: changes go to
# $2, a directory that may be new, and are there at the next start. The rest are options of
# wkernel, whose binary is $WKERNEL or target/debug/wkernel.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd); exe=$(realpath "${WKERNEL:-$here/target/debug/wkernel}"); image=$(realpath "$1")
mkdir -p "$2"; cd "$2"; shift 2
exec "$exe" "$@" --root "$image" --changes . 'C:\Windows\System32\smss.exe'
