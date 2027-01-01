#!/bin/bash
# Runs the test driver in place of win32k: $1 is the wkernel binary, $2 the directory with the
# guests, $3 the root directory with Windows. 0 is success, anything else the number of the
# step in tests/guest/driver.c that failed.
set -eu
root=$(mktemp -d); trap 'rm -rf "$root"' EXIT
from=$(realpath "$3")/Windows; mkdir -p "$root/Windows/System32"
for f in "$from"/*; do [ "${f##*/}" = System32 ] || ln -s "$f" "$root/Windows/"; done
for f in "$from"/System32/*; do case ${f##*/} in win32k*) ;; *) ln -s "$f" "$root/Windows/System32/";; esac; done
cp "$2/driver.sys" "$root/Windows/System32/win32k.sys"
# Without this one the kernel looks for no drivers.
cp "$2/driver.sys" "$root/Windows/System32/win32kfull.sys"
cp "$2/load.exe" "$root/"
r=0; timeout -k 5 ${LIMIT:-50} "$1" --root "$root" 'C:\load.exe' || r=$?
echo "exit $r"; exit $r
