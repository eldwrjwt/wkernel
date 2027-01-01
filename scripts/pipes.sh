#!/bin/bash
# Runs the pipe tests: $1 is the wkernel binary, $2 the directory with the guests, $3 the root
# directory with Windows, $4 another test to run instead. They start themselves again or make
# files, so they have to be on C:.
set -eu
test=${4:-pipes}
root=$(mktemp -d); trap 'rm -rf "$root"' EXIT
ln -s "$(realpath "$3")/Windows" "$root/Windows"
cp "$2/$test.exe" "$root/"
# Standard input stays open and empty.
sleep 60 | { timeout -k 5 50 "$1" --root "$root" "C:\\$test.exe"; echo "exit $?"; pkill -P $$ sleep || true; }
