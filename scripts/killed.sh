#!/bin/bash
# What wkernel says when somebody else kills a process that Windows needs: $1 is the wkernel binary, $2 a new
# directory, $3 the root directory with Windows for this processor.
set -eu
exe=$(realpath "$1"); root=$(realpath "$3"); mkdir -p "$2"; cd "$2"
# The oldest is the system process, which Android would take first, and the next one the session manager.
for victim in 1 2; do
  "$exe" --clock --root "$root" --changes . 'C:\Windows\System32\smss.exe' < /dev/null > log 2>&1 & system=$!
  for i in $(seq 100); do sleep 0.1; ! grep -q 'starts: .*services.exe' log || break; done
  kill -KILL $(pgrep -P $system | sort -n | sed -n ${victim}p); code=0; wait $system || code=$?
  grep 'got SIGKILL' log && [ $code = 79 ] || { echo "killed: FAILED, $code"; exit 1; }
done
echo "killed: all passed"
