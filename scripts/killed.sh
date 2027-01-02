#!/bin/bash
# What wkernel says when a process that Windows needs ends, or somebody else kills it: $1 is the wkernel binary, $2 a
# new directory, $3 the root directory with Windows for this processor, $4 the directory with the guests.
set -eu
exe=$(realpath "$1"); root=$(realpath "$3"); guests=$(realpath "$4"); mkdir -p "$2/up"; cd "$2"
cp "$guests/critical.exe" up/
for how in p:80 t:80 n:7; do
  code=0; "$exe" --root "$root" --changes . 'C:\critical.exe' ${how%:*} || code=$?
  [ $code = ${how#*:} ] || { echo "killed: FAILED, $how gives $code"; exit 1; }
done
# The oldest is the system process, which Android would take first, then come the session manager and csrss.exe.
for victim in 1 2 3; do
  "$exe" --clock --root "$root" --changes . 'C:\Windows\System32\smss.exe' < /dev/null > log 2>&1 & system=$!
  for i in $(seq 100); do sleep 0.1; ! grep -q 'starts: .*services.exe' log || break; done
  kill -KILL $(pgrep -P $system | sort -n | sed -n ${victim}p); code=0; wait $system || code=$?
  grep 'got SIGKILL' log && [ $code = 79 ] || { echo "killed: FAILED, $code"; exit 1; }
done
echo "killed: all passed"
