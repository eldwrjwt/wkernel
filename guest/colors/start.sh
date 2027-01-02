#!/bin/bash
# start.sh COLORS.EXE DIR STATE [OPTION...]: starts Windows as scripts/boot.sh does, with the last
# arguments, and the program for whoever logs on.
set -eu
here=$(cd "$(dirname "$0")/../.." && pwd); program=$1 image=$2 state=$3; shift 3
mkdir -p "$state/up"; cp "$program" "$state/up/colors.exe"
exec "$here/scripts/boot.sh" "$image" "$state" \
  --set 'SOFTWARE\Microsoft\Windows\CurrentVersion\Run\colors=C:\colors.exe' "$@"
