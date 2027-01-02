#!/bin/bash
# Starts Windows like boot.sh, with the same arguments, and shows its screen in a window on this
# machine. Closing the window ends the system, which keeps its changes; when Windows starts again,
# there is a new one. The program for the window is $WINDOW or the one built in window/.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd); window=${WINDOW:-$here/window/target/release/wkernel-window}
[ -x "$window" ] || { echo "No $window. To build it: cargo build --release --manifest-path window/Cargo.toml" >&2; exit 1; }
mkdir -p "$2"; rm -f "$2/vnc.sock"
"$here/scripts/boot.sh" "$@" --vnc ./vnc.sock & system=$!
trap 'kill $system 2>/dev/null || true; wait $system || true' EXIT
while :; do
  until [ -S "$2/vnc.sock" ]; do kill -0 $system 2>/dev/null || { code=0; wait $system || code=$?; exit $code; }; sleep .1; done
  code=0; "$window" "$2/vnc.sock" || code=$?
  # 3: the system has ended, and not the window.
  [ $code = 3 ] || exit $code
done
