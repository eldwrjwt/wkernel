#!/bin/bash
# Runs on an ARM64 host what vm.sh runs in a machine, in a root directory of its own: $1 is the time
# it gets in seconds, $2 a directory with inside.sh and what it needs, and $3 one with Windows, which
# is only read. Needs user namespaces.
set -eu
new=$(realpath "$2"); windows=$(realpath "$3"); export new windows
exec timeout -k 5 "$1" unshare -Urmpf --mount-proc bash -c '
  mount -t tmpfs root /mnt; cd /mnt; mkdir usr etc proc dev tmp win state files
  for d in bin sbin lib lib64; do [ ! -e /$d ] || ln -s usr/$d $d; done
  mount --rbind /usr usr; mount --rbind /etc etc; mount --rbind /proc proc; mount --rbind /dev dev; mount --bind "$new/files" files
  cp "$new/wkernel" "$new/inside.sh" .; mkdir state/up state/work
  mount -t overlay overlay -o lowerdir="$windows",upperdir=state/up,workdir=state/work,userxattr win
  exec chroot . /bin/bash /inside.sh' < /dev/null
