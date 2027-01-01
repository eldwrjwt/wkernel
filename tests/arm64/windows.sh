#!/bin/bash
# Packs a root directory with Windows for ARM64, $1, into the archive $2 for vm.sh. Once is enough.
set -eu
[ -e "$1/Windows/System32/ntdll.dll" ] || { echo "no Windows in $1"; exit 1; }
archive=$(realpath "$2"); mkdir -p "$archive.top/empty/win"; ln -sfn "$(realpath "$1")" "$archive.top/win"
# The directory first, then what is in it, by its name below the link.
{ cd "$archive.top/empty"; echo win | cpio -o -H newc --quiet
  cd "$archive.top"; find win/ -mindepth 1 -path win/Windows/WinSxS/Backup -prune -o -mindepth 1 -print | cpio -o -H newc --quiet; } > "$archive"
stat -c %s "$archive" > "$archive.size"
