#!/bin/bash
# build.sh DIR: builds DIR/colors.exe. Needs the cross compiler x86_64-w64-mingw32-gcc in the path.
set -eu
here=$(cd "$(dirname "$0")" && pwd); mkdir -p "$1"
x86_64-w64-mingw32-gcc -O1 -Wall -Wextra -mwindows -static -s "$here/colors.c" -o "$1/colors.exe"
