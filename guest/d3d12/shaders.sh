#!/bin/bash
# shaders.sh DXC: makes shaders.h from shaders.hlsl. DXC is Microsoft's public compiler for Linux.
set -eu
here=$(cd "$(dirname "$0")" && pwd); dir=$(mktemp -d)
{
  echo "// Made by shaders.sh from shaders.hlsl, with DXC $("$1" --version | grep -o '[0-9.]*)' | tail -1 | tr -d ')')."
  echo "#pragma once"
  for s in vertex:vs pixel:ps hull:hs domains:ds geometry:gs compute:cs squares:vs views:ps cubes:ps writes:cs gathers:cs slopes:vs colored:ps whole:vs sees_depth:ps corners:vs mixed:ps; do
    "$1" -nologo -T "${s#*:}_6_0" -E "${s%:*}" -O3 -Qstrip_debug -Qstrip_reflect "$here/shaders.hlsl" -Fo "$dir/out" >&2
    echo "alignas(4) constexpr unsigned char ${s%:*}_shader[] = {"
    od -An -v -tu1 -w32 "$dir/out" | sed 's/  */,/g; s/^,//; s/$/,/'
    echo "};"
  done
} > "$dir/shaders.h"
mv "$dir/shaders.h" "$here/shaders.h"; rm -f "$dir/out"; rmdir "$dir"
