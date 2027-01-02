#!/bin/bash
# build.sh DIR: fetches vkd3d-proton into DIR, builds its library for this system, and with it the core
# of a driver for Direct3D 12 and the core's tests, into DIR/out/native. There is no DLL of it yet.
#
# vkd3d-proton has the LGPL 2.1 and is no part of this repository; it is used as it is, without a change.
# The tests have it linked in, as the driver will: who passes one of these files on has to do what the
# LGPL 2.1 asks for. That is more than the Apache licence of the sources here; see README.md.
#
# Needs git, meson, ninja, glslang, widl, python3 and g++ in the path.
set -eu
here=$(cd "$(dirname "$0")" && pwd); mkdir -p "$1"; dir=$(cd "$1" && pwd)
version=v3.2 commit=16ff748bd71a8662ac993fdf66f79370357608c4
if [ ! -d "$dir/src" ]; then
  git clone -q --depth 1 --branch $version --recurse-submodules --shallow-submodules https://github.com/HansKristian-Work/vkd3d-proton.git "$dir/src"
fi
# The commit names its submodules, so this says what all of it is.
[ "$(git -C "$dir/src" rev-parse HEAD)" = $commit ] || { echo "vkd3d-proton is not $commit" >&2; exit 1; }
[ -z "$(git -C "$dir/src" status --porcelain)" ] || { echo "vkd3d-proton has been changed" >&2; exit 1; }
if [ ! -e "$dir/native/build.ninja" ]; then
  meson setup --buildtype release -Denable_tests=false "$dir/native" "$dir/src"
fi
ninja -j "${JOBS:-4}" -C "$dir/native"
mkdir -p "$dir/out/native"
# CHECK=1 has the compiler add its checks of memory and of undefined behaviour. The objects of the
# library are written in C, so it does not find the type of them that it would look for.
flags="-O2"; [ -z "${CHECK:-}" ] || flags="-O1 -g -fsanitize=address,undefined -fno-sanitize=vptr"
api="-isystem $dir/src/include -isystem $dir/native/include -isystem $dir/src/khronos/Vulkan-Headers/include"
libs="-Wl,--start-group $(find "$dir/native" -name '*.a' | tr '\n' ' ') -Wl,--end-group -ldl -lpthread"
for t in core_test draw_test; do
  g++ -std=c++20 -Wall -Wextra $flags $api "$here/"{create,core,shader,parts,$t}.cpp $libs -o "$dir/out/native/$t"
done
"$dir/out/native/core_test"
