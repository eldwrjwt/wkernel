#!/bin/bash
# build.sh DIR [x64|arm64]: fetches vkd3d-proton into DIR, builds its library, and with it wkgpu12.dll, a driver for
# Direct3D 12, into DIR/out. Builds and runs the tests of the driver's core on this system, in DIR/out/native.
#
# vkd3d-proton has the LGPL 2.1 and is no part of this repository; it is used as it is, without a change.
# The driver and the tests have it linked in: who passes one of these files on has to do what the
# LGPL 2.1 asks for. That is more than the Apache licence of the sources here; see README.md.
#
# Needs git, meson, ninja, glslang, python3, g++, widl and the cross compiler x86_64-w64-mingw32-g++ with its
# widl, x86_64-w64-mingw32-widl, in the path; for guests on ARM64 the same for aarch64, of llvm-mingw. Each
# processor needs a DIR of its own.
set -eu
case ${2:-x64} in x64) cpu=x86_64;; arm64) cpu=aarch64;; *) echo "x64 or arm64?" >&2; exit 2;; esac
cross=$cpu-w64-mingw32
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
wrap="-Wl,--wrap=vkd3d_get_env_var" # see settings.cpp
api="-isystem $dir/src/include -isystem $dir/native/include -isystem $dir/src/khronos/Vulkan-Headers/include"
libs="-Wl,--start-group $(find "$dir/native" -name '*.a' | tr '\n' ' ') -Wl,--end-group -ldl -lpthread"
for t in core_test draw_test; do
  g++ -std=c++20 -Wall -Wextra $flags $api "$here/"{create,settings,adapter,core,order,shader,parts,surface,views,$t}.cpp $libs $wrap -o "$dir/out/native/$t"
done
"$dir/out/native/core_test"

# The driver.
if [ ! -e "$dir/build/build.ninja" ]; then
  sed "s/x86_64/$cpu/g" "$dir/src/build-win64.txt" > "$dir/cross.txt"
  meson setup --cross-file "$dir/cross.txt" --buildtype release -Denable_tests=false "$dir/build" "$dir/src"
fi
ninja -j "${JOBS:-4}" -C "$dir/build"
warn="-std=c++20 -O2 -Wall -Wextra"
# What is made of its descriptions of interfaces is with the first library that needed it.
api="-isystem $dir/src/include -isystem $dir/build/libs/vkd3d-common/libvkd3d_common.a.p -isystem $dir/src/khronos/Vulkan-Headers/include"
for f in create adapter core order shader parts surface views windows; do $cross-g++ $warn -flto $api -c "$here/$f.cpp" -o "$dir/out/$f.obj"; done
$cross-g++ $warn -c "$here/settings.cpp" -o "$dir/out/settings.obj"
libs="-Wl,--start-group $(find "$dir/build/libs" "$dir/build/subprojects" -name '*.a' ! -name '*.dll.a' | tr '\n' ' ') -Wl,--end-group"
$cross-g++ $warn -flto -shared -static -s "$dir/out/"{create,adapter,core,order,shader,parts,surface,views,windows,settings}.obj $libs $wrap \
  -lgdi32 -ldxgi -lole32 -lversion -lpathcch -o "$dir/out/wkgpu12.dll"
$cross-g++ $warn -static -s "$here/guest_test.cpp" -o "$dir/out/guest_test12.exe" -ldxgi -ldxguid
$cross-g++ $warn -static -s "$here/window_test.cpp" -o "$dir/out/window_test12.exe" -ld3d12 -ldxgi -ldxguid
printf 'LIBRARY vulkan-1.dll\nEXPORTS\n  vkGetInstanceProcAddr = wrapped\n  lose_now\n' > "$dir/out/lose.def"
$cross-g++ $warn $api -shared -static -s "$here/lose.cpp" "$dir/out/lose.def" -o "$dir/out/lose.dll"
