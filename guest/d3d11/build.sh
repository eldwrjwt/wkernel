#!/bin/bash
# build.sh DIR [x64|arm64]: fetches DXVK into DIR and builds its d3d11.dll and dxgi.dll into DIR/out/dxvk, and
# into DIR/out the test triangle.exe and wkgpu.dll, a driver. Tests the driver's core
# here. DXVK has the licence of zlib and is no part of this repository. Needs git, meson, ninja,
# glslang, g++ and the cross compiler x86_64-w64-mingw32-g++ in the path, or aarch64-w64-mingw32-g++ of
# llvm-mingw for guests on ARM64. Each processor needs a DIR of its own.
set -eu
case ${2:-x64} in x64) cpu=x86_64;; arm64) cpu=aarch64;; *) echo "x64 or arm64?" >&2; exit 2;; esac
cross=$cpu-w64-mingw32
# What DXVK is built with for x86.
sse() { [ "$1" != x86_64 ] || echo "-msse3 -mfpmath=sse"; }
here=$(cd "$(dirname "$0")" && pwd); mkdir -p "$1"; dir=$(cd "$1" && pwd)
version=v2.6.2 commit=9d6f54a1ade20d1d27dd421024717a636f3d8c68
if [ ! -d "$dir/src" ]; then
  git clone -q --depth 1 --branch $version --recurse-submodules --shallow-submodules https://github.com/doitsujin/dxvk.git "$dir/src"
fi
# The commit names its submodules, so this says what all of it is.
[ "$(git -C "$dir/src" rev-parse HEAD)" = $commit ] || { echo "DXVK is not $commit" >&2; exit 1; }
git -C "$dir/src" checkout -q -- src; git -C "$dir/src" apply "$here/dxvk.patch"
if [ ! -d "$dir/build" ]; then
  sed "s/x86_64/$cpu/g" "$dir/src/build-win64.txt" > "$dir/cross.txt"
  meson setup --cross-file "$dir/cross.txt" --buildtype release \
    -Denable_d3d8=false -Denable_d3d9=false -Denable_d3d10=false --strip "$dir/build" "$dir/src"
fi
ninja -C "$dir/build" src/d3d11/d3d11.dll src/dxgi/dxgi.dll
mkdir -p "$dir/out/dxvk"
for f in d3d11 dxgi; do $cross-strip -o "$dir/out/dxvk/$f.dll" "$dir/build/src/$f/$f.dll"; done
$cross-g++ -O1 -Wall -static -s "$here/triangle.cpp" -o "$dir/out/triangle.exe" -lgdi32 -luser32
$cross-g++ -std=c++20 -O2 -Wall -Wextra -static -s "$here/guest_test.cpp" -o "$dir/out/guest_test.exe"
$cross-g++ -std=c++20 -O1 -Wall -Wextra -static -s "$here/window_test.cpp" -o "$dir/out/window_test.exe" -ld3d11 -ldxgi -ldxguid -lgdi32 -luser32
$cross-g++ -std=c++20 -O1 -Wall -Wextra -static -s "$here/share_test.cpp" -o "$dir/out/share_test.exe" -ld3d11 -ldxgi -ldxguid
# The driver. Its core sees Direct3D as DXVK declares it for systems that are not Windows.
warn="-std=c++20 -O2 -Wall -Wextra"
api="-isystem $dir/src/include/native/windows -isystem $dir/src/include/native/directx"
for f in core shader sharing; do $cross-g++ $warn -flto $api -c "$here/$f.cpp" -o "$dir/out/$f.obj"; done
# What knows the inside of DXVK is built as DXVK is.
inside="-std=c++17 -O2 -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers -DNOMINMAX \
  -I $here -I $dir/src/src -isystem $dir/src/include -isystem $dir/src/include/vulkan/include -isystem $dir/src/include/spirv/include"
for f in dxvk surface; do
  $cross-g++ $inside $(sse $cpu) -D_WIN32_WINNT=0xa00 -DDXVK_WSI_WIN32 -c "$here/$f.cpp" -o "$dir/out/$f.obj"
done
# All of DXVK's two libraries but for what makes them libraries; dxgi_format is in both.
parts=$(find "$dir/build/src/d3d11/d3d11.dll.p" "$dir/build/src/dxgi/dxgi.dll.p" -name '*.obj' \
  ! -name 'd3d11_main.*' ! -name 'dxgi_main.*' ! -name 'dxgi_format.*')
libs=$(find "$dir/build" -name '*.a' ! -name '*.dll.a')
$cross-g++ $warn -flto -shared -static -s "$dir/out/"{core,shader,sharing}.obj "$here/windows.cpp" "$dir/out/"{dxvk,surface}.obj \
  $parts -Wl,--start-group $libs -Wl,--end-group -lsetupapi -luser32 -lgdi32 -ladvapi32 -o "$dir/out/wkgpu.dll"
# DXVK and the core on this system. DXVK wants a library for windows; a small one stands in.
headless="$here/headless"; mkdir -p "$dir/out/native"
printf 'Name: glfw\nDescription: no windows\nVersion: 3\nCflags: -I%s\nLibs:\n' "$headless" > "$dir/out/native/glfw.pc"
if [ ! -e "$dir/native/build.ninja" ]; then
  PKG_CONFIG_PATH="$dir/out/native" meson setup --buildtype release \
    -Denable_d3d8=false -Denable_d3d9=false -Denable_d3d10=false "$dir/native" "$dir/src"
fi
ninja -j "${JOBS:-4}" -C "$dir/native" src/d3d11/libdxvk_d3d11.so.0.20602 src/dxgi/libdxvk_dxgi.so.0.20602
cp -P "$dir"/native/src/d3d11/libdxvk_d3d11.so* "$dir"/native/src/dxgi/libdxvk_dxgi.so* "$dir/out/native/" 2>/dev/null || true
gcc -O1 -Wall -Wextra -shared -fPIC -I "$headless" "$headless/glfw.c" -o "$dir/out/native/libglfw.so.3"
g++ $warn $api "$here/"{core,shader,sharing,core_test}.cpp -o "$dir/out/native/core_test"
g++ $warn $api "$here/"{core,shader,sharing,draw_test}.cpp -o "$dir/out/native/draw_test" \
  -L"$dir/out/native" -ldxvk_d3d11 -Wl,-rpath,'$ORIGIN'
# Presenting needs the inside of DXVK, so that is linked in as in the driver.
for f in dxvk surface present_test; do
  g++ $inside $(sse "$(uname -m)") -DDXVK_WSI_GLFW -isystem "$dir/src/include/native" $api -I "$headless" -c "$here/$f.cpp" -o "$dir/out/native/$f.o"
done
parts=$(find "$dir/native/src/d3d11/"*.p "$dir/native/src/dxgi/"*.p -name '*.o' ! -name 'd3d11_main.*' ! -name 'dxgi_main.*' ! -name 'dxgi_format.*')
g++ $warn $api "$here/"{core,shader,sharing}.cpp "$dir/out/native/"{dxvk,surface,present_test}.o $parts \
  -Wl,--start-group $(find "$dir/native" -name '*.a') -Wl,--end-group -ldl -o "$dir/out/native/present_test"
"$dir/out/native/core_test"
