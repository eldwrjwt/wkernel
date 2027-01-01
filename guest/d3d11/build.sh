#!/bin/bash
# build.sh DIR: fetches DXVK into DIR and builds its d3d11.dll and dxgi.dll into DIR/out/dxvk, and
# into DIR/out the test triangle.exe and wkgpu.dll, the beginning of a driver. Tests the driver's core
# here. DXVK has the licence of zlib and is no part of this repository. Needs git, meson, ninja,
# glslang, g++ and the cross compiler x86_64-w64-mingw32-g++ in the path.
set -eu
here=$(cd "$(dirname "$0")" && pwd); mkdir -p "$1"; dir=$(cd "$1" && pwd)
version=v2.6.2 commit=9d6f54a1ade20d1d27dd421024717a636f3d8c68
if [ ! -d "$dir/src" ]; then
  git clone -q --depth 1 --branch $version --recurse-submodules --shallow-submodules https://github.com/doitsujin/dxvk.git "$dir/src"
fi
# The commit names its submodules, so this says what all of it is.
[ "$(git -C "$dir/src" rev-parse HEAD)" = $commit ] || { echo "DXVK is not $commit" >&2; exit 1; }
git -C "$dir/src" checkout -q -- src; git -C "$dir/src" apply "$here/dxvk.patch"
if [ ! -d "$dir/build" ]; then
  meson setup --cross-file "$dir/src/build-win64.txt" --buildtype release \
    -Denable_d3d8=false -Denable_d3d9=false -Denable_d3d10=false --strip "$dir/build" "$dir/src"
fi
ninja -C "$dir/build" src/d3d11/d3d11.dll src/dxgi/dxgi.dll
mkdir -p "$dir/out/dxvk"
for f in d3d11 dxgi; do x86_64-w64-mingw32-strip -o "$dir/out/dxvk/$f.dll" "$dir/build/src/$f/$f.dll"; done
x86_64-w64-mingw32-g++ -O1 -Wall -static -s "$here/triangle.cpp" -o "$dir/out/triangle.exe" -lgdi32 -luser32
# The driver, and its core on this system.
warn="-std=c++17 -O2 -Wall -Wextra"
x86_64-w64-mingw32-g++ $warn -flto -shared -static -s "$here/core.cpp" "$here/windows.cpp" -o "$dir/out/wkgpu.dll"
g++ $warn "$here/core.cpp" "$here/core_test.cpp" -o "$dir/out/core_test"
"$dir/out/core_test"
