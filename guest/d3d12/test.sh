#!/bin/bash
# test.sh DIR LIBVULKAN [ARGUMENTS]: runs draw_test, which build.sh has put into DIR, on the host's
# Vulkan. VK_DRIVER_FILES chooses a driver as usual.
set -eu
dir=$(cd "$1/out/native" && pwd); ln -sf "$(realpath "$2")" "$dir/libvulkan.so.1"; shift 2
export LD_LIBRARY_PATH="$dir${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export VKD3D_DEBUG="${VKD3D_DEBUG:-err}" VKD3D_SHADER_CACHE_PATH="${VKD3D_SHADER_CACHE_PATH:-0}"
exec "$dir/draw_test" "$@"
