#!/bin/bash
# test.sh DIR LIBVULKAN [ARGUMENTS]: runs draw_test, or $TEST, which build.sh has put into DIR, on the
# host's Vulkan. VK_DRIVER_FILES chooses a driver as usual.
set -eu
dir=$(cd "$1/out/native" && pwd); ln -sf "$(realpath "$2")" "$dir/libvulkan.so.1"; shift 2
export LD_LIBRARY_PATH="$dir" DXVK_WSI_DRIVER=GLFW
export DXVK_LOG_LEVEL="${DXVK_LOG_LEVEL:-error}" DXVK_LOG_PATH="${DXVK_LOG_PATH:-none}"
exec "$dir/${TEST:-draw_test}" "$@"
