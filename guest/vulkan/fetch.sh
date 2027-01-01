#!/bin/bash
# Fetches the registry of Vulkan that the stubs are made from into $1, and makes them anew.
set -eu
here=$(cd "$(dirname "$0")" && pwd); mkdir -p "$1"
version=1.3.296 sum=cdc584c44fec9c6643f79742a65aead63b8f9c51c395ac8c4b54dc60817ffd61
[ -e "$1/vk.xml" ] || curl -sSfL -o "$1/vk.xml" "https://raw.githubusercontent.com/KhronosGroup/Vulkan-Headers/v$version/registry/vk.xml"
echo "$sum  $1/vk.xml" | sha256sum -c --quiet
python3 -I "$here/generate.py" "$1/vk.xml" "$here/../.."
