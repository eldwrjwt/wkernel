#!/usr/bin/env python3
"""Makes the table of files for wkernel's --files from what wimlib says of an image:

    wimlib-imagex dir install.wim INDEX --detailed | scripts/files.py TABLE
"""
import struct
import sys


def fnv(path):
    h = 0xCBF29CE484222325
    for b in path:
        h = (h ^ b) * 0x100000001B3 & 0xFFFFFFFFFFFFFFFF
    return h


def text(value):
    return value.strip()[1:-1]


entries, descriptors, path = {}, {}, None
for line in sys.stdin.buffer:
    key, _, value = line.decode().partition("= ")
    key = key.strip()
    if key == "Full Path":
        path, short, attributes, descriptor = text(value), "", 0, 0
    elif path is None:
        continue
    elif key == "Short Name":
        short = text(value)
        if short and ("~" not in short or len(short.encode()) > 12):
            sys.exit(f"{path}: the short name {short} has no ~ or is too long")
    elif key == "Attributes":
        attributes = int(value, 16)
    elif key == "Security Descriptor":
        descriptor = descriptors.setdefault(bytes.fromhex(value), len(descriptors) + 1)
    elif key == "Creation Time":
        h = fnv(path.lower().encode())
        if h in entries:
            sys.exit(f"{path}: another path has the same hash")
        entries[h] = struct.pack("<QII12sI", h, attributes, descriptor, short.encode(), 0)
        path = None
if not entries:
    sys.exit("no files")

at = 24 + 32 * len(entries) + 8 * len(descriptors)
places, data = b"", b""
for d in descriptors:
    places += struct.pack("<II", at + len(data), len(d))
    data += d + bytes(-len(d) % 4)
with open(sys.argv[1], "wb") as f:
    f.write(struct.pack("<8sIIQ", b"wkfiles1", len(entries), len(descriptors), at + len(data)))
    f.writelines(e for _, e in sorted(entries.items()))
    f.write(places + data)
print(f"{len(entries)} files, {len(descriptors)} descriptors")
