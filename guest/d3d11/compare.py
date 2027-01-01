#!/usr/bin/env python3
"""compare.py PICTURE [OTHER]: compares what triangle.exe has drawn with OTHER, or else with the
picture that the rules of Direct3D ask for: a pixel belongs to the triangle if its middle does,
with the corners rounded to 1/256 of a pixel, and its color is interpolated there."""
import struct
import sys
from fractions import Fraction


def load(name):
    with open(name, "rb") as f:
        b = f.read()
    w, h = struct.unpack_from("<2I", b)
    assert len(b) == 8 + 4 * w * h, name
    return w, h, b[8:]


def expected(w, h):
    at = [(0, 0.9, (1, 0, 0)), (0.9, -0.8, (0, 1, 0)), (-0.9, -0.8, (0, 0, 1))]
    def fixed(v):
        return Fraction(round(v * 256), 256)
    c = [(fixed((x * 0.9 + 1) / 2 * w), fixed((1 - y * 0.9) / 2 * h), col) for x, y, col in at]
    def side(a, b, x, y):
        return (b[0] - a[0]) * (y - a[1]) - (b[1] - a[1]) * (x - a[0])
    def inside(a, b, e):
        # On an edge: only if that is a top or a left one. Corners are clockwise, and y goes down.
        return e > 0 or e == 0 and (b[1] < a[1] or b[1] == a[1] and b[0] > a[0])
    whole = side(c[0], c[1], c[2][0], c[2][1])
    out = bytearray()
    for j in range(h):
        for i in range(w):
            x, y = i + Fraction(1, 2), j + Fraction(1, 2)
            e = [side(c[(k + 1) % 3], c[(k + 2) % 3], x, y) for k in range(3)]
            rgb = (0.1, 0.2, 0.3)
            if all(inside(c[(k + 1) % 3], c[(k + 2) % 3], e[k]) for k in range(3)):
                rgb = [float(sum(e[k] * c[k][2][n] for k in range(3)) / whole) for n in range(3)]
            out += bytes([round(rgb[2] * 255), round(rgb[1] * 255), round(rgb[0] * 255), 255])
    return bytes(out)


w, h, a = load(sys.argv[1])
b = load(sys.argv[2])[2] if len(sys.argv) > 2 else expected(w, h)
worst = [max(abs(p - q) for p, q in zip(a[i:i + 4], b[i:i + 4])) for i in range(0, len(a), 4)]
off = [i for i, d in enumerate(worst) if d > 1]
exact = sum(d == 0 for d in worst)
drawn = sum(a[i:i + 4] != a[:4] for i in range(0, len(a), 4))
print(f"{len(worst)} pixels, {drawn} in the triangle: {exact} the same, {len(worst) - exact - len(off)} off by one, {len(off)} by more")
for i in off[:5]:
    print(f"  at {i % w}, {i // w}: {a[4 * i:4 * i + 4].hex()} and not {b[4 * i:4 * i + 4].hex()}")
sys.exit(bool(off) or drawn < 1000)
