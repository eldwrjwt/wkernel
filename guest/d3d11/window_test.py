#!/usr/bin/env python3
"""window_test.py [--12] PICTURE...: reads the numbers of frames that window_test.exe, or window_test12.exe, shows
from PNG pictures of the screen, in the order in which they were taken. Each window must show a higher one in each picture."""
import sys
import zlib

LEFT, TOP, STEP_X, STEP_Y = 20, 20, 340, 260  # as in window_test.h
SIZES = [(320, 240), (280, 200)]
DIGITS, PIXEL, AT = 5, 8, 16
FONT = [0x7B6F, 0x2C97, 0x73E7, 0x73CF, 0x5BC9, 0x79CF, 0x79EF, 0x7249, 0x7BEF, 0x7BCF]
NAMES, MODELS = ["default", "WARP", "no screen"], ["flip", "blt"]
if sys.argv[1:2] == ["--12"]:
    NAMES, MODELS = ["GPU", "WARP"], ["discard", "sequential"]
    del sys.argv[1]


def load(path):
    """Width, and for each row its pixels as (r, g, b)."""
    data = open(path, "rb").read()
    at, packed = 8, b""
    while at < len(data):
        size, kind = int.from_bytes(data[at:at + 4], "big"), data[at + 4:at + 8]
        body = data[at + 8:at + 8 + size]
        if kind == b"IHDR":
            width, height = int.from_bytes(body[:4], "big"), int.from_bytes(body[4:8], "big")
            step = {2: 3, 6: 4}[body[9]]
        elif kind == b"IDAT":
            packed += body
        at += size + 12
    raw, rows, above = zlib.decompress(packed), [], bytes(width * step)
    for y in range(height):
        start = y * (width * step + 1)
        kind, row = raw[start], bytearray(raw[start + 1:start + 1 + width * step])
        for x in range(len(row)) if kind else ():
            a, b = row[x - step] if x >= step else 0, above[x]
            c = above[x - step] if x >= step else 0
            if kind == 4:
                p = a + b - c
                guess = min((abs(p - a), 0, a), (abs(p - b), 1, b), (abs(p - c), 2, c))[2]
            else:
                guess = (0, a, b, (a + b) // 2)[kind]
            row[x] = row[x] + guess & 255
        rows.append(row)
        above = row
    return lambda x, y: tuple(rows[y][x * step:x * step + 3])


def number(pixel, x, y):
    """The number in the window at that place, None if there is none, and its color."""
    n = 0
    for digit in range(DIGITS):
        bits = 0
        for i in range(15):
            p = pixel(x + AT + (1 + digit * 4 + i % 3) * PIXEL + PIXEL // 2, y + AT + (1 + i // 3) * PIXEL + PIXEL // 2)
            if p not in ((0, 0, 0), (255, 255, 255)):
                return None
            bits = bits << 1 | (p[0] == 255)
        if bits not in FONT:
            return None
        n = n * 10 + FONT.index(bits)
    color = pixel(x + 4, y + 4)
    return n if color.index(max(color)) == n % 3 else None


def size(pixel, x, y):
    """The size of the window, by its own color at its last pixels and another behind them."""
    color = pixel(x + 4, y + 4)
    for w, h in SIZES:
        if pixel(x + w - 1, y + h - 1) == color and pixel(x + w, y + 4) != color and pixel(x + 4, y + h) != color:
            return f"{w}x{h}"
    return "?"


pictures = [load(p) for p in sys.argv[1:]]
bad = not pictures
for column, name in enumerate(NAMES):
    both = [[(number(p, x, y), size(p, x, y)) for p in pictures]
            for x in [LEFT + column * STEP_X] for y in (TOP, TOP + STEP_Y)]
    if column == 2 and all(n is None for seen in both for n, _ in seen):
        print(f"{name:9} nothing seen")
        continue
    for model, seen in zip(MODELS, both):
        numbers = [n for n, _ in seen]
        good = None not in numbers and all(a < b for a, b in zip(numbers, numbers[1:])) and seen[-1][1] == "280x200"
        bad |= not good
        print(f"{name:9} {model:{max(map(len, MODELS))}} {'ok    ' if good else 'FAILED'}", *(f"{n}/{s}" for n, s in seen))
sys.exit(bad)
