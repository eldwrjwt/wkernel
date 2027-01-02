// What the window tests of Direct3D 11 and 12 show, for window_test.py to read from pictures of the screen.
#pragma once
#include <stdint.h>

// Known to window_test.py too.
constexpr int LEFT = 20, TOP = 20, STEP_X = 340, STEP_Y = 260, WIDTH = 320, HEIGHT = 240, SMALL_WIDTH = 280, SMALL_HEIGHT = 200;
constexpr int DIGITS = 5, PIXEL = 8, AT = 16, PLATE_WIDTH = (DIGITS * 4 + 1) * PIXEL, PLATE_HEIGHT = 7 * PIXEL;

// The number of a frame, in rows that are so many pixels apart.
inline void draw_plate(uint32_t *rows, int pitch, uint32_t n) {
  // Three columns and five rows each, from the top left.
  static const uint16_t FONT[10] = {0x7B6F, 0x2C97, 0x73E7, 0x73CF, 0x5BC9, 0x79CF, 0x79EF, 0x7249, 0x7BEF, 0x7BCF};
  for (int y = 0; y < PLATE_HEIGHT; y++) for (int x = 0; x < PLATE_WIDTH; x++) {
    int row = y / PIXEL - 1, column = x / PIXEL - 1, digit = column / 4, rest = n;
    for (int i = digit; i < DIGITS - 1; i++) rest /= 10;
    bool on = row >= 0 && row < 5 && column >= 0 && column % 4 < 3 && FONT[rest % 10] >> (14 - row * 3 - column % 4) & 1;
    rows[y * pitch + x] = on ? 0xFFFFFFFF : 0xFF000000;
  }
}
// And its color.
inline void frame_color(float (&c)[4], uint32_t n) {
  for (uint32_t i = 0; i < 3; i++) c[i] = n % 3 == i ? 1.f : .2f;
  c[3] = 1;
}
