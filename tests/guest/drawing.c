// Drawing that gdi32 collects in the TEB instead of making a system call each: it has to be there
// after GdiFlush, before what is drawn later by a system call, and after a window procedure.
// Built for 64 and for 32 bits.
typedef void *H;
typedef unsigned short W;
typedef unsigned int U32;
typedef __INTPTR_TYPE__ P;
typedef struct { U32 size; int width, height; W planes, bits; U32 rest[6]; U32 colours[4]; } INFO;
typedef struct { int left, top, right, bottom; } RECT;
typedef struct { U32 style; P(__stdcall *proc)(H, U32, P, P); int extra[2]; H instance, icon, cursor, brush; const W *menu, *name; } CLASS;
#define API __declspec(dllimport)
API H __stdcall GetStdHandle(U32);
API int __stdcall WriteFile(H, const void *, U32, U32 *, void *);
API void __stdcall ExitProcess(U32);
API H __stdcall CreateCompatibleDC(H);
API H __stdcall CreateCompatibleBitmap(H, int, int);
API H __stdcall GetDC(H);
API H __stdcall CreateDIBSection(H, const INFO *, U32, U32 **, H, U32);
API H __stdcall SelectObject(H, H);
API int __stdcall PatBlt(H, int, int, int, int, U32);
API int __stdcall BitBlt(H, int, int, int, int, H, int, int, U32);
API U32 __stdcall SetBkColor(H, U32);
API int __stdcall ExtTextOutW(H, int, int, U32, const RECT *, const W *, U32, const int *);
API int __stdcall GdiFlush(void);
API W __stdcall RegisterClassW(const CLASS *);
API H __stdcall CreateWindowExW(U32, const W *, const W *, U32, int, int, int, int, H, H, H, void *);
API P __stdcall DefWindowProcW(H, U32, P, P);

enum { SIZE = 64, BLACKNESS = 0x42, COPY = 0xCC0020, OPAQUE = 2, CLIPPED = 4, PLAIN = 0x1000 };
// What is drawn on, and a copy of it that the program can read.
static H dc, copy;
static U32 *dots;
static int good, all;

static void check(int ok) { all++, good += !!ok; }
static U32 dot(int x, int y) { return dots[y * SIZE + x] & 0xFFFFFF; }

// A short text on a ground of a colour, 8 dots high and wide: of no
// special language: this is what gdi32 collects.
static void text(int x, int y, U32 ground) {
  RECT r = {x, y, x + 8, y + 8};
  SetBkColor(dc, ground);
  ExtTextOutW(dc, x, y, OPAQUE | CLIPPED | PLAIN, &r, L" ", 1, 0);
}

static void look(void) {
  BitBlt(copy, 0, 0, SIZE, SIZE, dc, 0, 0, COPY);
  GdiFlush();
}

static P __stdcall proc(H h, U32 m, P w, P l) {
  if (m == 1) text(48, 48, 0xFFFFFF);
  return DefWindowProcW(h, m, w, l);
}

void __stdcall start(void) {
  INFO info = {40, SIZE, -SIZE, 1, 32};
  dc = CreateCompatibleDC(0);
  copy = CreateCompatibleDC(0);
  // gdi32 collects nothing for bitmaps that the program can read itself.
  SelectObject(dc, CreateCompatibleBitmap(GetDC(0), SIZE, SIZE));
  SelectObject(copy, CreateDIBSection(0, &info, 0, &dots, 0, 0));
  // More than once: what is never taken out stays for good.
  for (int i = 0; i < 3; i++) {
    PatBlt(dc, 0, 0, SIZE, SIZE, BLACKNESS);
    text(8, 8, 0x0000FF);
    text(32, 0, 0xFFFFFF);
    look();
    check(dot(0, 0) == 0);
    check(dot(8, 8) == 0xFF0000 && dot(15, 15) == 0xFF0000 && dot(16, 16) == 0);
    check(dot(32, 0) == 0xFFFFFF);
    text(8, 8, 0x00FF00);
    BitBlt(dc, 24, 24, 8, 8, dc, 8, 8, COPY);
    look();
    check(dot(24, 24) == 0x00FF00);
  }
  CLASS c = {.proc = proc, .name = L"drawing"};
  RegisterClassW(&c);
  check(CreateWindowExW(0, L"drawing", 0, 0, 0, 0, 9, 9, 0, 0, 0, 0) != 0);
  look();
  check(dot(48, 48) == 0xFFFFFF);
  U32 n;
  int bits = sizeof(void *) * 8;
  char passed[] = "drawing 00: all passed\r\n", failed[] = "drawing 00: 00 of 00 FAILED\r\n";
  char *line = good == all ? passed : failed;
  line[8] += bits / 10, line[9] += bits % 10;
  failed[12] += (all - good) / 10, failed[13] += (all - good) % 10;
  failed[18] += all / 10, failed[19] += all % 10;
  WriteFile(GetStdHandle(-11), line, good == all ? sizeof passed - 1 : sizeof failed - 1, &n, 0);
  ExitProcess(good != all);
}
