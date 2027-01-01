// Shows what arrives of the keyboard and the mouse at a window, as a program sees it. It is made
// to run in place of LogonUI.exe, on the desktop that gets input when nobody is logged on.
#include <stddef.h>
#include <stdint.h>

typedef void *H;
typedef uint16_t WCHAR;
typedef struct { int32_t x, y; } POINT;
typedef struct { H window; uint32_t message; uint64_t w; int64_t l; uint32_t time; POINT at; } MSG;
typedef struct {
  uint32_t size, style;
  int64_t (*proc)(H, uint32_t, uint64_t, int64_t);
  int extra_class, extra_window;
  H instance, icon, cursor, brush;
  const WCHAR *menu, *name;
  H small;
} CLASS;

#define API __declspec(dllimport)
typedef struct { uint16_t len, max; const WCHAR *buf; } STRING;
typedef struct { uint32_t len; H root; const STRING *name; uint32_t flags; void *sd, *qos; } ATTRIBUTES;
API int32_t NtOpenFile(H *, uint32_t, ATTRIBUTES *, uint64_t *, uint32_t, uint32_t);
API int32_t NtWriteFile(H, H, H, H, uint64_t *, const void *, uint32_t, void *, void *);
API int _vsnprintf(char *, size_t, const char *, __builtin_va_list);
API uint16_t RegisterClassExW(const CLASS *);
API H CreateWindowExW(uint32_t, const WCHAR *, const WCHAR *, uint32_t, int, int, int, int, H, H, H, void *);
API int64_t DefWindowProcW(H, uint32_t, uint64_t, int64_t);
API int GetMessageW(MSG *, H, uint32_t, uint32_t);
API int TranslateMessage(const MSG *);
API int64_t DispatchMessageW(const MSG *);
API int SetForegroundWindow(H);
API H SetFocus(H);
API H GetFocus(void);
API H GetForegroundWindow(void);
API int GetCursorPos(POINT *);
API int16_t GetAsyncKeyState(int);
API int16_t GetKeyState(int);
API int GetSystemMetrics(int);
API uint64_t SetTimer(H, uint64_t, uint32_t, void *);
API uint32_t GetRawInputDeviceList(void *, uint32_t *, uint32_t);

static H output;

// Writes to the standard output of the kernel.
static void say(const char *format, ...) {
  char b[256];
  uint64_t iosb[2];
  __builtin_va_list a;
  __builtin_va_start(a, format);
  int n = _vsnprintf(b, sizeof b, format, a);
  __builtin_va_end(a);
  NtWriteFile(output, 0, 0, 0, iosb, b, n, 0, 0);
}

static char text[64];
static unsigned length;

static void mouse(const char *what, uint64_t w, int64_t l) {
  POINT p = {-1, -1};
  int ok = GetCursorPos(&p);
  say("input: %s at %d,%d wheel %d keys %x; cursor %d,%d (%d), left %x right %x\n", what, (int16_t)l,
           (int16_t)(l >> 16), (int16_t)(w >> 16), (uint32_t)w & 0xFFFF, p.x, p.y, ok,
           GetAsyncKeyState(1) & 0xFFFF, GetAsyncKeyState(2) & 0xFFFF);
}

// What the system knows of the mouse, whether the window is told or not.
static void look(void) {
  static POINT last;
  static int buttons;
  POINT p = {-1, -1};
  GetCursorPos(&p);
  int b = (GetAsyncKeyState(1) >> 15 & 1) | (GetAsyncKeyState(2) >> 15 & 2);
  if (p.x != last.x || p.y != last.y || b != buttons) say("input: cursor %d,%d buttons %d\n", p.x, p.y, b);
  last = p;
  buttons = b;
}

static int64_t proc(H h, uint32_t m, uint64_t w, int64_t l) {
  switch (m) {
  case 0x100: case 0x101: case 0x104: case 0x105:
    say("input: key %x %s, code %x, async %x, state %x\n", (uint32_t)w, m & 1 ? "up" : "down",
             (uint32_t)(l >> 16) & 0x1FF, GetAsyncKeyState((int)w) & 0xFFFF, GetKeyState((int)w) & 0xFFFF);
    break;
  case 0x102:
    if (w == '\r') {
      text[length] = 0;
      say("input: text \"%s\"\n", text);
      length = 0;
    } else if (length < sizeof text - 1) {
      text[length++] = (char)w;
    }
    return 0;
  case 0x113: look(); return 0;
  case 0x200: mouse("move", w, l); return 0;
  case 0x201: mouse("left down", w, l); return 0;
  case 0x202: mouse("left up", w, l); return 0;
  case 0x204: mouse("right down", w, l); return 0;
  case 0x205: mouse("right up", w, l); return 0;
  case 0x20A: mouse("wheel", w, l); return 0;
  case 0x20E: mouse("tilt", w, l); return 0;
  case 7: say("input: focus\n"); break;
  case 8: say("input: no focus\n"); break;
  }
  return DefWindowProcW(h, m, w, l);
}

void start(void) {
  static const WCHAR path[] = u"\\Device\\HostOutput";
  STRING to = {sizeof path - 2, sizeof path, path};
  ATTRIBUTES a = {sizeof a, 0, &to, 0, 0, 0};
  uint64_t iosb[2];
  // To write, and wait until it is done.
  NtOpenFile(&output, 0x100002, &a, iosb, 3, 0x20);
  static const WCHAR name[] = u"wkinput";
  CLASS c = {.size = sizeof c, .proc = proc, .name = name};
  int width = GetSystemMetrics(0), height = GetSystemMetrics(1);
  uint32_t devices = 0;
  GetRawInputDeviceList(0, &devices, 16);
  uint16_t atom = RegisterClassExW(&c);
  // Topmost, a visible popup.
  H w = CreateWindowExW(8, name, name, 0x90000000, 0, 0, width, height, 0, 0, 0, 0);
  int front = SetForegroundWindow(w);
  SetFocus(w);
  SetTimer(w, 1, 50, 0);
  say("input: ready, class %x, window %p of %dx%d, in front %d (%p), focus %p, %d devices, mouse %d\n", atom, w,
           width, height, front, GetForegroundWindow(), GetFocus(), devices, GetSystemMetrics(19));
  MSG m;
  while (GetMessageW(&m, 0, 0, 0) > 0) {
    TranslateMessage(&m);
    DispatchMessageW(&m);
  }
}
