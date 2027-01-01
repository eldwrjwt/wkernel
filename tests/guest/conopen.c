// Opens the console by its names: the share mode that is asked for does not matter there.
typedef void *H;
typedef unsigned int U32;
typedef unsigned short W;
#define API __declspec(dllimport)
API H CreateFileW(const W *, U32, U32, void *, U32, U32, H);
API H CreateConsoleScreenBuffer(U32, U32, void *, U32, void *);
API int GetConsoleMode(H, U32 *);
API int GetConsoleScreenBufferInfo(H, void *);
API int CloseHandle(H);
API U32 GetLastError(void);
API H GetStdHandle(U32);
API int WriteFile(H, const void *, U32, U32 *, void *);
API void ExitProcess(U32);

static int bad;
static void text(const char *s) { U32 n = 0, w; while (s[n]) n++; WriteFile(GetStdHandle(-11), s, n, &w, 0); }
static void hex(U32 v) { char b[12]; int i = 11; b[i] = 0; do b[--i] = "0123456789abcdef"[v & 15]; while (v >>= 4); text(b + i); }
static void check(int line, U32 got, U32 want) {
  if (got == want) return;
  bad++; text("line 0x"); hex(line); text(": "); hex(got); text(", not "); hex(want); text(", error "); hex(GetLastError()); text("\r\n");
}
#define IS(a, b) check(__LINE__, (U32)(a), (U32)(b))

void start(void) {
  U32 mode; short info[16];
  // Others have them open all the time, this program among them.
  for (U32 share = 0; share < 4; share++) {
    H in = CreateFileW(L"CONIN$", 0xC0000000, share, 0, 3, 0, 0), out = CreateFileW(L"CONOUT$", 0xC0000000, share, 0, 3, 0, 0);
    IS(in != (H)-1, 1); IS(GetConsoleMode(in, &mode), 1);
    IS(out != (H)-1, 1); IS(GetConsoleScreenBufferInfo(out, info), 1);
    CloseHandle(in); CloseHandle(out);
  }
  H own = CreateConsoleScreenBuffer(0xC0000000, 0, 0, 1, 0);
  IS(own != (H)-1, 1); IS(GetConsoleScreenBufferInfo(own, info), 1); CloseHandle(own);
  text(bad ? "conopen: FAILED\r\n" : "conopen: all passed\r\n");
  ExitProcess(bad);
}
