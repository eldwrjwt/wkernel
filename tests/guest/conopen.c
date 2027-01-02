// Opens the console by its names: the share mode that is asked for does not matter there. And how
// long a console of its own stays: for its clients, not for who has only got handles to it.
typedef void *H;
typedef unsigned int U32;
typedef unsigned short W;
typedef unsigned long long U64;
typedef struct { U32 size, pad; W *names[3]; U32 rest[18]; H std[3]; } STARTUP;
typedef struct { H process, thread; U32 pid, tid; } CREATED;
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
API W *GetCommandLineW(void);
API U32 GetModuleFileNameW(H, W *, U32);
API int CreateProcessW(const W *, W *, void *, void *, int, U32, void *, const W *, void *, void *);
API int GetExitCodeProcess(H, U32 *);
API H OpenProcess(U32, int, U32);
API U32 WaitForSingleObject(H, U32);
API void Sleep(U32);
API U32 NtQueryInformationProcess(H, U32, void *, U32, U32 *);

static int bad;
static void text(const char *s) { U32 n = 0, w; while (s[n]) n++; WriteFile(GetStdHandle(-11), s, n, &w, 0); }
static void hex(U32 v) { char b[12]; int i = 11; b[i] = 0; do b[--i] = "0123456789abcdef"[v & 15]; while (v >>= 4); text(b + i); }
static void check(int line, U32 got, U32 want) {
  if (got == want) return;
  bad++; text("line 0x"); hex(line); text(": "); hex(got); text(", not "); hex(want); text(", error "); hex(GetLastError()); text("\r\n");
}
#define IS(a, b) check(__LINE__, (U32)(a), (U32)(b))

enum { DETACHED = 8, NO_WINDOW = 0x8000000, LAST = 'z' };
// This program again, which finds its part in the command line.
static H run(W part, U32 flags) {
  static W path[300], line[320]; int n = 0;
  GetModuleFileNameW(0, path, 300); line[n++] = '"'; for (int i = 0; path[i]; i++) line[n++] = path[i];
  line[n++] = '"'; line[n++] = ' '; line[n++] = '='; line[n++] = part; line[n] = 0;
  STARTUP s = {sizeof s}; CREATED c = {0}; IS(CreateProcessW(path, line, 0, 0, 1, flags, 0, 0, &s, &c), 1);
  return c.process;
}
static void part(W is) {
  U64 host = 0;
  if (is == LAST) { Sleep(3000); ExitProcess(0); }
  NtQueryInformationProcess((H)-1, 49, &host, 8, 0); run(LAST, is == 'd' ? DETACHED : 0); Sleep(200); ExitProcess(host & ~3);
}
// How long the host of a console outlives a client that leaves another process behind.
static void stays(W how, U32 want) {
  U32 pid = 0; H h = run(how, NO_WINDOW); WaitForSingleObject(h, -1); GetExitCodeProcess(h, &pid);
  h = OpenProcess(0x100000, 0, pid); IS(pid != 0, 1);
  // One that is to end soon may have done so already.
  if (!h && !want && GetLastError() == 87) return;
  IS(h != 0, 1); IS(WaitForSingleObject(h, 1500), want); IS(WaitForSingleObject(h, 8000), 0); CloseHandle(h);
}

void start(void) {
  U32 mode; short info[16];
  for (W *l = GetCommandLineW(); *l; l++) if (*l == '=') part(l[1]);
  // Others have them open all the time, this program among them.
  for (U32 share = 0; share < 4; share++) {
    H in = CreateFileW(L"CONIN$", 0xC0000000, share, 0, 3, 0, 0), out = CreateFileW(L"CONOUT$", 0xC0000000, share, 0, 3, 0, 0);
    IS(in != (H)-1, 1); IS(GetConsoleMode(in, &mode), 1);
    IS(out != (H)-1, 1); IS(GetConsoleScreenBufferInfo(out, info), 1);
    CloseHandle(in); CloseHandle(out);
  }
  H own = CreateConsoleScreenBuffer(0xC0000000, 0, 0, 1, 0);
  IS(own != (H)-1, 1); IS(GetConsoleScreenBufferInfo(own, info), 1); CloseHandle(own);
  stays('d', 0); stays('c', 0x102);
  text(bad ? "conopen: FAILED\r\n" : "conopen: all passed\r\n");
  ExitProcess(bad);
}
