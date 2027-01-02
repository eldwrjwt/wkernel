// The sessions as the session manager lists them: services in 0 and the console in 1. It counts
// them in a performance counter of its own, so that must work too.
typedef void *H;
typedef unsigned int U32;
typedef unsigned short W;
typedef struct { U32 id, pad; W *name; U32 state, pad2; } SESSION;
#define API __declspec(dllimport)
API int WTSEnumerateSessionsW(H, U32, U32, SESSION **, U32 *);
API int WTSQuerySessionInformationW(H, U32, U32, void **, U32 *);
API void WTSFreeMemory(void *);
API U32 GetLastError(void);
API void Sleep(U32);
API void ExitProcess(U32);
API H GetStdHandle(U32);
API int WriteFile(H, const void *, U32, U32 *, void *);

static int bad;
static void text(const char *s) { U32 n = 0, w; while (s[n]) n++; WriteFile(GetStdHandle(-11), s, n, &w, 0); }
static void hex(U32 v) { char b[11]; int i = 10; b[i] = 0; do b[--i] = "0123456789abcdef"[v & 15]; while (v >>= 4); text(b + i); }
static void check(int line, U32 got, U32 want) {
  if (got == want) return;
  bad++; text("line 0x"); hex(line); text(": "); hex(got); text(", not "); hex(want); text("\r\n");
}
#define IS(a, b) check(__LINE__, (U32)(a), (U32)(b))
enum { CONNECTED = 1, CONNECT_QUERY = 2, DISCONNECTED = 4, STATE = 8 };

void start(void) {
  SESSION *s = 0; U32 n = 0, *state; int ok;
  // The console may come after this program, or be on its way.
  for (int i = 0;; i++) {
    ok = WTSEnumerateSessionsW(0, 0, 1, &s, &n);
    if (ok && n == 2 && s[1].state == CONNECTED) break;
    // It stays like this while Windows 11 is set up, as nobody can sign in yet.
    if (ok && n == 2 && s[1].state == CONNECT_QUERY && i >= 150) break;
    if (i == 300) break;
    if (ok) WTSFreeMemory(s);
    Sleep(100);
  }
  IS(ok ? 0 : GetLastError(), 0); IS(n, 2);
  if (ok && n == 2) {
    IS(s[0].id, 0); IS(s[0].state, DISCONNECTED); IS(s[0].name[0], 'S');
    IS(s[1].id, 1); IS(s[1].state == CONNECTED || s[1].state == CONNECT_QUERY, 1); IS(s[1].name[0], 'C');
    for (U32 i = 0; i < n; i++) { IS(WTSQuerySessionInformationW(0, i, STATE, (void **)&state, &n), 1); IS(n, 4); IS(*state, s[i].state); n = 2; }
  }
  text(bad ? "FAILED\r\n" : "all passed\r\n");
  ExitProcess(bad);
}
