// A 32-bit process that ends with other threads at work: its library is told of that, by the only
// thread left, and its exit code stays. The library is built from this file too.
typedef void *H; typedef unsigned int U32; typedef unsigned short W;
#define API __declspec(dllimport)
API H GetStdHandle(U32);
API int WriteFile(H, const void *, U32, U32 *, void *);
API H LoadLibraryExW(const W *, H, U32);
API H CreateThread(void *, U32, void *, void *, U32, U32 *);
API U32 GetModuleFileNameW(H, W *, U32);
API H CreateFileMappingW(H, void *, U32, U32, U32, const W *);
API void *MapViewOfFile(H, U32, U32, U32, U32);
API int CreateProcessW(const W *, W *, void *, void *, int, U32, void *, const W *, void *, H *);
API U32 WaitForSingleObject(H, U32);
API int GetExitCodeProcess(H, U32 *);
API H GetProcessHeap(void);
API void *HeapAlloc(H, U32, U32);
API int HeapFree(H, U32, void *);
API U32 GetLastError(void);
API void Sleep(U32);
API void ExitProcess(U32);

static void text(const char *s) { U32 n = 0, w; while (s[n]) n++; WriteFile(GetStdHandle(-11), s, n, &w, 0); }
typedef volatile struct { U32 told, heap, turns; } SHARED;
static SHARED *shared(int *there) {
  H m = CreateFileMappingW((H)-1, 0, 4, 0, 4096, L"detach"); *there = GetLastError() == 183;
  return MapViewOfFile(m, 2, 0, 0, 0);
}

int library(H self, U32 reason, void *end) {
  int there;
  if (reason == 0 && end) {
    SHARED *s = shared(&there); U32 turns = s->turns; void *p = HeapAlloc(GetProcessHeap(), 0, 40000);
    s->heap = p && HeapFree(GetProcessHeap(), 0, p); Sleep(2);
    s->told += turns == s->turns ? 1 : 100;
  }
  return 1;
}

static U32 busy(void *p) {
  SHARED *s = p;
  for (;;) { HeapFree(GetProcessHeap(), 0, HeapAlloc(GetProcessHeap(), 0, 40000)); s->turns++; }
}

void start(void) {
  static W path[300]; static U32 info[17] = {sizeof info}; int there; U32 bad = 0, code; H made[4];
  SHARED *s = shared(&there);
  if (there) {
    if (!LoadLibraryExW(L"C:\\detached.dll", 0, 0)) ExitProcess(1);
    for (int i = 0; i < 4; i++) CreateThread(0, 0, busy, (void *)s, 0, 0);
    Sleep(5); ExitProcess(7);
  }
  GetModuleFileNameW(0, path, 300);
  for (int n = 0; n < 20 && !bad; n++) {
    s->told = s->heap = 0;
    if (!CreateProcessW(path, 0, 0, 0, 0, 0, 0, 0, info, made)) { bad++; break; }
    bad += WaitForSingleObject(made[0], 20000) != 0; GetExitCodeProcess(made[0], &code);
    bad += code != 7 || s->told != 1 || s->heap != 1;
  }
  text(bad ? "detach: FAILED\n" : "detach: all passed\n");
  ExitProcess(bad);
}
