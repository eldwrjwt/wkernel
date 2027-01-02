// System call stubs of a process that does not run yet: they are as in the file, and who made the
// process may put others in their place. With an argument it is that process.
typedef void *H;
typedef unsigned int U32;
typedef unsigned long long U64;
typedef unsigned short W;
typedef unsigned char B;
typedef struct { U32 cb, pad; U64 a[3]; U32 b[8]; W c, d; U32 e; U64 f, std[3]; } START;
typedef struct { H process, thread; U32 pid, tid; } MADE;
#define API __declspec(dllimport)
API int CreateProcessW(const W *, W *, void *, void *, int, U32, void *, const W *, START *, MADE *);
API H GetModuleHandleW(const W *);
API void *GetProcAddress(H, const char *);
API H CreateFileW(const W *, U32, U32, void *, U32, U32, H);
API int ReadFile(H, void *, U32, U32 *, void *);
API U32 SetFilePointer(H, int, int *, U32);
API int ReadProcessMemory(H, const void *, void *, U64, U64 *);
API int WriteProcessMemory(H, void *, const void *, U64, U64 *);
API int VirtualProtectEx(H, void *, U64, U32, U32 *);
API U32 ResumeThread(H);
API U32 WaitForSingleObject(H, U32);
API int GetExitCodeProcess(H, U32 *);
API int NtYieldExecution(void);
API int NtQueryPerformanceCounter(U64 *, U64 *);
API const W *GetCommandLineW(void);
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
#define SIZE 24
#define OURS 0x1234567
static B *module;
static U32 at32(const B *p) { return *(const U32 *)p; }
// Reads the code of a function from the file.
static void from_file(const B *f, B *to) {
  static B head[4096]; U32 n, rva = (U32)(f - module);
  H h = CreateFileW(L"C:\\Windows\\System32\\ntdll.dll", 0x80000000, 7, 0, 3, 0, 0);
  ReadFile(h, head, sizeof head, &n, 0);
  const B *pe = head + at32(head + 60), *s = pe + 24 + *(const W *)(pe + 20);
  for (int i = *(const W *)(pe + 6); i--; s += 40)
    if (rva - at32(s + 12) < at32(s + 8)) { SetFilePointer(h, rva - at32(s + 12) + at32(s + 20), 0, 0); ReadFile(h, to, SIZE, &n, 0); IS(n, SIZE); }
  CloseHandle(h);
}
static MADE child(const W *how) {
  static START s; MADE m = {0}; static W line[40]; int i = 0;
  for (const W *p = L"C:\\stubs.exe "; *p; p++) line[i++] = *p;
  while ((line[i] = *how++)) i++;
  s.cb = sizeof s; IS(CreateProcessW(0, line, 0, 0, 0, 4, 0, 0, &s, &m), 1); return m;
}
static U32 end(MADE m) { U32 c = 0; IS(ResumeThread(m.thread), 1); IS(WaitForSingleObject(m.process, 20000), 0); GetExitCodeProcess(m.process, &c); CloseHandle(m.process); CloseHandle(m.thread); return c; }

void start(void) {
  const W *c = GetCommandLineW(); U64 t = 0;
  while (*c && *c != ' ') c++;
  while (*c == ' ') c++;
  // The child tells what two functions return to it.
  if (*c) ExitProcess(NtQueryPerformanceCounter(&t, 0) == 0 && t ? NtYieldExecution() : 1);
  module = GetModuleHandleW(L"ntdll.dll");
  B *yield = GetProcAddress(module, "NtYieldExecution"), *counter = GetProcAddress(module, "NtQueryPerformanceCounter");
  B file[SIZE], there[SIZE]; U64 n; U32 old;
  B *both[] = {yield, counter};
  MADE m = child(L"plain");
  for (int i = 0; i < 2; i++) {
    from_file(both[i], file); IS(ReadProcessMemory(m.process, both[i], there, SIZE, &n), 1);
    for (int k = 0; k < SIZE; k++) IS(there[k], file[k]);
  }
  U32 plain = end(m); IS(plain == 0 || plain == 0x40000024, 1);
  // One of them replaced: the others go on as ever, and the page is as it was left.
  for (int writable = 0; writable < 2; writable++) {
#ifdef __aarch64__
    B code[] = {0xE0, 0xAC, 0x88, 0x52, 0x60, 0x24, 0xA0, 0x72, 0xC0, 0x03, 0x5F, 0xD6};
#else
    B code[] = {0xB8, 0x67, 0x45, 0x23, 0x01, 0xC3};
#endif
    m = child(L"patched");
    IS(VirtualProtectEx(m.process, yield, sizeof code, 0x40, &old), 1); IS(old, 0x20);
    IS(WriteProcessMemory(m.process, yield, code, sizeof code, &n), 1);
    if (!writable) IS(VirtualProtectEx(m.process, yield, sizeof code, old, &old), 1);
    IS(end(m), OURS);
  }
  text(bad ? "stubs: FAILED\r\n" : "stubs: all passed\r\n");
  ExitProcess(bad);
}
