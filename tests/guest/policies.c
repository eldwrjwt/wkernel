// What a process may not do by a policy of its own or of its creator: make new code, call win32k,
// start others, and use handles that it does not have. Each is set from inside and at the start, and none can be taken back.
typedef void *H;
typedef unsigned int U32;
typedef unsigned short W;
typedef unsigned long long U64;
typedef int NT;
typedef struct { U32 size; W *r, *desktop, *title; U32 x, y, w, h, cx, cy, fill, flags; W show, n; void *p; H in, out, err; void *list; } SI;
typedef struct { H process, thread; U32 pid, tid; } PI;
#define API __declspec(dllimport)
API NT NtSetInformationProcess(H, U32, void *, U32);
API NT NtQueryInformationProcess(H, U32, void *, U32, U32 *);
API NT NtSetInformationThread(H, U32, void *, U32);
API NT NtAllocateVirtualMemory(H, void **, U64, U64 *, U32, U32);
API NT NtProtectVirtualMemory(H, void **, U64 *, U32, U32 *);
API NT NtCreateSection(H *, U32, void *, U64 *, U32, U32, H);
API NT NtMapViewOfSection(H, H, void **, U64, U64, U64 *, U64 *, U32, U32, U32);
API NT NtClose(H);
API NT NtSetEvent(H, U32 *);
API NT NtCreateEvent(H *, U32, void *, U32, U32);
API H AddVectoredExceptionHandler(U32, int (*)(U32 **));
API H LoadLibraryExW(const W *, H, U32);
API void *GetProcAddress(H, const char *);
API const W *GetCommandLineW(void);
API U32 GetModuleFileNameW(H, W *, U32);
API int CreateProcessW(const W *, W *, void *, void *, int, U32, void *, const W *, SI *, PI *);
API int InitializeProcThreadAttributeList(void *, U32, U32, U64 *);
API int UpdateProcThreadAttribute(void *, U32, U64, void *, U64, void *, void *);
API H CreateFileW(const W *, U32, U32, void *, U32, U32, H);
API U32 WaitForSingleObject(H, U32);
API int GetExitCodeProcess(H, U32 *);
API int TerminateProcess(H, U32);
API U32 GetLastError(void);
API H GetStdHandle(U32);
API int WriteFile(H, const void *, U32, U32 *, void *);
API void ExitProcess(U32);

#define ME ((H)-1)
enum { INVALID = 0xC000000D, DENIED = 0xC0000022, NO_CODE = 0xC0000604, NO_SERVICE = 0xC000001C, LATE = 0xC0000189, NO_CHILD = 367, NO_HANDLE = 0xC0000008 };
enum { CODE = 2, HANDLES = 3, WINDOWS = 4, CHILDREN = 13 };
enum { ALONE = 1, HEIR, STRICT, DEAF };
static int bad;
static void text(const char *s) { U32 n = 0, d; while (s[n]) n++; WriteFile(GetStdHandle(-11), s, n, &d, 0); }
static void hex(U64 v) { char s[20] = " 0x"; int i = 3, k = 60; while (k && !(v >> k)) k -= 4; for (; k >= 0; k -= 4) s[i++] = "0123456789abcdef"[v >> k & 15]; s[i] = 0; text(s); }
static void check(int line, U64 got, U64 want) { if (got != want) { bad++; text("line"); hex(line); text(":"); hex(got); text(", not"); hex(want); text("\r\n"); } }
#define IS(a, b) check(__LINE__, (U32)(a), (U32)(b))

static NT set(H p, U32 policy, U32 flags) { U32 v[2] = {policy, flags}; return NtSetInformationProcess(p, 52, v, 8); }
static U32 get(U32 policy) { U32 v[2] = {policy, 99}; IS(NtQueryInformationProcess(ME, 52, v, 8, 0), 0); return v[1]; }
static NT exempt(U32 yes) { return NtSetInformationThread((H)-2, 42, &yes, 4); }
static NT take(void **at, U32 kind, U32 protect) { U64 n = 0x2000; if (kind & 0x2000) *at = 0; return NtAllocateVirtualMemory(ME, at, 0, &n, kind, protect); }
static NT turn(void *at, U32 protect) { U64 n = 0x1000; U32 old; return NtProtectVirtualMemory(ME, &at, &n, protect, &old); }
static NT view(U32 protect) { H s; U64 n = 0x1000, all = 0; void *at = 0; IS(NtCreateSection(&s, 0xF001F, 0, &n, 0x40, 0x8000000, 0), 0); return NtMapViewOfSection(s, ME, &at, 0, 0, 0, &all, 2, 0, protect); }

// Runs itself as another kind, and says what came of it or why it did not start.
static U32 run(U32 kind, U64 *policies, U32 *children, H *process) {
  static W self[80], line[100]; static U64 list[40]; SI si = {sizeof si}; PI pi; U64 n = sizeof list; U32 code = 99, k = 0;
  GetModuleFileNameW(0, self, 80); while (self[k]) { line[k] = self[k]; k++; } line[k++] = ' '; line[k++] = '#'; line[k++] = '0' + kind; line[k] = 0;
  IS(InitializeProcThreadAttributeList(list, 2, 0, &n), 1);
  if (policies) IS(UpdateProcThreadAttribute(list, 0, 0x20007, policies, 16, 0, 0), 1);
  if (children) IS(UpdateProcThreadAttribute(list, 0, 0x2000E, children, 4, 0, 0), 1);
  si.list = list; si.flags = 0x100; si.in = si.out = si.err = GetStdHandle(-11);
  if (!CreateProcessW(self, line, 0, 0, 1, 0x80000 | (process ? 4 : 0), 0, 0, &si, &pi)) return GetLastError();
  if (process) { *process = pi.process; return 0; }
  IS(WaitForSingleObject(pi.process, 20000), 0); GetExitCodeProcess(pi.process, &code); return code;
}

static void no_code(void *data, void *code) {
  void *at;
  IS(take(&at, 0x3000, 0x40), NO_CODE); IS(take(&at, 0x3000, 0x10), NO_CODE); IS(take(&at, 0x2000, 0x20), NO_CODE); IS(take(&at, 0x3000, 4), 0);
  IS(take(&at, 0x1000, 0x40), NO_CODE); IS(take(&at, 0x1000, 2), 0);
  if (data) { IS(turn(data, 0x20), NO_CODE); IS(turn(data, 0x40), NO_CODE); IS(turn(data, 2), 0); IS(turn(data, 4), 0); }
  if (code) { IS(turn(code, 0x40), NO_CODE); IS(turn(code, 0x10), 0); IS(turn(code, 0x20), 0); IS(turn(code, 4), 0); IS(turn(code, 0x20), NO_CODE); }
  IS(view(0x20), NO_CODE); IS(view(4), 0);
  // What is in a file made for it is no new code.
  IS(LoadLibraryExW(L"version.dll", 0, 0) != 0, 1);
}
static void no_windows(void) {
  H m = LoadLibraryExW(L"win32u.dll", 0, 0); NT (*other)(U64, U64, U64) = GetProcAddress(m, "NtGdiDdDDICreateDevice"); U64 (*ancestor)(U64, U64, U64) = GetProcAddress(m, "NtUserGetAncestor");
  IS(other(0, 0, 0), NO_SERVICE); IS(ancestor(0x10010, 1, 0), 0); IS(LoadLibraryExW(L"user32.dll", 0, 0), 0);
}

static U32 raised;
static int seen(U32 **e) { if (*e[0] != NO_HANDLE) return 0; raised++; return -1; }
// What a call returns that has raised an exception: on ARM64 ntdll.dll leaves there what the exception has.
#ifdef __aarch64__
#define WRONG(call) do { U32 is = (U32)(call); if (!strict) IS(is, NO_HANDLE); } while (0)
#else
#define WRONG(call) IS(call, NO_HANDLE)
#endif
// Each raises an exception, and returns all the same, but for what can be no handle or is one of another kind.
static void handles(U32 strict) {
  H e, s; U64 n = 0x1000; raised = 0;
  IS(NtCreateEvent(&e, 0x1F0003, 0, 0, 0), 0); IS(NtSetEvent(e, 0), 0); IS(NtCreateSection(&s, 0xF001F, 0, &n, 4, 0x8000000, 0), 0); IS(NtSetEvent(s, 0), 0xC0000024); IS(NtClose(s), 0);
  IS(NtClose(0), NO_HANDLE); IS(NtClose(ME), 0); IS(NtClose(e), 0); IS(raised, 0);
  WRONG(NtClose(e)); IS(raised, strict); WRONG(NtSetEvent((H)0x77778, 0)); IS(raised, 2 * strict);
  WRONG(NtSetEvent((H)-0x1230, 0)); IS(raised, 3 * strict);
}

static void within(U32 kind) {
  if (kind == ALONE) { IS(get(CODE), 1); IS(get(WINDOWS), 1); IS(get(CHILDREN), 0); IS(get(HANDLES), 3); handles(1); no_code(0, 0); no_windows(); IS(set(ME, CODE, 0), DENIED); IS(set(ME, WINDOWS, 0), DENIED); IS(run(HEIR, 0, 0, 0), 0); }
  // Only that about windows goes on to the next.
  if (kind == HEIR) { void *at; IS(get(CODE), 0); IS(get(WINDOWS), 1); IS(take(&at, 0x3000, 0x40), 0); no_windows(); }
  if (kind == STRICT) { IS(get(CHILDREN), 1); IS(run(HEIR, 0, 0, 0), NO_CHILD); U32 leave = 2; IS(run(HEIR, 0, &leave, 0), NO_CHILD); IS(set(ME, CHILDREN, 0), DENIED); }
  ExitProcess(bad);
}

void start(void) {
  AddVectoredExceptionHandler(1, seen);
  for (const W *c = GetCommandLineW(); *c; c++) if (*c == '#') within(c[1] - '0');
  U64 both[2] = {1ull << 36 | 1ull << 28 | 1ull << 24}; U32 none = 1; void *data, *code, *at; H other;
  IS(run(ALONE, both, 0, 0), 0); IS(run(STRICT, 0, &none, 0), 0);

  IS(take(&data, 0x3000, 4), 0); IS(take(&code, 0x3000, 0x40), 0); IS(turn(code, 0x20), 0);
  IS(get(CODE), 0); IS(set(ME, CODE, 2), INVALID); IS(set(ME, CODE, 0x10), INVALID); IS(exempt(1), DENIED);
  IS(set(ME, CODE, 3), 0); IS(get(CODE), 3);
  IS(exempt(1), 0); IS(take(&at, 0x3000, 0x40), 0); IS(exempt(0), 0); IS(exempt(2), INVALID);
  no_code(data, code);
  IS(set(ME, CODE, 1), 0); IS(get(CODE), 1); IS(exempt(1), DENIED); IS(set(ME, CODE, 3), DENIED); IS(set(ME, CODE, 0), DENIED);

  handles(0); IS(get(HANDLES), 0); IS(set(ME, HANDLES, 1), INVALID); IS(set(ME, HANDLES, 2), INVALID); IS(set(ME, HANDLES, 0), 0);
  IS(set(ME, HANDLES, 3), 0); IS(get(HANDLES), 3); handles(1); IS(set(ME, HANDLES, 0), DENIED); IS(set(ME, HANDLES, 3), 0);

  // For another one only the first can be set, and it keeps its maker out as well.
  IS(run(DEAF, 0, 0, &other), 0); IS(set(other, WINDOWS, 1), INVALID); IS(set(other, CHILDREN, 1), INVALID); IS(set(other, CODE, 1), 0);
  U64 n = 0x1000; at = 0; IS(NtAllocateVirtualMemory(other, &at, 0, &n, 0x3000, 0x40), NO_CODE); IS(NtAllocateVirtualMemory(other, &at, 0, &n, 0x3000, 4), 0); IS(TerminateProcess(other, 0), 1);

  // Who has made windows is too late.
  IS(set(ME, WINDOWS, 0x10), INVALID); IS(LoadLibraryExW(L"user32.dll", 0, 0) != 0, 1); IS(set(ME, WINDOWS, 1), LATE); IS(get(WINDOWS), 0);

  IS(set(ME, CHILDREN, 8), INVALID); IS(set(ME, CHILDREN, 4), INVALID); IS(run(DEAF, both, 0, 0), 0);
  IS(set(ME, CHILDREN, 2), 0); IS(get(CHILDREN), 2); IS(run(DEAF, 0, 0, &other), 0); IS(TerminateProcess(other, 0), 1);
  IS(set(ME, CHILDREN, 1), 0); IS(get(CHILDREN), 1); IS(run(HEIR, 0, 0, 0), NO_CHILD); IS(set(ME, CHILDREN, 2), DENIED);
  text(bad ? "FAILED\r\n" : "all passed\r\n");
  ExitProcess(bad);
}
