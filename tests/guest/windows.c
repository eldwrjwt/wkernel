// What windows are to processes that may do less than their owner: one that is trusted less, one
// whose job keeps it from the windows of others, and one for which there are no windows at all. The
// answers are those of Windows 11.
typedef void *H;
typedef unsigned int U32;
typedef unsigned short W;
typedef unsigned long long U64;
typedef long long LL;
typedef int NT;
typedef struct { U64 len; void *sd; int inherit; } SA;
typedef struct { void *sid; U64 attributes; } WHO;
typedef struct { U32 cb; void *r; const W *desktop, *title; U32 x[8], flags; W show, r2; void *r3; H in, out, err; } SI;
typedef struct { H process, thread; U32 pid, tid; } PI;
typedef struct { U32 size, style; LL (*proc)(H, U32, U64, LL); int a, b; H module, icon, cursor, brush; const W *menu, *name; H small; } CLASS;
typedef struct { H window; U32 message; U64 a; LL b; U32 time; int x, y, r; } MSG;
#define API __declspec(dllimport)
API H GetStdHandle(U32);
API int WriteFile(H, const void *, U32, U32 *, void *);
API void ExitProcess(U32);
API U32 GetLastError(void);
API void SetLastError(U32);
API U32 SetErrorMode(U32);
API void Sleep(U32);
API U32 GetCurrentThreadId(void);
API W *GetCommandLineW(void);
API H GetModuleHandleW(const W *);
API U32 GetModuleFileNameW(H, W *, U32);
API H CreateThread(void *, U64, U32 (*)(void *), void *, U32, U32 *);
API U32 WaitForSingleObject(H, U32);
API int GetExitCodeProcess(H, U32 *);
API U32 ResumeThread(H);
API int TerminateProcess(H, U32);
API int CloseHandle(H);
API H GlobalAlloc(U32, U64);
API int CreateProcessAsUserW(H, const W *, W *, void *, void *, int, U32, void *, const W *, SI *, PI *);
API int ConvertStringSecurityDescriptorToSecurityDescriptorW(const W *, U32, void **, U32 *);
API NT NtOpenProcessToken(H, U32, H *);
API NT NtDuplicateToken(H, U32, void *, U32, U32, H *);
API NT NtSetInformationToken(H, U32, void *, U32);
API NT NtSetInformationThread(H, U32, void *, U32);
API NT NtCreateJobObject(H *, U32, void *);
API NT NtSetInformationJobObject(H, U32, void *, U32);
API NT NtAssignProcessToJobObject(H, H);
API W RegisterClassExW(CLASS *);
API H CreateWindowExW(U32, const W *, const W *, U32, int, int, int, int, H, H, H, void *);
API LL DefWindowProcW(H, U32, U64, LL);
API int GetMessageW(MSG *, H, U32, U32);
API LL DispatchMessageW(MSG *);
API H FindWindowW(const W *, const W *);
API int IsWindow(H);
API int EnumWindows(int (*)(H, U64), U64);
API LL SendMessageTimeoutW(H, U32, U64, LL, U32, U32, U64 *);
API int PostMessageW(H, U32, U64, LL);
API int PostThreadMessageW(U32, U32, U64, LL);
API int SetWindowPos(H, H, int, int, int, int, U32);
API int ChangeWindowMessageFilterEx(H, U32, U32, void *);
API int AttachThreadInput(U32, U32, int);
API H SetWindowsHookExW(int, void *, H, U32);
API int OpenClipboard(H);
API H GetClipboardData(U32);
API H SetClipboardData(U32, H);
API int EmptyClipboard(void);
API int CloseClipboard(void);
API H CreateWindowStationW(const W *, U32, U32, SA *);
API int SetProcessWindowStation(H);
API H CreateDesktopW(const W *, const W *, void *, U32, U32, SA *);
API H OpenDesktopW(const W *, U32, int, U32);
API int CloseDesktop(H);
API int SetThreadDesktop(H);

enum { SAME, LESS, JOB, LEAST, DENIED = 5, NO_WINDOW = 0x578 };
static int bad;
static void text(const char *s) { U32 n = 0, w; while (s[n]) n++; WriteFile(GetStdHandle(-11), s, n, &w, 0); }
static void hex(U32 v) { char b[11]; int i = 10; b[i] = 0; do b[--i] = "0123456789abcdef"[v & 15]; while (v >>= 4); text(b + i); }
static void check(int line, U32 got, U32 want) {
  if (got == want) return;
  bad++; text("line 0x"); hex(line); text(": "); hex(got); text(", not "); hex(want); text("\r\n");
}
#define IS(a, b) check(__LINE__, (U32)(a), (U32)(b))
// The error of a call that answers 0 if it fails.
#define ERROR(call) (SetLastError(0), (call) ? 0 : GetLastError())

static volatile H window; static volatile U32 got;
static LL take(H w, U32 m, U64 a, LL b) { if (m == 0x401 || m == 0x402) { got++; return 7; } return DefWindowProcW(w, m, a, b); }
static U32 show(void *desktop) {
  CLASS c = {sizeof c}; c.proc = take; c.name = L"windows-test"; c.module = GetModuleHandleW(0); MSG m;
  IS(ERROR(SetThreadDesktop(desktop)), 0); IS(ERROR(RegisterClassExW(&c)), 0);
  H w = CreateWindowExW(0, c.name, c.name, 0x10CF0000, 10, 10, 200, 100, 0, 0, c.module, 0);
  IS(ERROR(ChangeWindowMessageFilterEx(w, 0x402, 1, 0)), 0);
  IS(ERROR(OpenClipboard(w)), 0); IS(ERROR(EmptyClipboard()), 0); IS(ERROR(SetClipboardData(13, GlobalAlloc(0x40, 8))), 0); IS(ERROR(CloseClipboard()), 0);
  window = w; while (GetMessageW(&m, 0, 0, 0) > 0) DispatchMessageW(&m);
  return 0;
}

static int find(H w, U64 to) { if (w == *(H *)to) *(H *)to = 0; return 1; }
static LL pass(int c, U64 a, LL b) { return 0; }
static U32 number(const W **p) { U32 v = 0; for (; **p == ' '; ++*p) {} for (; **p >= '0' && **p <= '9'; ++*p) v = 10 * v + **p - '0'; return v; }
static void within(const W *c) {
  U32 kind = number(&c), thread = number(&c); H w = (H)(U64)number(&c), f = w; U64 r;
#define BY(less, job) (kind == LESS ? less : kind == JOB ? job : 0)
  IS(FindWindowW(L"windows-test", 0), w); IS(IsWindow(w), kind != JOB); EnumWindows(find, (U64)&f); IS(!f, kind != JOB);
  IS(ERROR(SendMessageTimeoutW(w, 0, 0, 0, 2, 5000, &r)), BY(0, NO_WINDOW)); IS(ERROR(SendMessageTimeoutW(w, 0x402, 0, 0, 2, 5000, &r)), BY(0, NO_WINDOW));
  IS(ERROR(SendMessageTimeoutW(w, 0x401, 0, 0, 2, 5000, &r)), BY(DENIED, NO_WINDOW)); IS(ERROR(PostMessageW(w, 0x401, 0, 0)), BY(DENIED, NO_WINDOW));
  IS(ERROR(PostThreadMessageW(thread, 0x8001, 0, 0)), BY(DENIED, 0)); IS(ERROR(SetWindowPos(w, 0, 5, 5, 100, 100, 0x14)), BY(DENIED, NO_WINDOW));
  IS(ERROR(AttachThreadInput(GetCurrentThreadId(), thread, 1)), BY(DENIED, 0)); AttachThreadInput(GetCurrentThreadId(), thread, 0);
  IS(ERROR(SetWindowsHookExW(3, pass, GetModuleHandleW(0), thread)), DENIED);
  IS(ERROR(OpenClipboard(0)), 0); IS(ERROR(GetClipboardData(13)), BY(0, DENIED)); CloseClipboard();
  IS(ERROR(CreateDesktopW(L"another", 0, 0, 0, 0x1FF, 0)), BY(0, DENIED));
  ExitProcess(bad);
}

static SA *by(const W *sddl) { static SA a; a = (SA){sizeof a}; IS(ERROR(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, &a.sd, 0)), 0); return &a; }
static U32 opens(const W *name, U32 access) { SetLastError(0); H h = OpenDesktopW(name, 0, 0, access); U32 e = h ? 0 : GetLastError(); if (h) CloseDesktop(h); return e; }
static W line[100];
static int put(int n, U32 v) { W d[12]; int i = 12; do d[--i] = '0' + v % 10; while (v /= 10); line[n++] = ' '; while (i < 12) line[n++] = d[i++]; return n; }

void start(void) {
  for (const W *c = GetCommandLineW(); *c; c++) if (*c == '#') within(c + 1);
  static U32 low[] = {0x101, 0x10000000, 0x1000}, untrusted[] = {0x101, 0x10000000, 0}; H own, token, acts = 0, desktop; U32 thread, limits = 0xFF;
  struct { U32 len, level; char tracking, effective; } full = {12, 2, 0, 0}; struct { U64 len; H root; void *name; U64 flags; void *sd, *qos; } quality = {48, 0, 0, 0, 0, &full};
  SetErrorMode(1);
  IS(NtOpenProcessToken((H)-1, 0xF01FF, &own), 0);
  // All may be used by who is trusted little, as what a user gets who signs in.
  H station = CreateWindowStationW(L"windows-test", 0, 0x37F, by(L"D:(A;;GA;;;WD)S:(ML;;NW;;;LW)")); IS(station != 0, 1); IS(ERROR(SetProcessWindowStation(station)), 0);
  desktop = CreateDesktopW(L"test", 0, 0, 0, 0x1FF, by(L"D:(A;;GA;;;WD)S:(ML;;NW;;;LW)")); IS(desktop != 0, 1);
  IS(CreateDesktopW(L"high", 0, 0, 0, 0x1FF, by(L"D:(A;;GA;;;WD)S:(ML;;NW;;;HI)")) != 0, 1); IS(CreateDesktopW(L"listed", 0, 0, 0, 0x1FF, by(L"D:(D;;0x8;;;WD)(A;;GA;;;WD)")) != 0, 1);
  CreateThread(0, 0, show, desktop, 0, &thread); for (int i = 0; !window && i < 1000; i++) Sleep(10);
  for (U32 kind = SAME; kind <= LEAST; kind++) {
    IS(NtDuplicateToken(own, 0xF01FF, 0, 0, 1, &token), 0); WHO label = {kind == LESS ? low : untrusted, 0x20};
    if (kind == LESS || kind == LEAST) IS(NtSetInformationToken(token, 25, &label, 16), 0);
    static W self[80]; GetModuleFileNameW(0, self, 80); int n = 0; while (self[n]) { line[n] = self[n]; n++; } line[n++] = ' '; line[n++] = '#'; line[put(put(put(n, kind), thread), (U32)(U64)window)] = 0;
    SI si = {sizeof si}; PI pi; U32 code = 99; si.desktop = L"windows-test\\test"; si.flags = 0x100; si.in = si.out = si.err = GetStdHandle(-11); got = 0;
    IS(ERROR(CreateProcessAsUserW(token, self, line, 0, 0, 1, 4, 0, 0, &si, &pi)), 0);
    H job = 0; if (kind == JOB) { IS(NtCreateJobObject(&job, 0x1F001F, 0), 0); IS(NtSetInformationJobObject(job, 4, &limits, 4), 0); IS(NtAssignProcessToJobObject(job, pi.process), 0); }
    ResumeThread(pi.thread); IS(WaitForSingleObject(pi.process, 20000), 0); GetExitCodeProcess(pi.process, &code);
    // If its desktop is not for it, it does not even start.
    IS(code, kind == LEAST ? 0xC0000142 : 0);
    Sleep(50); IS(got, kind == SAME ? 3 : kind == LESS);
  }
  // The drivers hear of the end of a process even if it is over before it has begun.
  for (int i = 0; i < 200; i++) {
    SI si = {sizeof si}; PI pi; U32 code = 99; si.desktop = L"windows-test\\test";
    IS(ERROR(CreateProcessAsUserW(own, 0, line, 0, 0, 0, i % 4 ? 0 : 4, 0, 0, &si, &pi)), 0); for (volatile int n = i * 2000; n > 0; n--) {}
    IS(ERROR(TerminateProcess(pi.process, 77)), 0); IS(WaitForSingleObject(pi.process, 20000), 0); GetExitCodeProcess(pi.process, &code); IS(code, 77);
    CloseHandle(pi.process); CloseHandle(pi.thread);
  }
  // Each wants to read and write objects as well.
  IS(opens(L"high", 0x1FF), 0); IS(opens(L"listed", 2), 0); IS(opens(L"listed", 8), DENIED); IS(opens(L"missing", 1), 2);
  WHO label = {low, 0x20}; IS(NtDuplicateToken(own, 0xF01FF, &quality, 0, 2, &acts), 0); IS(NtSetInformationToken(acts, 25, &label, 16), 0); IS(NtSetInformationThread((H)-2, 5, &acts, 8), 0);
  IS(opens(L"high", 1), DENIED); IS(opens(L"test", 0x81), 0);
  text(bad ? "FAILED\r\n" : "all passed\r\n");
  ExitProcess(bad);
}
