// Who may open a file that is open already, and locks on parts of it.
typedef void *H;
typedef unsigned int U32;
typedef unsigned long long U64;
typedef unsigned short W;
#define API __declspec(dllimport)
typedef struct { U64 status, info; U32 at, high; H event; } O;
API H CreateFileW(const W *, U32, U32, void *, U32, U32, H);
API int DeleteFileW(const W *);
API int LockFileEx(H, U32, U32, U32, U32, O *);
API int UnlockFileEx(H, U32, U32, U32, O *);
API int GetOverlappedResult(H, O *, U32 *, int);
API int CancelIoEx(H, O *);
API H CreateEventW(void *, int, int, const W *);
API H CreateThread(void *, U64, U32 (*)(void *), void *, U32, U32 *);
API int TerminateThread(H, U32);
API U32 WaitForSingleObject(H, U32);
API int CloseHandle(H);
API U32 GetLastError(void);
API H GetStdHandle(U32);
API int WriteFile(H, const void *, U32, U32 *, void *);
API int ReadFile(H, void *, U32, U32 *, O *);
API void ExitProcess(U32);
API const W *GetCommandLineW(void);
API int SetHandleInformation(H, U32, U32);
API int GetExitCodeProcess(H, U32 *);
typedef struct { U32 size; U64 a[3]; U32 b[8]; U64 c[5]; } START;
typedef struct { H process, thread; U32 pid, tid; } MADE;
API int CreateProcessW(const W *, W *, void *, void *, int, U32, void *, const W *, START *, MADE *);

static int bad;
static void text(const char *s) { U32 n = 0, w; while (s[n]) n++; WriteFile(GetStdHandle(-11), s, n, &w, 0); }
static void hex(U32 v) { char b[12]; int i = 11; b[i] = 0; do b[--i] = "0123456789abcdef"[v & 15]; while (v >>= 4); text(b + i); }
static void check(int line, U32 got, U32 want) {
  if (got == want) return;
  bad++; text("line 0x"); hex(line); text(": "); hex(got); text(", not "); hex(want); text(", error "); hex(GetLastError()); text("\r\n");
}
#define IS(a, b) check(__LINE__, (U32)(a), (U32)(b))
#define F L"C:\\locks.tmp"
#define NONE ((H)-1)
#define READ 0x80000000
#define WRITE 0x40000000
#define LATER 0x40000000
#define AT_ONCE 1
#define ALONE 2
static H file(U32 access, U32 share, U32 flags) { return CreateFileW(F, access, share, 0, 4, flags, 0); }
static O part(U32 at, H event) { O o = {0}; o.at = at; o.event = event; return o; }
static int lock(H h, U32 flags, U32 at, U32 n) { O o = part(at, 0); return LockFileEx(h, flags, 0, n, 0, &o); }
static int unlock(H h, U32 at, U32 n) { O o = part(at, 0); return UnlockFileEx(h, 0, n, 0, &o); }
static int get(H h, U32 at, U32 n) { O o = part(at, 0); char b[32]; return ReadFile(h, b, n, &n, &o); }
static int put(H h, U32 at, U32 n) { O o = part(at, 0); static char b[32]; return WriteFile(h, b, n, &n, &o); }
static U32 waits(void *h) { lock(h, ALONE, 0, 10); return 7; }

// A process with the handle of another is not the owner of that one's locks, and ends with its own.
static void heir(H a) {
  IS(get(a, 40, 1), 0); IS(GetLastError(), 33); IS(put(a, 40, 1), 0); IS(unlock(a, 40, 10), 0); IS(GetLastError(), 158);
  IS(lock(a, AT_ONCE, 40, 1), 0); IS(lock(a, AT_ONCE | ALONE, 50, 10), 1); IS(put(a, 50, 1), 1);
  ExitProcess(bad);
}
static void inherited(H a) {
  static W line[] = L"C:\\locks.exe 0000"; START s = {sizeof s}; MADE m; U32 c = 1;
  for (U32 i = 0, v = (U32)(U64)a; i < 4; i++, v >>= 4) line[16 - i] = L"0123456789abcdef"[v & 15];
  IS(SetHandleInformation(a, 1, 1), 1); IS(lock(a, AT_ONCE | ALONE, 40, 10), 1);
  IS(CreateProcessW(0, line, 0, 0, 1, 0, 0, 0, &s, &m), 1); IS(WaitForSingleObject(m.process, 10000), 0);
  IS(GetExitCodeProcess(m.process, &c), 1); IS(c, 0); CloseHandle(m.process); CloseHandle(m.thread);
  IS(lock(a, AT_ONCE | ALONE, 50, 10), 1); IS(unlock(a, 50, 10), 1); IS(unlock(a, 40, 10), 1);
}

void start(void) {
  U32 n; const W *l = GetCommandLineW(); U64 v = 0;
  while (*l && *l != ' ') l++;
  while (*l == ' ') l++;
  for (; *l; l++) v = v << 4 | (*l <= '9' ? *l - '0' : *l - 'a' + 10);
  if (v) heir((H)v);
  // What the first allows and what it does itself both count.
  H a = file(READ | WRITE, 0, 0), b; IS(a != NONE, 1);
  IS(file(READ, 7, 0) == NONE, 1); IS(GetLastError(), 32);
  IS(DeleteFileW(F), 0); IS(GetLastError(), 32);
  b = file(0x80, 0, 0); IS(b != NONE, 1); CloseHandle(b);
  CloseHandle(a);
  a = file(READ, 1, 0); b = file(READ, 1, 0); IS(b != NONE, 1); CloseHandle(b);
  IS(file(WRITE, 7, 0) == NONE, 1); IS(GetLastError(), 32); CloseHandle(a);
  a = file(WRITE, 7, 0); IS(file(READ, 1, 0) == NONE, 1); IS(GetLastError(), 32); CloseHandle(a);

  a = file(READ | WRITE, 7, 0); b = file(READ | WRITE, 7, LATER); IS(a != NONE && b != NONE, 1);
  IS(lock(a, AT_ONCE, 0, 10), 1); IS(lock(b, AT_ONCE, 5, 10), 1); IS(lock(b, AT_ONCE | ALONE, 0, 10), 0); IS(GetLastError(), 33);
  IS(lock(b, AT_ONCE | ALONE, 20, 10), 1); IS(unlock(b, 20, 9), 0); IS(GetLastError(), 158); IS(unlock(b, 20, 10), 1);
  IS(unlock(b, 5, 10), 1);
  // Who reads and writes is held to them too: 33 is ERROR_LOCK_VIOLATION.
  H c = file(READ | WRITE, 7, 0);
  IS(unlock(a, 0, 10), 1); IS(put(a, 0, 32), 1); IS(lock(a, AT_ONCE | ALONE, 8, 8), 1); IS(lock(a, AT_ONCE, 20, 4), 1);
  IS(get(c, 0, 8), 1); IS(get(c, 0, 9), 0); IS(GetLastError(), 33); IS(put(c, 15, 1), 0); IS(GetLastError(), 33); IS(put(c, 16, 4), 1);
  IS(get(a, 0, 32), 1); IS(put(a, 8, 8), 1); IS(get(c, 20, 4), 1); IS(put(c, 20, 1), 0); IS(put(a, 23, 1), 0); IS(GetLastError(), 33);
  IS(unlock(a, 8, 8), 1); IS(unlock(a, 20, 4), 1); IS(get(c, 0, 32), 1); IS(put(c, 0, 32), 1); CloseHandle(c);
  IS(lock(a, AT_ONCE, 0, 10), 1);
  inherited(a);
  // One that waits gets it from the other handle.
  H e = CreateEventW(0, 1, 0, 0); O o = part(0, e);
  IS(LockFileEx(b, ALONE, 0, 10, 0, &o), 0); IS(GetLastError(), 997); IS(WaitForSingleObject(e, 50), 258);
  IS(unlock(a, 0, 10), 1); IS(WaitForSingleObject(e, 5000), 0); IS(GetOverlappedResult(b, &o, &n, 0), 1);
  IS(lock(a, AT_ONCE, 0, 1), 0);
  // A thread that waits for a lock can be ended, and then has no place in the queue.
  H t = CreateThread(0, 0, waits, a, 0, 0); IS(WaitForSingleObject(t, 50), 258);
  TerminateThread(t, 3); IS(WaitForSingleObject(t, 5000), 0);
  IS(unlock(b, 0, 10), 1); IS(lock(b, AT_ONCE | ALONE, 0, 10), 1); IS(unlock(b, 0, 10), 1);
  // So can the call, and the last handle takes its locks with it.
  IS(lock(a, AT_ONCE | ALONE, 0, 10), 1); o = part(0, e);
  IS(LockFileEx(b, 0, 0, 10, 0, &o), 0); IS(CancelIoEx(b, &o), 1); IS(GetOverlappedResult(b, &o, &n, 1), 0); IS(GetLastError(), 995);
  o = part(0, e); IS(LockFileEx(b, 0, 0, 10, 0, &o), 0); IS(GetLastError(), 997);
  CloseHandle(a); IS(WaitForSingleObject(e, 5000), 0); IS(GetOverlappedResult(b, &o, &n, 0), 1); CloseHandle(b);
  IS(DeleteFileW(F), 1);
  text(bad ? "locks: FAILED\r\n" : "locks: all passed\r\n");
  ExitProcess(bad);
}
