// NtTerminateProcess without a process ends the other threads, and what they held stays locked. So no
// thread may follow, neither by NtCreateThreadEx nor for a thread pool, and who asks for it a second
// time ends as well, with the code of the first time for the process. The stacks of those that ended
// stay: the lists of who waits for a lock lie on them.
typedef void *H; typedef unsigned int U32; typedef unsigned short W; typedef unsigned long long U64;
#define API __declspec(dllimport)
API U32 NtTerminateProcess(H, U32);
API U32 NtCreateThreadEx(H *, U32, void *, H, void *, void *, U32, U64, U64, U64, void *);
API H CreateThread(void *, U64, void *, void *, U32, U32 *);
API H CreateFileMappingW(H, void *, U32, U32, U32, const W *);
API void *MapViewOfFile(H, U32, U32, U32, U64);
API H CreateThreadpoolWork(void *, void *, void *);
API void SubmitThreadpoolWork(H);
API void WaitForThreadpoolWorkCallbacks(H, int);
API U32 WaitForSingleObject(H, U32);
API int GetExitCodeProcess(H, U32 *);
API void Sleep(U32);
API void ExitProcess(U32);
API H GetStdHandle(U32);
API int WriteFile(H, const void *, U32, U32 *, void *);
API U32 GetModuleFileNameW(H, W *, U32);
API U32 GetLastError(void);
typedef struct { U32 size; U64 a[3]; U32 b[8]; U64 c[5]; } START;
typedef struct { H process, thread; U32 pid, tid; } MADE;
API int CreateProcessW(const W *, W *, void *, void *, int, U32, void *, const W *, START *, MADE *);

static void text(const char *s) { U32 n = 0, w; while (s[n]) n++; WriteFile(GetStdHandle(-11), s, n, &w, 0); }
static void hex(U32 v) { char b[11]; int i = 10; b[i] = 0; do b[--i] = "0123456789abcdef"[v & 15]; while (v >>= 4); text(b + i); }

typedef volatile struct { U32 worked, late, others, first, made, threads, came_back, kept; } SHARED;
static SHARED *s;
static U32 *volatile on_stack;
static volatile U32 ready;
enum { MARK = 0x5a5a, FIRST = 5, SECOND = 7, IS_TERMINATING = 0xC000010A };

static void work(void *i, void *c, H w) { if (s->others) s->late++; s->worked++; }
static U32 thread(void *p) { volatile U32 mark = MARK; if (s->others) s->threads++; on_stack = (U32 *)&mark; __atomic_fetch_add(&ready, 1, __ATOMIC_SEQ_CST); Sleep(-1); return mark; }

static void child(void) {
  H w = CreateThreadpoolWork(work, 0, 0), t;
  for (int i = 0; i < 4; i++) CreateThread(0, 0, thread, 0, 0, 0);
  SubmitThreadpoolWork(w);
  WaitForThreadpoolWorkCallbacks(w, 0);
  while (ready < 4) Sleep(1);
  s->others = 1;
  // Its workers are needed while they end.
  for (int i = 0; i < 50; i++) SubmitThreadpoolWork(w);
  s->first = NtTerminateProcess(0, FIRST);
  s->late = 0;
  s->kept = *on_stack;
  for (int i = 0; i < 50; i++) SubmitThreadpoolWork(w);
  s->made = NtCreateThreadEx(&t, 0x1fffff, 0, (H)-1, thread, 0, 0, 0, 0, 0, 0);
  Sleep(100);
  NtTerminateProcess(0, SECOND);
  s->came_back = 1;
  ExitProcess(9);
}

void start(void) {
  static W path[300]; static const W name[] = {'e', 'n', 'd', 'i', 'n', 'g', 0};
  H m = CreateFileMappingW((H)-1, 0, 4, 0, 4096, name);
  U32 there = GetLastError() == 183, bad = 0, code;
  s = MapViewOfFile(m, 2, 0, 0, 0);
  if (there) child();
  GetModuleFileNameW(0, path, 300);
  for (int n = 0; n < 20 && !bad; n++) {
    START si = {sizeof si}; MADE p;
    for (U32 i = 0; i < sizeof *s / 4; i++) ((volatile U32 *)s)[i] = 0;
    if (!CreateProcessW(path, 0, 0, 0, 0, 0, 0, 0, &si, &p)) { text("FAILED: no second process\r\n"); ExitProcess(1); }
    if (WaitForSingleObject(p.process, 20000)) { text("it does not end\r\n"); bad++; }
    GetExitCodeProcess(p.process, &code);
    if (s->first || s->made != IS_TERMINATING || s->late || s->threads || s->came_back || s->kept != MARK || code != FIRST) {
      bad++; text("the others: "); hex(s->first); text(", a new thread: "); hex(s->made); text(", ran "); hex(s->threads);
      text(", late work "); hex(s->late); text(", came back "); hex(s->came_back); text(", on a stack "); hex(s->kept); text(", exit code "); hex(code); text("\r\n");
    }
  }
  text(bad ? "FAILED\r\n" : "all passed\r\n");
  ExitProcess(bad);
}
