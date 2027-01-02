// Jobs, through the system's own libraries. With an argument it is a child that waits, or ends at once.
typedef void *H;
typedef unsigned int U32;
typedef unsigned long long U64;
typedef unsigned short W;
typedef struct { U32 cb, pad; U64 a[3]; U32 b[8]; W c, d; U32 e; U64 f, std[3]; } START;
typedef struct { H process, thread; U32 pid, tid; } MADE;
typedef struct { U64 times[2]; U32 flags, pad; U64 set[2]; U32 active, pad2; U64 affinity; U32 priority, scheduling; U64 io[6], memory[4]; } LIMITS;
typedef struct { U64 times[4]; U32 faults, total, active, terminated; } COUNTS;
typedef struct { U32 all, here; U64 pids[2]; } LIST;
#define API __declspec(dllimport)
API H CreateJobObjectW(void *, const W *);
API H OpenJobObjectW(U32, int, const W *);
API int AssignProcessToJobObject(H, H);
API int TerminateJobObject(H, U32);
API int IsProcessInJob(H, H, int *);
API int SetInformationJobObject(H, U32, void *, U32);
API int QueryInformationJobObject(H, U32, void *, U32, U32 *);
API H CreateIoCompletionPort(H, H, U64, U32);
API int GetQueuedCompletionStatus(H, U32 *, U64 *, U64 *, U32);
API int CreateProcessW(const W *, W *, void *, void *, int, U32, void *, const W *, START *, MADE *);
API U32 WaitForSingleObject(H, U32);
API U32 ResumeThread(H);
API H OpenProcess(U32, int, U32);
API int QueryFullProcessImageNameW(H, U32, W *, U32 *);
API int GetExitCodeProcess(H, U32 *);
API int CloseHandle(H);
API long NtQueryInformationProcess(H, U32, void *, U32, U32 *);
API H CreateFileW(const W *, U32, U32, void *, U32, U32, H);
API int InitializeProcThreadAttributeList(void *, U32, U32, U64 *);
API int UpdateProcThreadAttribute(void *, U32, U64, void *, U64, void *, void *);
API U32 GetLastError(void);
API void Sleep(U32);
API void ExitProcess(U32);
API H GetStdHandle(U32);
API int WriteFile(H, const void *, U32, U32 *, void *);
API const W *GetCommandLineW(void);
#define SELF ((H)-1)

static int bad;
static void text(const char *s) { U32 n = 0, w; while (s[n]) n++; WriteFile(GetStdHandle(-11), s, n, &w, 0); }
static void number(U64 v) { char b[24]; int i = 23; b[i] = 0; do b[--i] = '0' + v % 10; while (v /= 10); text(b + i); }
static void check(int line, U64 got, U64 want) {
  if (got == want) return;
  bad++; text("line "); number(line); text(": "); number(got); text(", not "); number(want); text("\r\n");
}
#define IS(a, b) check(__LINE__, (U64)(a), (U64)(b))

static int run(MADE *m, U32 flags, W *line) {
  static START s;
  s.cb = sizeof s;
  return CreateProcessW(0, line, 0, 0, 0, flags, 0, 0, &s, m);
}
static int child(MADE *m, U32 flags) { W line[] = L"C:\\jobs.exe child"; return run(m, flags, line); }
static int quick(MADE *m, U32 flags) { W line[] = L"C:\\jobs.exe quick"; return run(m, flags, line); }
static H port;
static void told(int at, U32 what, U32 pid) {
  U32 n = 0; U64 key = 0, who = 0;
  check(at, GetQueuedCompletionStatus(port, &n, &key, &who, 5000), 1);
  check(at, n, what); check(at, who, pid); check(at, key, 77);
}
#define TOLD(what, pid) told(__LINE__, what, pid)
static U32 code(H p) { U32 c = 0; IS(WaitForSingleObject(p, 5000), 0); GetExitCodeProcess(p, &c); return c; }

void start(void) {
  const W *c = GetCommandLineW();
  while (*c) c++;
  if (c[-1] == 'd') { Sleep(60000); ExitProcess(1); }
  if (c[-1] == 'k') ExitProcess(3);
  MADE a, b, d; int in = 9; U32 n; COUNTS counts; LIST list; static LIMITS l, back;
  H job = CreateJobObjectW(0, L"Local\\job"), same = OpenJobObjectW(0x1F001F, 0, L"Local\\job");
  port = CreateIoCompletionPort(SELF, 0, 0, 0);
  struct { U64 key; H port; } to = { 77, port };
  IS(job != 0, 1); IS(same != 0, 1); CloseHandle(same);
  IS(SetInformationJobObject(job, 7, &to, sizeof to), 1);
  IS(IsProcessInJob(SELF, 0, &in), 1); IS(in, 0);

  // Two in the job are counted and told of, a third is too many.
  l.flags = 8; l.active = 2;
  IS(SetInformationJobObject(job, 9, &l, sizeof l), 1);
  IS(QueryInformationJobObject(job, 9, &back, sizeof back, 0), 1); IS(back.active, 2);
  unsigned char low = 9;
  IS(QueryInformationJobObject(job, 21, &low, 1, 0), 1); IS(low, 0); low = 1;
  IS(SetInformationJobObject(job, 21, &low, 1), 1); low = 9;
  IS(QueryInformationJobObject(job, 21, &low, 1, 0), 1); IS(low, 1);
  IS(child(&a, 4), 1); IS(AssignProcessToJobObject(job, a.process), 1); TOLD(6, a.pid);
  IS(child(&b, 4), 1); IS(AssignProcessToJobObject(job, b.process), 1); TOLD(6, b.pid);
  IS(child(&d, 4), 1); IS(AssignProcessToJobObject(job, d.process), 0); IS(GetLastError(), 1816); TOLD(3, d.pid);
  IS(IsProcessInJob(a.process, job, &in), 1); IS(in, 1);
  IS(IsProcessInJob(d.process, job, &in), 1); IS(in, 0);
  IS(QueryInformationJobObject(job, 1, &counts, sizeof counts, 0), 1); IS(counts.total, 2); IS(counts.active, 2);
  IS(QueryInformationJobObject(job, 3, &list, sizeof list, 0), 1); IS(list.here, 2); IS(list.pids[0] + list.pids[1], a.pid + b.pid);
  IS(QueryInformationJobObject(job, 3, &list, 16, &n), 0); IS(GetLastError(), 234); IS(list.all, 2); IS(list.here, 1);

  // All end at once.
  IS(TerminateJobObject(job, 5), 1); IS(code(a.process), 5); IS(code(b.process), 5);
  U32 seen = 0, who; U64 key, pid;
  for (int i = 0; i < 2; i++) { IS(GetQueuedCompletionStatus(port, &who, &key, &pid, 5000), 1); IS(who, 7); seen += pid; }
  IS(seen, a.pid + b.pid); TOLD(4, 0);
  IS(QueryInformationJobObject(job, 1, &counts, sizeof counts, 0), 1); IS(counts.active, 0); IS(counts.terminated, 2);

  // The last handle ends them too, also within a second job.
  H outer = CreateJobObjectW(0, 0), inner = CreateJobObjectW(0, 0), other = CreateJobObjectW(0, 0);
  l.flags = 0x2000;
  IS(SetInformationJobObject(outer, 9, &l, sizeof l), 1);
  IS(AssignProcessToJobObject(outer, d.process), 1); IS(AssignProcessToJobObject(inner, d.process), 1);
  IS(IsProcessInJob(d.process, outer, &in), 1); IS(in, 1);
  IS(IsProcessInJob(d.process, inner, &in), 1); IS(in, 1);
  CloseHandle(outer); IS(code(d.process), 0);

  // Who is in a frozen job stands still, whether he was there before or comes later.
  U32 freeze[4] = { 1, 1 }, thaw[4] = { 1, 0 }; H cold = CreateJobObjectW(0, 0);
  IS(SetInformationJobObject(cold, 18, thaw, sizeof thaw), 0); IS(GetLastError(), 87);
  IS(quick(&a, 4), 1); IS(AssignProcessToJobObject(cold, a.process), 1);
  IS(SetInformationJobObject(cold, 18, freeze, sizeof freeze), 1);
  IS(SetInformationJobObject(cold, 18, freeze, sizeof freeze), 0); IS(GetLastError(), 87);
  IS(quick(&b, 4), 1); IS(AssignProcessToJobObject(cold, b.process), 1);
  IS(ResumeThread(a.thread), 1); IS(ResumeThread(b.thread), 1);
  IS(WaitForSingleObject(a.process, 300), 258); IS(WaitForSingleObject(b.process, 0), 258);
  IS(SetInformationJobObject(cold, 18, thaw, sizeof thaw), 1);
  IS(code(a.process), 3); IS(code(b.process), 3); CloseHandle(cold);

  // Children are in the job of their parent, unless they may leave it.
  IS(AssignProcessToJobObject(other, SELF), 1);
  IS(child(&a, 4), 1); IS(IsProcessInJob(a.process, other, &in), 1); IS(in, 1);
  IS(child(&b, 4 | 0x1000000), 0); IS(GetLastError(), 5);
  l.flags = 0x800; IS(SetInformationJobObject(other, 9, &l, sizeof l), 1);
  IS(child(&b, 4 | 0x1000000), 1); IS(IsProcessInJob(b.process, 0, &in), 1); IS(in, 0);
  CloseHandle(other); IS(WaitForSingleObject(a.process, 100), 258);
  // The system process is no program from a file, which the caller has to learn from an error.
  static W path[300]; n = 300; H h = OpenProcess(0x1000, 0, 4);
  IS(h != 0, 1); IS(QueryFullProcessImageNameW(h, 0, path, &n), 0); IS(GetLastError(), 31);
  n = 300; IS(QueryFullProcessImageNameW(SELF, 0, path, &n), 1); IS(n, 11); IS(path[2], '\\');
  // A command file is run by its interpreter, and no other text is a program.
  static W file[] = L"C:\\jobs.cmd", line[] = L"C:\\jobs.cmd 7"; const char *what = "@exit %1";
  for (int i = 0; i < 2; i++) {
    h = CreateFileW(file, 0x40000000, 0, 0, 2, 0, 0); IS(h != SELF, 1); IS(WriteFile(h, what, 8, &n, 0), 1); CloseHandle(h);
    if (i == 0) { IS(run(&d, 0, line), 1); IS(code(d.process), 7); }
    else IS(run(&d, 0, line), 0);
    file[8] = line[8] = 't';
  }
  // One that is made for another as the parent.
  static struct { START s; void *list; } ex; static U64 list2[16]; U64 room = sizeof list2; W child_of[] = L"C:\\jobs.exe quick";
  IS(InitializeProcThreadAttributeList(list2, 1, 0, &room), 1);
  IS(UpdateProcThreadAttribute(list2, 0, 0x20000, &b.process, 8, 0, 0), 1);
  ex.s.cb = sizeof ex; ex.list = list2;
  IS(CreateProcessW(0, child_of, 0, 0, 0, 0x80000, 0, 0, &ex.s, &d), 1); IS(code(d.process), 3);
  // Which file it was started from can be asked for.
  file[8] = 'c'; h = CreateFileW(file, 0x80000000, 7, 0, 3, 0, 0); H self = CreateFileW(L"C:\\jobs.exe", 0x80000000, 7, 0, 3, 0, 0);
  IS(NtQueryInformationProcess(d.process, 44, &self, 8, 0), 0); IS(NtQueryInformationProcess(d.process, 44, &h, 8, 0), (int)0xC0000001);
  text(bad ? "jobs: FAILED\r\n" : "jobs: all passed\r\n");
  ExitProcess(bad);
}
