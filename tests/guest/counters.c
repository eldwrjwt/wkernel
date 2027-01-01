// A counter set of a program, as another process sees it: instances that come and go, one who
// offers it and does not answer, and the end of each side while the other waits.
typedef void *H;
typedef unsigned int U32;
typedef unsigned long long U64;
typedef unsigned short W;
typedef struct { U32 a; W b, c; unsigned char d[8]; } GUID;
typedef struct { W len, max; U32 pad; const W *text; } STR;
typedef struct { U32 len, pad; H root; STR *name; U32 flags, pad2; void *security, *quality; } OA;
typedef struct { U32 cb, pad; W *a, *b, *title; U32 c[8]; W show, n; U32 pad2; void *d; H in, out, err; } START;
typedef struct { H process, thread; U32 pid, tid; } MADE;
// PERF_COUNTERSET_INFO with one PERF_COUNTER_INFO.
typedef struct { GUID set, provider; U32 counters, kind; U32 id, type; U64 attributes; U32 size, level, scale, offset; } INFO;
#define API __declspec(dllimport)
API U32 PerfStartProvider(GUID *, void *, H *);
API U32 PerfSetCounterSetInfo(H, INFO *, U32);
API void *PerfCreateInstance(H, GUID *, const W *, U32);
API U32 PerfDeleteInstance(H, void *);
API U32 PerfSetULongCounterValue(H, void *, U32, U32);
API U32 PerfStopProvider(H);
API U32 PcwCreateNotifier(H *, STR *);
API U32 PcwSendNotification(H, U32, long long *, void *, U32, void *, U32, U32 *);
API U32 PcwSendStatelessNotification(STR *, U32, long long *, void *, U32, void *, U32, U32 *);
API U32 NtOpenFile(H *, U32, OA *, void *, U32, U32);
API U32 NtDeviceIoControlFile(H, H, void *, void *, void *, U32, void *, U32, void *, U32);
API H CreateIoCompletionPort(H, H, U64, U32);
API int GetQueuedCompletionStatus(H, U32 *, U64 *, void **, U32);
API H CreateEventW(void *, int, int, const W *);
API int SetEvent(H);
API U32 WaitForSingleObject(H, U32);
API int TerminateProcess(H, U32);
API int CreateProcessW(const W *, W *, void *, void *, int, U32, void *, const W *, START *, MADE *);
API int CloseHandle(H);
API W *GetCommandLineW(void);
API U64 GetTickCount64(void);
API void Sleep(U32);
API void RtlInitUnicodeString(STR *, const W *);
API void ExitProcess(U32);
API H GetStdHandle(U32);
API int WriteFile(H, const void *, U32, U32 *, void *);

void *memset(void *p, int v, U64 n) { char *c = p; while (n--) *c++ = v; return p; }
void *memcpy(void *p, const void *q, U64 n) { char *c = p; const char *d = q; while (n--) *c++ = *d++; return p; }

static int bad;
static void text(const char *s) { U32 n = 0, w; while (s[n]) n++; WriteFile(GetStdHandle(-11), s, n, &w, 0); }
static void hex(U64 v) { char b[19]; int i = 18; b[i] = 0; do b[--i] = "0123456789abcdef"[v & 15]; while (v >>= 4); text(b + i); }
static void check(int line, U64 got, U64 want) {
  if (got == want) return;
  bad++; text("line 0x"); hex(line); text(": "); hex(got); text(", not "); hex(want); text("\r\n");
}
#define IS(a, b) check(__LINE__, (U32)(U64)(a), (U32)(b))

#define NAME L"{5A3F1E02-71C4-4B6D-9A10-77656B657231}"
static GUID set = {0x5A3F1E02, 0x71C4, 0x4B6D, {0x9A, 0x10, 0x77, 0x65, 0x6B, 0x65, 0x72, 0x31}};
static GUID maker = {0x5A3F1E02, 0x71C4, 0x4B6D, {0x9A, 0x10, 0x77, 0x65, 0x6B, 0x65, 0x72, 0x32}};
static H go, done;
enum { ENUMERATE = 3, COLLECT = 4, LONG = 20000 };

static void step(void) { SetEvent(done); IS(WaitForSingleObject(go, LONG), 0); }
static void provider(void) {
  H p; INFO i = {set, maker, 1, 2, 1, 0x10000, 0, 4, 100}; void *one, *two;
  IS(PerfStartProvider(&maker, 0, &p), 0);
  IS(PerfSetCounterSetInfo(p, &i, sizeof i), 0);
  one = PerfCreateInstance(p, &set, L"one", 1); IS(PerfSetULongCounterValue(p, one, 1, 5), 0); step();
  two = PerfCreateInstance(p, &set, L"two", 2); IS(PerfSetULongCounterValue(p, two, 1, 6), 0); step();
  IS(PerfDeleteInstance(p, one), 0); step();
  IS(PerfStopProvider(p), 0); step();
  // Ends with a registration.
  IS(PerfStartProvider(&maker, 0, &p), 0); IS(PerfSetCounterSetInfo(p, &i, sizeof i), 0); step();
}
// Registers the set, and ends some time after it was asked for the first time.
static void silent(void) {
  H f, port, h; STR dev, name; OA a = {sizeof a, 0, 0, &dev, 0x40}; U64 s[2], key; U32 n; void *o;
  struct { W len, pad[3]; const W *name; H file; } in;
  RtlInitUnicodeString(&dev, L"\\Device\\PcwDrv"); RtlInitUnicodeString(&name, NAME);
  IS(NtOpenFile(&f, 1, &a, s, 7, 0), 0);
  in.len = name.len; in.name = name.text; in.file = f;
  IS(NtDeviceIoControlFile(f, 0, 0, 0, s, 0x224023, &in, sizeof in, &h, 8), 0xC0000008);
  port = CreateIoCompletionPort(f, 0, 77, 1);
  IS(NtDeviceIoControlFile(f, 0, 0, 0, s, 0x224023, &in, sizeof in, &h, 8), 0);
  IS(NtDeviceIoControlFile(f, 0, 0, 0, s, 0x224027, &h, 8, 0, 0), 0xC0000184);
  SetEvent(done);
  IS(GetQueuedCompletionStatus(port, &n, &key, &o, LONG), 1); IS(key, 77); IS(n, ENUMERATE);
  Sleep(3000);
}

static STR name;
static U32 reply[256], size;
static U32 ask(long long *limit) { memset(reply, 0, sizeof reply); return PcwSendStatelessNotification(&name, ENUMERATE, limit, 0, 0, reply, sizeof reply, &size); }
// Behind two numbers each reply has four, and behind those the data.
static void instances(U32 n, W first) {
  IS(ask(0), 0); IS(reply[0], 1); IS(reply[1], size); IS(reply[5], 0); IS(reply[8], n); IS(*(W *)&reply[12], first);
}
static void collect(H notifier, U32 version, U32 n, U32 value) {
  // One item for counter 1 of all instances, and the name of the machine with what is known of it.
  struct { GUID set; U32 status, size, counter, instance, mine, pad; W all[4]; W machine[4]; U32 tail, x, at, len; } in =
    {set, 0, 0x30, 1, -1, 9, 0, L"*", L"", 0x18, 0, 0x30, 2};
  IS(PcwSendNotification(notifier, COLLECT | version << 16, 0, &in, sizeof in, reply, 16, &size), 0x80000005);
  U32 need = size;
  IS(PcwSendNotification(notifier, COLLECT | version << 16, 0, &in, sizeof in, reply, sizeof reply, &size), 0);
  IS(size, need); IS(reply[0], 1); IS(reply[5], 0);
  // Status, kind, size and our number; then size and number of the instances.
  U32 *item = reply + 6, *i = item + 6;
  IS(item[0], 0); IS(item[1], 4); IS(item[3], 9); IS(item[5], n);
  // An instance has its size, id and name, and then the size of a value and the value.
  IS(i[4], 4); IS(i[6], value);
}
static H run(const W *what) {
  W line[64] = L"C:\\counters.exe "; START s = {sizeof s}; MADE m = {0}; int i = 16;
  while ((line[i++] = *what++));
  IS(CreateProcessW(0, line, 0, 0, 0, 0, 0, 0, &s, &m), 1); CloseHandle(m.thread);
  return m.process;
}
static void next(void) { SetEvent(go); IS(WaitForSingleObject(done, LONG), 0); }

void start(void) {
  W *l = GetCommandLineW(), last = 0; while (*l) last = *l++;
  go = CreateEventW(0, 0, 0, L"counters go"); done = CreateEventW(0, 0, 0, L"counters done");
  RtlInitUnicodeString(&name, NAME);
  if (last == 'p') provider();
  else if (last == 's') silent();
  else if (last == 'a') { SetEvent(done); ask(0); }
  if (last == 'p' || last == 's' || last == 'a') ExitProcess(bad);
  H p, n, a; U64 t; long long limit = -2000000;
  IS(ask(0), 0); IS(reply[0], 0); IS(size, 8);
  p = run(L"p"); IS(WaitForSingleObject(done, LONG), 0); IS(PcwCreateNotifier(&n, &name), 0);
  instances(1, 'o'); collect(n, 1, 1, 5); collect(n, 1, 1, 5);
  next(); instances(2, 'o'); collect(n, 1, 2, 5);
  next(); instances(1, 't'); collect(n, 2, 1, 6);
  CloseHandle(n); instances(1, 't');
  next(); IS(ask(0), 0); IS(reply[0], 0);
  next(); IS(ask(0), 0); IS(reply[0], 1); IS(reply[8], 0);
  SetEvent(go); IS(WaitForSingleObject(p, LONG), 0); IS(ask(0), 0); IS(reply[0], 0);
  // One that does not answer. After a timeout nothing is returned, not even the two numbers.
  p = run(L"s"); IS(WaitForSingleObject(done, LONG), 0);
  t = GetTickCount64(); IS(ask(&limit), 0); IS(size, 0); t = GetTickCount64() - t; IS(t > 150 && t < 2000, 1);
  a = run(L"a"); IS(WaitForSingleObject(done, LONG), 0); Sleep(200);
  IS(WaitForSingleObject(a, 0), 0x102); IS(TerminateProcess(a, 1), 1); IS(WaitForSingleObject(a, 1000), 0);
  IS(WaitForSingleObject(p, 0), 0x102); IS(ask(0), 0); IS(reply[0], 0); IS(WaitForSingleObject(p, 1000), 0);
  text(bad ? "FAILED\r\n" : "all passed\r\n");
  ExitProcess(bad);
}
