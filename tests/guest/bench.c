// Times system calls, and ways between two processes: has to be C:\bench.exe. Compare with `wkernel --slow`, which lets every call trap.
typedef void *H;
typedef unsigned long long U64;
typedef struct { U64 status, info; } IOSB;
typedef unsigned short W;
typedef unsigned long U32;
typedef struct { W len, max; W *buf; } USTR;
typedef struct { U64 len; H root; USTR *name; U64 flags; void *sd; void *qos; } OA;
// PORT_MESSAGE with room for 64 bytes.
typedef struct { W data, total, type, info; U64 client[2]; U32 id, pad; U64 view; char body[64]; } MSG;
#define NT __declspec(dllimport) long
NT NtWriteFile(H, H, H, H, IOSB *, const void *, unsigned long, void *, void *);
NT NtTerminateProcess(H, long);
NT NtQueryPerformanceCounter(U64 *, U64 *);
NT NtTestAlert(void);
NT NtCreateEvent(H *, unsigned, void *, int, int);
NT NtSetEvent(H, long *);
NT NtClearEvent(H);
NT NtReadFile(H, H, H, H, IOSB *, void *, unsigned long, long long *, void *);
NT NtOpenFile(H *, U32, OA *, IOSB *, U32, U32);
NT NtOpenEvent(H *, U32, OA *);
NT NtOpenKeyEx(H *, U32, OA *, U32);
NT NtClose(H);
NT NtWaitForSingleObject(H, int, long long *);
NT NtSignalAndWaitForSingleObject(H, H, int, long long *);
NT NtResumeThread(H, void *);
NT NtDelayExecution(int, long long *);
NT NtAlpcCreatePort(H *, OA *, void *);
NT NtAlpcConnectPort(H *, USTR *, OA *, void *, U32, void *, MSG *, U64 *, void *, void *, long long *);
NT NtAlpcAcceptConnectPort(H *, H, U32, OA *, void *, void *, MSG *, void *, int);
NT NtAlpcSendWaitReceivePort(H, U32, MSG *, void *, MSG *, U64 *, void *, long long *);
NT RtlCreateProcessParametersEx(void **, USTR *, USTR *, USTR *, USTR *, void *, USTR *, USTR *, USTR *, USTR *, U32);
NT RtlCreateUserProcess(USTR *, U32, void *, void *, void *, H, U32, H, H, void *);
__declspec(dllimport) int _snprintf(char *, U64, const char *, ...);
typedef struct { char pad[0x20]; H in, out, err; char p2[0x60 - 0x38]; USTR image, cmd; } PARAMS;
typedef struct { char pad[0x20]; PARAMS *params; } PEB;

enum { N = 1000000 };
static PEB *peb;

static U64 now(void) {
  U64 t, f;
  NtQueryPerformanceCounter(&t, &f);
  return t * (1000000000 / f);
}

static U64 cycles(void) {
#ifdef __x86_64__
  return __builtin_ia32_rdtsc();
#else
  return 0;
#endif
}

static void report(const char *name, int count, U64 ns, U64 cyc) {
  char b[128];
  IOSB io;
  U64 tenths = ns / (count / 10);
  int n = _snprintf(b, sizeof b, "%-26s %6llu.%llu ns %7llu cycles\n", name, tenths / 10, tenths % 10, cyc / count);
  NtWriteFile(peb->params->out, 0, 0, 0, &io, b, n, 0, 0);
}

#define TIME(name, call) TIMES(name, N, call)
#define TIMES(name, count, call)                              \
  do {                                                        \
    for (int i = 0; i < count / 10; i++) call;                    \
    U64 from = now(), c = cycles();                              \
    for (int i = 0; i < count; i++) call;                         \
    c = cycles() - c;                                         \
    report(name, count, now() - from, c);                               \
  } while (0)

static void must(long status, int line) {
  char b[64];
  IOSB io;
  if (status >= 0) return;
  NtWriteFile(peb->params->out, 0, 0, 0, &io, b, _snprintf(b, sizeof b, "FAIL line %d: %lx\n", line, status), 0, 0);
  NtTerminateProcess((H)-1, 1);
}
#define MUST(e) must(e, __LINE__)
static USTR us(W *w) { W n = 0; while (w[n]) n++; USTR s = {n * 2, n * 2 + 2, w}; return s; }
static USTR names[4];
static OA named(int i) { OA a = {48, 0, &names[i], 0x40, 0, 0}; return a; }

// One thread of each process is awake at a time. The other one answers.
enum { ROUNDS = 100000 };
static void ask(H port, MSG *m, MSG *back) {
  U64 size = sizeof *back;
  m->data = 64; m->total = sizeof *m; m->type = 0; m->id = 0;
  MUST(NtAlpcSendWaitReceivePort(port, 0x20000, m, 0, back, &size, 0, 0));
}
static void child(void) {
  H ping, pong, port = 0;
  OA a = named(0), b = named(1);
  static MSG m, back;
  MUST(NtOpenEvent(&ping, 0x1F0003, &a));
  MUST(NtOpenEvent(&pong, 0x1F0003, &b));
  for (;;) {
    MUST(NtWaitForSingleObject(ping, 0, 0));
    if (peb->params->cmd.buf[0] == 'a') break;
    MUST(NtSetEvent(pong, 0));
  }
  MUST(NtAlpcConnectPort(&port, &names[2], 0, 0, 0x20000, 0, 0, 0, 0, 0, 0));
  for (;;) ask(port, &m, &back);
}
// Answers the last message, if there is one, and gets the next.
static int answer(H port, MSG *reply, MSG *m) {
  U64 size = sizeof *m;
  MUST(NtAlpcSendWaitReceivePort(port, 0x10000, reply, 0, m, &size, 0, 0));
  return m->type & 0xFF;
}
static H spawn(W *cmd) {
  void *params;
  USTR c = us(cmd), image = us(L"\\??\\C:\\bench.exe");
  struct { U64 len; H process, thread; U64 cid[2]; char image[0x40]; } info = {sizeof info};
  MUST(RtlCreateProcessParametersEx(&params, &peb->params->image, 0, 0, &c, 0, 0, 0, 0, 0, 1));
  ((PARAMS *)params)->out = peb->params->out;
  MUST(RtlCreateUserProcess(&image, 0x40, params, 0, 0, 0, 1, 0, 0, &info));
  MUST(NtResumeThread(info.thread, 0));
  return info.process;
}
static void processes(void) {
  H ping, pong, port, client = 0, other;
  OA a = named(0), b = named(1), c = named(2);
  static MSG m;
  U64 limits[9] = {0, 0, 0x1000};
  MUST(NtCreateEvent(&ping, 0x1F0003, &a, 1, 0));
  MUST(NtCreateEvent(&pong, 0x1F0003, &b, 1, 0));
  MUST(NtAlpcCreatePort(&port, &c, limits));
  other = spawn(L"events");
  TIMES("events between processes", ROUNDS, (NtSetEvent(ping, 0), NtWaitForSingleObject(pong, 0, 0)));
  NtTerminateProcess(other, 0);
  other = spawn(L"alpc");
  MUST(NtSetEvent(ping, 0));
  while (answer(port, 0, &m) != 1) MUST(NtAlpcAcceptConnectPort(&client, port, 0, 0, 0, 0, &m, 0, 1));
  TIMES("ALPC between processes", ROUNDS, answer(port, &m, &m));
  NtTerminateProcess(other, 0);
}

void start(PEB *p) {
  U64 t, f;
  H e;
  peb = p;
  names[0] = us(L"\\BenchPing");
  names[1] = us(L"\\BenchPong");
  names[2] = us(L"\\BenchPort");
  names[3] = us(L"\\BenchEvent");
  if (p->params->cmd.buf[0] == 'e' || p->params->cmd.buf[0] == 'a') child();
  if (NtCreateEvent(&e, 0x1F0003, 0, 0, 0)) NtTerminateProcess((H)-1, 1);
  TIME("NtTestAlert", NtTestAlert());
  TIME("NtQueryPerformanceCounter", NtQueryPerformanceCounter(&t, &f));
  TIME("NtSetEvent", NtSetEvent(e, 0));
  TIME("NtClearEvent", NtClearEvent(e));
  TIME("NtWaitForSingleObject", (NtSetEvent(e, 0), NtWaitForSingleObject(e, 0, 0)));
  H named_event, other;
  OA ev = named(3);
  MUST(NtCreateEvent(&named_event, 0x1F0003, &ev, 1, 0));
  TIME("NtOpenEvent, NtClose", (NtOpenEvent(&other, 0x100000, &ev), NtClose(other)));
  USTR key = us(L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Session Manager");
  OA at = {48, 0, &key, 0x40, 0, 0};
  TIME("NtOpenKeyEx, NtClose", (MUST(NtOpenKeyEx(&other, 0x20019, &at, 0)), NtClose(other)));
  static char page[65536];
  USTR n = us(L"\\SystemRoot\\System32\\ntdll.dll");
  OA a = {48, 0, &n, 0x40, 0, 0};
  IOSB io;
  H file;
  long long zero = 0;
  TIMES("NtOpenFile for attributes, NtClose", N / 10, (MUST(NtOpenFile(&file, 0x100080, &a, &io, 7, 0x20)), NtClose(file)));
  TIMES("NtOpenFile to read, NtClose", N / 10, (MUST(NtOpenFile(&file, 0x80100000, &a, &io, 7, 0x20)), NtClose(file)));
  MUST(NtOpenFile(&file, 0x80100000, &a, &io, 7, 0x20));
  TIME("NtReadFile, 64 bytes", NtReadFile(file, 0, 0, 0, &io, page, 64, &zero, 0));
  TIME("NtReadFile, 4 KiB", NtReadFile(file, 0, 0, 0, &io, page, 4096, &zero, 0));
  TIMES("NtReadFile, 64 KiB", N / 10, NtReadFile(file, 0, 0, 0, &io, page, 65536, &zero, 0));
  processes();
  NtTerminateProcess((H)-1, 0);
}
