// What becomes of system calls that are given addresses with nothing there: they fail, and leave
// nothing locked behind. And threads that come and go, and files that are renamed before they go.
typedef void *H;
typedef unsigned long long U64;
typedef unsigned U32;
typedef unsigned short W;
typedef struct { U64 status, info; } IOSB;
typedef struct { W len, max; W *buf; } USTR;
typedef struct { U64 len; H root; USTR *name; U64 flags; void *sd; void *qos; } OA;
#define NT __declspec(dllimport) long
NT NtWriteFile(H, H, void *, void *, IOSB *, const void *, U32, void *, void *);
NT NtReadFile(H, H, void *, void *, IOSB *, void *, U32, void *, void *);
NT NtCreateFile(H *, U32, OA *, IOSB *, void *, U32, U32, U32, U32, void *, U32);
NT NtQueryAttributesFile(OA *, void *);
NT NtSetInformationFile(H, IOSB *, void *, U32, U32);
NT NtQueryInformationFile(H, IOSB *, void *, U32, U32);
NT NtQueryDirectoryFile(H, H, void *, void *, IOSB *, void *, U32, U32, U32, USTR *, U32);
NT NtCreateNamedPipeFile(H *, U32, OA *, IOSB *, U32, U32, U32, U32, U32, U32, U32, U32, U32, long long *);
NT NtOpenFile(H *, U32, OA *, IOSB *, U32, U32);
NT NtFsControlFile(H, H, void *, void *, IOSB *, U32, void *, U32, void *, U32);
NT NtCreateEvent(H *, U32, OA *, U32, U32);
NT NtSetEvent(H, U32 *);
NT NtQueryEvent(H, U32, void *, U32, U32 *);
NT NtCreateSection(H *, U32, OA *, long long *, U32, U32, H);
NT NtMapViewOfSection(H, H, void **, U64, U64, long long *, U64 *, U32, U32, U32);
NT NtAllocateVirtualMemory(H, void **, U64, U64 *, U32, U32);
NT NtProtectVirtualMemory(H, void **, U64 *, U32, U32 *);
NT NtReadVirtualMemory(H, void *, void *, U64, U64 *);
NT NtQueryVirtualMemory(H, void *, U32, void *, U64, U64 *);
NT NtQuerySystemInformation(U32, void *, U32, U32 *);
NT NtQueryInformationProcess(H, U32, void *, U32, U32 *);
NT NtOpenKey(H *, U32, OA *);
NT NtQueryValueKey(H, USTR *, U32, void *, U32, U32 *);
NT NtEnumerateKey(H, U32, U32, void *, U32, U32 *);
NT NtWaitForMultipleObjects(U32, H *, U32, U32, long long *);
NT NtWaitForSingleObject(H, U32, long long *);
NT NtDelayExecution(U32, long long *);
NT NtCreateThreadEx(H *, U32, void *, H, void *, void *, U32, U64, U64, U64, void *);
NT NtGetContextThread(H, void *);
NT NtSetContextThread(H, void *);
NT NtContinue(void *, U32);
NT NtOpenProcessToken(H, U32, H *);
NT NtQueryInformationToken(H, U32, void *, U32, U32 *);
NT NtQueryPerformanceCounter(U64 *, U64 *);
NT NtClose(H);
NT NtTerminateProcess(H, long);
NT NtTerminateThread(H, long);
__declspec(dllimport) int _snprintf(char *, U64, const char *, ...);
typedef struct { char pad[0x20]; H in, out, err; } PARAMS;
typedef struct { char pad[0x20]; PARAMS *params; } PEB;

#define ME ((H)-1)
#define VIOLATION 0xC0000005
static PEB *peb;
static int bad, done;
static void say(const char *f, U64 a, U64 b, U64 c) {
  char s[200];
  IOSB io;
  int n = _snprintf(s, sizeof s, f, a, b, c);
  NtWriteFile(peb->params->out, 0, 0, 0, &io, s, n, 0, 0);
}
static void is(const char *what, U32 got, U32 want) {
  done++;
  if (got == want) return;
  bad++;
  say("FAIL: %s is %llx, not %llx\n", (U64)what, got, want);
}
#define ST(e, v) is(#e, (U32)(e), (U32)(v))
#define NO(e) ST(e, VIOLATION)
static USTR us(W *w) { W n = 0; while (w[n]) n++; USTR s = {n * 2, n * 2 + 2, w}; return s; }

// As RtlExitUserThread says it: with a handle a translator leaves what it has for the thread.
static void ends(void *p) { (void)p; NtTerminateThread(0, 0); }
static void reads(void *p) {
  char b[16];
  IOSB io;
  NtReadFile(p, 0, 0, 0, &io, b, 16, 0, 0);
  NtTerminateThread((H)-2, 0);
}

// Every address is bad in its own way: nothing, read-only where it matters, the kernel's own, and
// none at all in this architecture.
static void all_bad(char *none, char *page) {
  H h = 0, e = 0, t = 0;
  IOSB io;
  U32 n;
  static char buf[4096] __attribute__((aligned(16)));
  char *places[] = {none, none + 1, none + 4093, (char *)8, (char *)0x7000000000000000};
  USTR key = us(u"\\Registry\\Machine\\SYSTEM"), value = us(u"Nothing");
  OA oa = {48, 0, &key, 0x40, 0, 0};
  ST(NtCreateEvent(&e, 0x1F0003, 0, 0, 0), 0);
  ST(NtOpenKey(&h, 0x20019, &oa), 0);
  ST(NtOpenProcessToken(ME, 8, &t), 0);
  for (int i = 0; i < 5; i++) {
    char *p = places[i];
    OA o2 = {48, 0, (USTR *)p, 0x40, 0, 0};
    USTR s2 = {20, 20, (W *)p};
    OA o3 = {48, 0, &s2, 0x40, 0, 0};
    NO(NtCreateEvent((H *)p, 0x1F0003, 0, 0, 0));
    NO(NtCreateEvent(&h, 0x1F0003, (OA *)p, 0, 0));
    NO(NtCreateEvent(&h, 0x1F0003, &o2, 0, 0));
    NO(NtCreateEvent(&h, 0x1F0003, &o3, 0, 0));
    NO(NtSetEvent(e, (U32 *)p));
    NO(NtQueryEvent(e, 0, p, 8, 0));
    NO(NtWaitForMultipleObjects(2, (H *)p, 1, 0, 0));
    NO(NtDelayExecution(0, (long long *)p));
    NO(NtQueryPerformanceCounter((U64 *)p, 0));
    NO(NtQuerySystemInformation(0, p, 64, &n));
    NO(NtQueryInformationProcess(ME, 0, p, 48, &n));
    NO(NtQueryInformationToken(t, 1, p, 200, &n));
    NO(NtGetContextThread((H)-2, p));
    NO(NtSetContextThread((H)-2, p));
    NO(NtOpenKey((H *)p, 0x20019, &oa));
    NO(NtOpenKey(&h, 0x20019, &o3));
    NO(NtEnumerateKey(h, 0, 0, p, 200, &n));
    NO(NtEnumerateKey(h, 0, 0, buf, 200, (U32 *)p));
    NO(NtQueryValueKey(h, (USTR *)p, 2, buf, 200, &n));
    NO(NtAllocateVirtualMemory(ME, (void **)p, 0, (U64 *)buf, 0x1000, 4));
    NO(NtQueryVirtualMemory(ME, buf, 0, p, 48, 0));
    NO(NtQueryAttributesFile(&o3, buf));
    NO(NtOpenFile(&h, 0x100001, &o3, &io, 3, 0x20));
  }
  // What cannot be written but read.
  U64 size = 4096;
  void *at = page;
  ST(NtProtectVirtualMemory(ME, &at, &size, 2, &n), 0);
  NO(NtSetEvent(e, (U32 *)page));
  NO(NtQueryPerformanceCounter((U64 *)page, 0));
  ST(NtProtectVirtualMemory(ME, &at, &size, 4, &n), 0);
  ST(NtSetEvent(e, (U32 *)page), 0);
  // A guard page is one only once.
  ST(NtProtectVirtualMemory(ME, &at, &size, 0x104, &n), 0);
  ST(NtSetEvent(e, (U32 *)page), 0x80000001);
  ST(NtSetEvent(e, (U32 *)page), 0);
  ST(NtQueryValueKey(h, &value, 2, buf, 200, &n), 0xC0000034);
  NtClose(e), NtClose(h), NtClose(t);
}

static void pipes(char *none) {
  USTR name = us(u"\\??\\pipe\\faults");
  OA oa = {48, 0, &name, 0x40, 0, 0};
  IOSB io;
  long long wait = -500000;
  H s = 0, c = 0, t = 0;
  char b[16] = {0};
  ST(NtCreateNamedPipeFile(&s, 0xC0100000, &oa, &io, 3, 3, 0x20, 0, 0, 0, 1, 4096, 4096, &wait), 0);
  ST(NtOpenFile(&c, 0xC0100000, &oa, &io, 3, 0x20), 0);
  NO(NtWriteFile(c, 0, 0, 0, &io, none, 8, 0, 0));
  ST(NtWriteFile(c, 0, 0, 0, &io, "12345678", 8, 0, 0), 0);
  NO(NtReadFile(s, 0, 0, 0, &io, none, 8, 0, 0));
  NO(NtFsControlFile(s, 0, 0, 0, &io, 0x11400C, 0, 0, none, 40));
  ST(NtWriteFile(c, 0, 0, 0, &io, "abcdefgh", 8, 0, 0), 0);
  ST(NtReadFile(s, 0, 0, 0, &io, b, 16, 0, 0), 0);
  // One that waits for data is given it by this thread.
  ST(NtCreateThreadEx(&t, 0x1FFFFF, 0, ME, reads, s, 0, 0, 0, 0, 0), 0);
  long long ms = -200000;
  NtDelayExecution(0, &ms);
  ST(NtWriteFile(c, 0, 0, 0, &io, "x", 1, 0, 0), 0);
  ST(NtWaitForSingleObject(t, 0, 0), 0);
  NtClose(t), NtClose(s), NtClose(c);
}

static long make(H *h, USTR *n, U32 disposition, U32 options) {
  OA oa = {48, 0, n, 0x40, 0, 0};
  IOSB io;
  *h = 0;
  return NtCreateFile(h, 0xC0110000, &oa, &io, 0, 0x80, 7, disposition, options | 0x20, 0, 0);
}
static void files(char *none) {
  USTR one = us(u"\\??\\C:\\one.tmp"), two = us(u"\\??\\C:\\two.tmp");
  H a = 0, b = 0;
  IOSB io;
  char info[64] = {0};
  ST(make(&a, &one, 2, 0x1000), 0);
  ST(NtWriteFile(a, 0, 0, 0, &io, "first", 5, 0, 0), 0);
  NO(NtWriteFile(a, 0, 0, 0, &io, none, 5, 0, 0));
  long long zero = 0;
  NO(NtReadFile(a, 0, 0, 0, &io, none, 5, &zero, 0));
  NO(NtQueryInformationFile(a, &io, none, 24, 5));
  NO(NtSetInformationFile(a, &io, none, 8, 20));
  // FILE_RENAME_INFORMATION
  *(U32 *)(info + 16) = two.len;
  for (int i = 0; i < two.len / 2; i++) ((W *)(info + 20))[i] = two.buf[i];
  ST(NtSetInformationFile(a, &io, info, 20 + two.len, 10), 0);
  // Another file takes the name; it stays when the first, to be deleted on close, goes.
  ST(make(&b, &one, 2, 0), 0);
  NtClose(a);
  ST(make(&a, &two, 1, 0), 0xC0000034);
  NtClose(b);
  ST(make(&b, &one, 1, 0x1000), 0);
  NtClose(b);
}

void start(PEB *p) {
  peb = p;
  void *none = 0;
  U64 size = 0x10000;
  ST(NtAllocateVirtualMemory(ME, &none, 0, &size, 0x2000, 4), 0);
  void *page = 0;
  size = 0x1000;
  ST(NtAllocateVirtualMemory(ME, &page, 0, &size, 0x3000, 4), 0);
  for (int i = 0; i < 20; i++) {
    all_bad(none, page);
    pipes(none);
  }
  files(none);
  // More threads than there is room for if they left anything.
  for (int i = 0; i < 6000; i++) {
    H t[2] = {0, 0};
    for (int k = 0; k < 2; k++) ST(NtCreateThreadEx(&t[k], 0x1FFFFF, 0, ME, ends, 0, 0, 0, 0, 0, 0), 0);
    ST(NtWaitForMultipleObjects(2, t, 0, 0, 0), 0);
    NtClose(t[0]), NtClose(t[1]);
  }
  say(bad ? "%llu of %llu FAILED\n" : "%llu wrong of %llu checks\n", bad, done, 0);
  // The stack is gone: the process ends with that, and nothing else does.
  NtTerminateProcess(ME, bad ? 1 : 0);
}
