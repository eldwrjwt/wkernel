// Times calls that take the locks of the registry and of the object tables: alone, with many handles,
// and while three other processes make the same calls. Of many short rounds the best counts, so that
// other work on the machine matters little; with the other processes the middle one, as the best is one
// in which they did not run. A busy host may keep all of them on one processor, and then they never
// meet: pin them from outside (taskset). Has to be C:\contend.exe.
typedef void *H;
typedef unsigned long long U64;
typedef unsigned short W;
typedef unsigned U32;
typedef struct { W len, max; W *buf; } USTR;
typedef struct { U64 len; H root; USTR *name; U64 flags; void *sd, *qos; } OA;
typedef struct { char pad[0x20]; H in, out, err; char p2[0x60 - 0x38]; USTR image, cmd; } PARAMS;
typedef struct { char pad[0x20]; PARAMS *params; } PEB;
#define NT __declspec(dllimport) int
NT NtWriteFile(H, H, H, H, U64 *, const void *, U32, void *, void *);
NT NtTerminateProcess(H, int);
NT NtQueryPerformanceCounter(U64 *, U64 *);
NT NtOpenKeyEx(H *, U32, OA *, U32);
NT NtQueryKey(H, U32, void *, U32, U32 *);
NT NtQueryValueKey(H, USTR *, U32, void *, U32, U32 *);
NT NtEnumerateKey(H, U32, U32, void *, U32, U32 *);
NT NtCreateEvent(H *, U32, void *, U32, U32);
NT NtSetEvent(H, U32 *);
NT NtClose(H);
NT NtResumeThread(H, U32 *);
NT NtDelayExecution(U32, long long *);
NT NtQueryInformationToken(H, U32, void *, U32, U32 *);
NT RtlCreateProcessParametersEx(void **, USTR *, USTR *, USTR *, USTR *, void *, USTR *, USTR *, USTR *, USTR *, U32);
NT RtlCreateUserProcess(USTR *, U32, void *, void *, void *, H, U32, H, H, void *);
NT _snprintf(char *, U64, const char *, ...);

enum { ROUNDS = 400, CALLS = 250, OTHERS = 3, MANY = 3000 };
static PEB *peb;
static char buf[4096];

static USTR us(W *w) { W n = 0; while (w[n]) n++; USTR s = {n * 2, n * 2 + 2, w}; return s; }
static void must(int status, int line) {
  U64 io[2];
  if (status >= 0) return;
  NtWriteFile(peb->params->out, 0, 0, 0, io, buf, _snprintf(buf, sizeof buf, "FAILED line %d: %x\n", line, status), 0, 0);
  NtTerminateProcess((H)-1, 1);
}
#define MUST(e) must(e, __LINE__)
static U64 now(void) { U64 t, f; NtQueryPerformanceCounter(&t, &f); return t * (1000000000 / f); }

static H key;
static USTR value;
static H open(void) {
  USTR n = us(L"\\Registry\\Machine\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion");
  OA a = {sizeof a, 0, &n, 0x40};
  H h;
  MUST(NtOpenKeyEx(&h, 0x20019, &a, 0));
  return h;
}
static void event(void) { H h; MUST(NtCreateEvent(&h, 0x1F0003, 0, 0, 0)); MUST(NtClose(h)); }
static void mix(void) {
  U32 n;
  H h = open();
  MUST(NtQueryKey(h, 7, buf, sizeof buf, &n));
  MUST(NtQueryKey(h, 4, buf, sizeof buf, &n));
  MUST(NtQueryValueKey(h, &value, 2, buf, sizeof buf, &n));
  MUST(NtClose(h));
  event();
}

// Tenths of nanoseconds per call in the round at place `nth` of the sorted rounds.
static int nth;
static U64 pick(U64 *t) {
  for (int i = 1; i < ROUNDS; i++) {
    U64 x = t[i];
    int k = i;
    for (; k && t[k - 1] > x; k--) t[k] = t[k - 1];
    t[k] = x;
  }
  return t[nth] * 10 / CALLS;
}
#define TIME(call) ({                                                \
    static U64 took[ROUNDS];                                         \
    for (int r = 0; r < ROUNDS; r++) {                               \
      U64 from = now();                                              \
      for (int i = 0; i < CALLS; i++) call;                          \
      took[r] = now() - from;                                        \
    }                                                                \
    pick(took); })
enum { KINDS = 9 };
static const char *const NAMES[KINDS] = {"NtOpenKeyEx, NtClose", "NtQueryKey, handle tags", "NtQueryKey, lengths",
  "NtQueryValueKey", "NtEnumerateKey", "NtCreateEvent, NtClose", "NtSetEvent", "NtQueryInformationToken", "all of these"};
static void measure(U64 *t) {
  U32 n;
  H e;
  MUST(NtCreateEvent(&e, 0x1F0003, 0, 1, 0));
  *t++ = TIME(MUST(NtClose(open())));
  *t++ = TIME(MUST(NtQueryKey(key, 7, buf, sizeof buf, &n)));
  *t++ = TIME(MUST(NtQueryKey(key, 4, buf, sizeof buf, &n)));
  *t++ = TIME(MUST(NtQueryValueKey(key, &value, 2, buf, sizeof buf, &n)));
  *t++ = TIME(MUST(NtEnumerateKey(key, i % 8, 0, buf, sizeof buf, &n)));
  *t++ = TIME(event());
  *t++ = TIME(MUST(NtSetEvent(e, 0)));
  *t++ = TIME(MUST(NtQueryInformationToken((H)-6, 1, buf, sizeof buf, &n)));
  *t++ = TIME(mix());
  MUST(NtClose(e));
}

static H spawn(void) {
  void *params;
  USTR c = us(L"other"), image = us(L"\\??\\C:\\contend.exe");
  struct { U64 len; H process, thread; U64 cid[2]; char image[0x40]; } info = {sizeof info};
  MUST(RtlCreateProcessParametersEx(&params, &peb->params->image, 0, 0, &c, 0, 0, 0, 0, 0, 1));
  ((PARAMS *)params)->out = peb->params->out;
  MUST(RtlCreateUserProcess(&image, 0x40, params, 0, 0, 0, 1, 0, 0, &info));
  MUST(NtResumeThread(info.thread, 0));
  return info.process;
}

void start(PEB *p) {
  static U64 t[3][KINDS];
  static H many[MANY];
  U64 io[2];
  H others[OTHERS];
  peb = p;
  value = us(L"CurrentBuildNumber");
  if (p->params->cmd.buf[0] == 'o') for (;;) mix();
  key = open();
  measure(t[0]);
  for (int i = 0; i < MANY; i++) MUST(NtCreateEvent(&many[i], 0x1F0003, 0, 0, 0));
  measure(t[1]);
  for (int i = 0; i < MANY; i++) MUST(NtClose(many[i]));
  for (int i = 0; i < OTHERS; i++) others[i] = spawn();
  long long wait = -2000000;
  MUST(NtDelayExecution(0, &wait));
  nth = ROUNDS / 2;
  measure(t[2]);
  for (int i = 0; i < OTHERS; i++) MUST(NtTerminateProcess(others[i], 0));
  for (int k = 0; k < KINDS; k++) {
    int n = _snprintf(buf, sizeof buf, "%-26s %6llu ns  %6llu ns with many handles  %6llu ns with others\n",
                      NAMES[k], t[0][k] / 10, t[1][k] / 10, t[2][k] / 10);
    NtWriteFile(p->params->out, 0, 0, 0, io, buf, n, 0, 0);
  }
  NtTerminateProcess((H)-1, 0);
}
