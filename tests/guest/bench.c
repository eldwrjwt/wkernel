// Times cheap system calls. Compare with `wkernel --slow`, which lets every call trap.
typedef void *H;
typedef unsigned long long U64;
typedef struct { U64 status, info; } IOSB;
#define NT __declspec(dllimport) long
NT NtWriteFile(H, H, H, H, IOSB *, const void *, unsigned long, void *, void *);
NT NtTerminateProcess(H, long);
NT NtQueryPerformanceCounter(U64 *, U64 *);
NT NtTestAlert(void);
NT NtCreateEvent(H *, unsigned, void *, int, int);
NT NtSetEvent(H, long *);
NT NtClearEvent(H);
__declspec(dllimport) int _snprintf(char *, U64, const char *, ...);
typedef struct { char pad[0x20]; H in, out, err; } PARAMS;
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

static void report(const char *name, U64 ns, U64 cyc) {
  char b[128];
  IOSB io;
  U64 tenths = ns / (N / 10);
  int n = _snprintf(b, sizeof b, "%-26s %6llu.%llu ns %7llu cycles\n", name, tenths / 10, tenths % 10, cyc / N);
  NtWriteFile(peb->params->out, 0, 0, 0, &io, b, n, 0, 0);
}

#define TIME(name, call)                                      \
  do {                                                        \
    for (int i = 0; i < N / 10; i++) call;                    \
    U64 from = now(), c = cycles();                              \
    for (int i = 0; i < N; i++) call;                         \
    c = cycles() - c;                                         \
    report(name, now() - from, c);                               \
  } while (0)

void start(PEB *p) {
  U64 t, f;
  H e;
  peb = p;
  if (NtCreateEvent(&e, 0x1F0003, 0, 0, 0)) NtTerminateProcess((H)-1, 1);
  TIME("NtTestAlert", NtTestAlert());
  TIME("NtQueryPerformanceCounter", NtQueryPerformanceCounter(&t, &f));
  TIME("NtSetEvent", NtSetEvent(e, 0));
  TIME("NtClearEvent", NtClearEvent(e));
  NtTerminateProcess((H)-1, 0);
}
