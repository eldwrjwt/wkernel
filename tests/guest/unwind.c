// Faults of the processor that a function further out handles: what is left on the way runs its
// ends, and the one that handles it finds its variables as they were.
typedef void *H;
typedef unsigned long long U64;
typedef unsigned U32;
typedef struct { U64 a, b; } IOSB;
typedef struct { U32 code, flags; void *next, *at; U32 n; U64 info[15]; } RECORD;
typedef struct { RECORD *record; void *context; } POINTERS;
typedef struct { char pad[0x20]; H in, out, err; } PARAMS;
typedef struct { char pad[0x20]; PARAMS *params; } PEB;
#define API __declspec(dllimport)
API long NtWriteFile(H, H, void *, void *, IOSB *, const void *, U32, void *, void *);
API long NtQueueApcThread(H, void *, void *, void *, void *);
API long NtTestAlert(void);
API long NtTerminateProcess(H, long);
API int _snprintf(char *, U64, const char *, ...);
#define CODE(x) ((U32)(x))
#define OWN __declspec(noinline) static
enum { ACCESS_VIOLATION = 0xC0000005, ILLEGAL = 0xC000001D };

static PEB *peb; static int bad, done; static volatile U32 trace; static RECORD seen;
static void say(const char *f, U64 a, U64 b, U64 c) {
  char s[200]; IOSB io; int n = _snprintf(s, sizeof s, f, a, b, c);
  NtWriteFile(peb->params->out, 0, 0, 0, &io, s, n, 0, 0);
}
static void is(const char *what, U64 got, U64 want) { done++; if (got != want) bad++, say("FAILED %s: %llx, not %llx\n", (U64)what, got, want); }
static int keep(POINTERS *p) { seen = *p->record; return 1; }

static void hit(int kind) {
  switch (kind) {
  case 0: *(volatile U32 *)0x10 = 1; break;
  case 1: trace = *(volatile U32 *)0x20; break;
#ifdef __aarch64__
  // The compiler's trap is a breakpoint there.
  case 2: __asm__ volatile("udf #0"); break;
#else
  case 2: __builtin_trap(); break;
#endif
  // A call to nowhere: the frame that is unwound first is none of a function.
  case 3: ((void (*)(void))0x40)(); break;
  }
  trace += 1000;
}
// The compiler takes away handlers around what it knows to raise nothing.
static void (*volatile fault)(int) = hit;
OWN void middle(int kind) { __try { fault(kind); trace += 1000; } __finally { trace = trace * 10 + 1; } }
OWN U32 outer(int kind, U64 a, U64 b) {
  U64 x = a * 3, y = b * 5, z = a ^ b;
  trace = 0;
  __try { __try { middle(kind); } __finally { trace = trace * 10 + 2; } }
  __except (keep(_exception_info())) { return x == a * 3 && y == b * 5 && z == (a ^ b) ? _exception_code() : 0; }
  return 1;
}
// The handler has a fault of its own before the first is done with.
OWN U32 twice(void) {
  U32 n = 0;
  __try { fault(0); } __except (1) { __try { fault(1); } __except (keep(_exception_info())) { n = _exception_code(); } }
  return n;
}
OWN int guarded(void) { __try { fault(1); } __except (1) { return 0; } return 1; }
OWN U32 filters(void) { __try { fault(0); } __except (guarded() || keep(_exception_info())) { return _exception_code(); } return 1; }
static void late(void *a, void *b, void *c) { fault(1); }
OWN U32 routine(void) {
  NtQueueApcThread((H)-2, late, 0, 0, 0);
  __try { __try { NtTestAlert(); } __finally { trace = 7; } } __except (1) { return _exception_code(); }
  return 1;
}

void start(PEB *p) {
  peb = p;
  for (int i = 0; i < 3; i++) {
    is("a write", outer(0, 7, 9), CODE(ACCESS_VIOLATION)); is("its kind", seen.info[0], 1); is("its address", seen.info[1], 0x10); is("the way out", trace, 12);
    is("a read", outer(1, 8, 1), CODE(ACCESS_VIOLATION)); is("its kind", seen.info[0], 0); is("its address", seen.info[1], 0x20); is("the way out", trace, 12);
    is("an instruction", outer(2, 3, 4), CODE(ILLEGAL)); is("the way out", trace, 12);
    is("a call", outer(3, 3, 4), CODE(ACCESS_VIOLATION)); is("the way out", trace, 12);
    is("a fault in a handler", twice(), CODE(ACCESS_VIOLATION)); is("its address", seen.info[1], 0x20);
    is("a fault in a filter", filters(), CODE(ACCESS_VIOLATION)); is("the first's address", seen.info[1], 0x10);
    trace = 0; is("a fault in an APC", routine(), CODE(ACCESS_VIOLATION)); is("the way out", trace, 7);
  }
  if (bad) say("%llu of %llu FAILED\n", bad, done, 0);
  else say("all passed: %llu\n", done, 0, 0);
  NtTerminateProcess((H)-1, bad != 0);
}
