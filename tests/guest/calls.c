// Calls that one thread queues for another: the usual ones, which wait until it waits for them,
// and the special ones, which interrupt it. All of it is as Windows 11 answers.
typedef void *H;
typedef unsigned U32;
typedef unsigned long long U64;
typedef long long I64;
typedef unsigned char B;
typedef struct { U64 parameter; B *context; U64 zero[2]; } DATA;
#define API __declspec(dllimport)
API U32 NtQueueApcThread(H, void *, U64, U64, U64);
API U32 NtQueueApcThreadEx(H, H, void *, U64, U64, U64);
API U32 NtQueueApcThreadEx2(H, H, U32, void *, U64, U64, U64);
API U32 NtDelayExecution(int, I64 *);
API U32 NtTestAlert(void);
API U32 NtSuspendThread(H, U32 *);
API U32 NtResumeThread(H, U32 *);
API U32 NtWaitForSingleObject(H, int, I64 *);
API U32 NtCreateThreadEx(H *, U32, void *, H, void *, void *, U32, U64, U64, U64, void *);
API void RtlExitUserThread(U32);
API U64 GetTickCount64(void);
API void ExitProcess(U32);
API H GetStdHandle(U32);
API int WriteFile(H, const void *, U32, U32 *, void *);

static int bad;
static void text(const char *s) { U32 n = 0, w; while (s[n]) n++; WriteFile(GetStdHandle(-11), s, n, &w, 0); }
static void hex(U64 v) { char b[19]; int i = 18; b[i] = 0; do b[--i] = "0123456789abcdef"[v & 15]; while (v >>= 4); text(b + i); }
static void check(int line, U64 got, U64 want) {
  if (got == want) return;
  bad++; text("line 0x"); hex(line); text(": "); hex(got); text(", not "); hex(want); text("\r\n");
}
#define IS(a, b) check(__LINE__, (U64)(a), (U64)(b))
#define ME ((H)-2)
enum { SPECIAL = 1, WITH_DATA = 0x10000 };
#ifdef __aarch64__
enum { PC = 0x108, FIRST = 8 };
#else
enum { PC = 0xF8, FIRST = 0x80 };
#endif

// What ran, as the digits of a number.
static volatile U64 ran; static volatile U32 stop, in, got; static volatile U64 count, took, pc;
static void one(U64 a, U64 b, U64 c) { ran = ran << 4 | a; if (b) IS(b, a + 1), IS(c, a + 2); }
static void nest(U64 a) { one(a, 0, 0); IS(NtQueueApcThreadEx2(ME, 0, SPECIAL, one, 5, 0, 0), 0); one(a + 1, 0, 0); }
static void data(U64 a, DATA *d, U64 c) { one(a, 0, 0); IS(d->parameter, 7); IS(d->zero[0] | d->zero[1], 0); IS(c, 8); pc = *(U64 *)(d->context + PC); }
static U64 all(void) { U64 r = ran; ran = 0; return r; }
static U32 waits(int alertable, int ms) { I64 t = -10000LL * ms; return NtDelayExecution(alertable, &t); }
static void spin(U32 *last) { in = 1; while (!stop) count++; *last = 9; RtlExitUserThread(0); }
static void wait(void *alertable) { U64 t = GetTickCount64(); in = 1; got = waits(alertable != 0, 600); took = GetTickCount64() - t; RtlExitUserThread(0); }
// Registers that the calls of others must leave alone.
static void sums(U64 *bad) {
  U64 a = 1, b = 2, c = 3; double x = 1, y = 2; in = 1;
  while (!stop) {
    for (int i = 0; i < 1000; i++) a += 3, b += a & 7, c ^= b, x += 0.5, y += x * 0x1p-20;
    U64 a2 = 1, b2 = 2, c2 = 3; double x2 = 1, y2 = 2;
    for (int i = 0; i < 1000; i++) a2 += 3, b2 += a2 & 7, c2 ^= b2, x2 += 0.5, y2 += x2 * 0x1p-20;
    *bad += a != a2 || b != b2 || c != c2 || x != x2 || y != y2; count++;
    a = 1, b = 2, c = 3, x = 1, y = 2; __asm__ volatile("" : "+r"(a), "+r"(b), "+r"(c));
  }
  RtlExitUserThread(0);
}
// Another may interrupt it, too.
static void muddle(U64 *n) { volatile double x = *n; for (int i = 0; i < 20; i++) x = x * 1.5 + i; __atomic_fetch_add(n, 1, __ATOMIC_RELAXED); }
static H thread(void *f, void *arg, int suspended) {
  H h; in = stop = 0; IS(NtCreateThreadEx(&h, 0x1FFFFF, 0, (H)-1, f, arg, suspended, 0, 0, 0, 0), 0);
  while (!suspended && !in) waits(0, 1);
  return h;
}
static void until(volatile U64 *what, U64 is) { for (int i = 0; i < 5000 && *what != is; i++) waits(0, 1); }

static void own(void) {
  U32 wrong[] = {2, 3, 4, 0x20000, 0x80000000};
  for (int i = 0; i < 5; i++) IS(NtQueueApcThreadEx2(0, 0, wrong[i], one, 1, 2, 3), 0xC000000D);
  IS(NtQueueApcThreadEx2(ME, 0, 0, one, 1, 2, 3), 0); IS(all(), 0); IS(NtTestAlert(), 0); IS(all(), 1);
  IS(NtQueueApcThreadEx2(ME, 0, SPECIAL, one, 1, 2, 3), 0); IS(all(), 1);
  IS(NtQueueApcThreadEx(ME, (H)1, one, 2, 3, 4), 0); IS(all(), 2);
  IS(NtQueueApcThreadEx2(ME, 0, WITH_DATA, data, 1, 7, 8), 0); IS(all(), 0); IS(waits(1, 100), 0xC0); IS(all(), 1);
  IS(NtQueueApcThreadEx2(ME, 0, WITH_DATA | SPECIAL, data, 1, 7, 8), 0); IS(all(), 1);
  // The special one does not bring the other with it.
  NtQueueApcThread(ME, one, 1, 0, 0); NtQueueApcThreadEx2(ME, 0, SPECIAL, one, 2, 0, 0); IS(all(), 2); IS(waits(1, 100), 0xC0); IS(all(), 1);
  NtQueueApcThread(ME, nest, 1, 0, 0); NtQueueApcThread(ME, one, 3, 0, 0); IS(waits(1, 100), 0xC0); IS(all(), 0x1523);
}
static void others(void) {
  U32 last = 0; H h = thread(spin, &last, 0);
  IS(NtQueueApcThread(h, one, 1, 0, 0), 0); IS(NtQueueApcThreadEx2(h, 0, WITH_DATA | SPECIAL, data, 2, 7, 8), 0); until(&ran, 2); IS(all(), 2);
  IS(pc >= (U64)spin && pc < (U64)spin + 0x100, 1); U64 c = count; waits(0, 20); IS(count > c, 1);
  NtSuspendThread(h, 0); NtQueueApcThread(h, one, 4, 0, 0); for (int i = 2; i < 4; i++) NtQueueApcThreadEx2(h, 0, SPECIAL, one, i, 0, 0);
  waits(0, 20); IS(ran, 0); NtResumeThread(h, 0); until(&ran, 0x23); IS(all(), 0x23);
  NtQueueApcThreadEx2(h, 0, SPECIAL, nest, 1, 0, 0); until(&ran, 0x152); IS(all(), 0x152);
  stop = 1; NtWaitForSingleObject(h, 0, 0); IS(last, 9); IS(ran, 0);
  IS(NtQueueApcThread(h, one, 1, 0, 0), 0xC0000001); IS(NtQueueApcThreadEx2(h, 0, SPECIAL, one, 1, 0, 0), 0xC0000001);
  // A wait that no call may end, and one that it may.
  h = thread(wait, 0, 0); waits(0, 50); NtQueueApcThreadEx2(h, 0, SPECIAL, one, 1, 0, 0); waits(0, 50); IS(ran, 0); NtWaitForSingleObject(h, 0, 0); IS(all(), 1); IS(got, 0); IS(took >= 580, 1);
  h = thread(wait, (void *)1, 0); waits(0, 50); NtQueueApcThreadEx2(h, 0, SPECIAL, one, 1, 0, 0); NtWaitForSingleObject(h, 0, 0); IS(all(), 1); IS(got, 0xC0); IS(took < 580, 1);
  h = thread(wait, (void *)1, 1); NtResumeThread(h, 0); waits(0, 50); NtSuspendThread(h, 0); NtQueueApcThread(h, one, 4, 0, 0); for (int i = 1; i < 4; i++) NtQueueApcThreadEx2(h, 0, SPECIAL, one, i, 0, 0);
  NtResumeThread(h, 0); NtWaitForSingleObject(h, 0, 0); IS(all(), 0x1234); IS(got, 0xC0);
  // Before it begins.
  h = thread(spin, &last, 1); NtQueueApcThread(h, one, 2, 0, 0); NtQueueApcThreadEx2(h, 0, SPECIAL, one, 1, 0, 0); NtResumeThread(h, 0); until(&ran, 0x12); IS(all(), 0x12); stop = 1; NtWaitForSingleObject(h, 0, 0);
  U64 wrong = 0, n = 0; h = thread(sums, &wrong, 0);
  for (int i = 1; i <= 2000; i++) { IS(NtQueueApcThreadEx2(h, 0, SPECIAL, muddle, (U64)&n, 0, 0), 0); if (i % 4 == 0) until(&n, i); }
  until(&n, 2000); IS(n, 2000); stop = 1; NtWaitForSingleObject(h, 0, 0); IS(wrong, 0);
}
void start(void) {
  own(); others();
  text(bad ? "failed\r\n" : "all passed\r\n"); ExitProcess(bad);
}
