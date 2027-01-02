// Locks and alerts between many threads: no wake-up may be lost, whatever else happens to the threads.
typedef void *H;
typedef unsigned int U32;
typedef unsigned long long U64;
typedef long long I64;
#define API __declspec(dllimport)
API H CreateThread(void *, U64, U32 (*)(void *), void *, U32, U32 *);
API U32 SuspendThread(H);
API U32 ResumeThread(H);
API U32 QueueUserAPC(void (*)(U64), H, U64);
API U32 SleepEx(U32, int);
API void Sleep(U32);
API U32 GetCurrentThreadId(void);
API void ExitProcess(U32);
API H GetStdHandle(U32);
API int WriteFile(H, const void *, U32, U32 *, void *);
API U32 NtAlertThreadByThreadId(U64);
API U32 NtWaitForAlertByThreadId(void *, const I64 *);
API U32 NtYieldExecution(void);
API void RtlAcquireSRWLockExclusive(void *);
API void RtlReleaseSRWLockExclusive(void *);
API void RtlAcquireSRWLockShared(void *);
API void RtlReleaseSRWLockShared(void *);
API U32 RtlInitializeCriticalSection(void *);
API U32 RtlEnterCriticalSection(void *);
API U32 RtlLeaveCriticalSection(void *);
API U32 RtlSleepConditionVariableSRW(void *, void *, const I64 *, U32);
API void RtlWakeConditionVariable(void *);
API void RtlWakeAllConditionVariable(void *);
API U32 RtlWaitOnAddress(const void *, const void *, U64, const I64 *);
API void RtlWakeAddressSingle(const void *);

enum { N = 24 };
static void text(const char *s) { U32 n = 0, w; while (s[n]) n++; WriteFile(GetStdHandle(-11), s, n, &w, 0); }
static void hex(U64 v) { char b[20]; int i = 19; b[i] = 0; do b[--i] = "0123456789abcdef"[v & 15]; while (v >>= 4); text(b + i); text(" "); }

static H thread[N];
static volatile U32 id[N], over, done, phase;
static volatile U64 steps[N];
static volatile U32 flag[N];
static U64 lock[4], cond[2], section[2][8]; static volatile U32 word, turn, in;
static void hurt(const char *s) { text(s); text(": FAILED\r\n"); ExitProcess(2); }
#ifdef __aarch64__
#define PAUSE "yield"
#else
#define PAUSE "pause"
#endif
static void spin(U32 n) { while (n--) __asm__ volatile(PAUSE); }

// A ring of threads: each waits for its flag, and hands it on.
static void ring(U32 i) {
  while (!flag[i]) { if (over) return; U32 s = NtWaitForAlertByThreadId((void *)&flag[i], 0); if (s != 0x101) hurt("no alert"); }
  flag[i] = 0; U32 to = (i + 8) % N; __atomic_store_n(&flag[to], 1, 5); NtAlertThreadByThreadId(id[to]);
}
// The same where the waits end by themselves, too.
static void timed(U32 i) {
  I64 t = -(I64)(steps[i] % 7) * 300;
  while (!flag[i]) { if (over) return; NtWaitForAlertByThreadId((void *)&flag[i], steps[i] & 1 ? &t : 0); }
  flag[i] = 0; U32 to = (i + 8) % N; __atomic_store_n(&flag[to], 1, 5); NtAlertThreadByThreadId(id[to]);
}
static void srw(U32 i) {
  U64 *l = &lock[i & 1];
  if (i % 3) { RtlAcquireSRWLockExclusive(l); l[2]++; spin(steps[i] & 63); RtlReleaseSRWLockExclusive(l); }
  else { RtlAcquireSRWLockShared(l); spin(steps[i] & 127); RtlReleaseSRWLockShared(l); }
}
// As the shell does: out of one lock into the next, while others queue for both.
static void chain(U32 i) {
  RtlAcquireSRWLockExclusive(&lock[0]); spin(30); RtlAcquireSRWLockExclusive(&lock[1]); RtlReleaseSRWLockExclusive(&lock[0]); spin(steps[i] & 255); RtlReleaseSRWLockExclusive(&lock[1]);
  RtlEnterCriticalSection(section[0]); spin(20); RtlLeaveCriticalSection(section[0]);
}
static void conds(U32 i) {
  RtlAcquireSRWLockExclusive(&lock[0]);
  U32 mine = i % 6;
  while (turn % 6 != mine && !over) RtlSleepConditionVariableSRW(&cond[0], &lock[0], 0, 0);
  turn++; RtlReleaseSRWLockExclusive(&lock[0]); RtlWakeAllConditionVariable(&cond[0]);
}
static void address(U32 i) {
  if (i & 1) { __atomic_fetch_add(&word, 1, 5); RtlWakeAddressSingle((void *)&word); spin(50); return; }
  U32 v = word; I64 t = -20000; RtlWaitOnAddress((void *)&word, &v, 4, &t);
}
static void (*const work[])(U32) = { ring, timed, srw, chain, conds, address };
enum { PHASES = sizeof work / sizeof *work };
static const char *const names[] = { "ring", "timed", "srw", "chain", "conds", "address" };

static void apc(U64 x) { (void)x; }
static U32 run(void *p) {
  U32 i = (U32)(U64)p, k = 0; id[i] = GetCurrentThreadId(); __atomic_fetch_add(&in, 1, 5);
  for (; k < PHASES * 2; k++) {
    while (phase != k) Sleep(1);
    // The locks of ntdll.dll do not stand an alert that is left from another use: who is woken by it may queue
    // again in the same place while the one that lets it in is not done with that place.
    I64 no = 0; NtWaitForAlertByThreadId(0, &no);
    while (!over) { work[k / 2](i); steps[i]++; }
    __atomic_fetch_add(&done, 1, 5);
  }
  return 0;
}
// Who stood still is told with what it waits for.
static void look(U32 k) {
  U64 was[N];
  for (U32 i = 0; i < N; i++) was[i] = steps[i];
  U32 ms = 0;
  for (; ms < 1500; ms += 15) {
    Sleep(15);
    // In the second round others disturb them.
    if (k & 1) for (U32 i = ms / 15 % 5; i < N; i += 5) { SuspendThread(thread[i]); QueueUserAPC(apc, thread[i], 0); ResumeThread(thread[i]); }
  }
  U32 still = 0;
  for (U32 i = 0; i < N; i++) if (was[i] == steps[i]) still++;
  if (still) {
    for (U32 more = 0; more < 20; more++) { Sleep(100); }
    still = 0;
    for (U32 i = 0; i < N; i++) if (was[i] == steps[i]) { still++; text("still: "); hex(i); hex(id[i]); hex(flag[i]); hex(steps[i]); text("\r\n"); }
  }
  if (still) { text(names[k / 2]); text(k & 1 ? " disturbed" : ""); text(": "); hex(still); hex(lock[0]); hex(lock[1]); hex(cond[0]); hex(section[0][1]); text("threads stand still, FAILED\r\n"); Sleep(3000); ExitProcess(1); }
}
void start(void) {
  RtlInitializeCriticalSection(section[0]); phase = ~0u;
  for (U64 i = 0; i < N; i++) thread[i] = CreateThread(0, 0, run, (void *)i, 0, 0);
  while (in < N) Sleep(1);
  for (U32 k = 0; k < PHASES * 2; k++) {
    for (U32 i = 0; i < N; i++) flag[i] = k < 4 && i < 8;
    over = done = 0; __atomic_store_n(&phase, k, 5);
    look(k);
    over = 1;
    U64 all = 0; for (U32 i = 0; i < N; i++) all += steps[i];
    for (U32 ms = 0; done < N; ms++) {
      Sleep(10); RtlWakeAllConditionVariable(&cond[0]);
      if (k < 4) for (U32 i = 0; i < N; i++) NtAlertThreadByThreadId(id[i]);
      if (ms > 500) { text(names[k / 2]); text(": does not end, FAILED\r\n"); Sleep(3000); ExitProcess(1); }
    }
    text(names[k / 2]); text(k & 1 ? " disturbed " : " "); hex(all); text("\r\n");
  }
  text("all passed\r\n"); ExitProcess(0);
}
