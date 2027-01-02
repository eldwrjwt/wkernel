// What the system says of itself: the time zone and how it is set, clocks that go on between
// ticks, and classes of system information that programs ask for. And waits that run out.
typedef void *H;
typedef unsigned long long U64;
typedef long long I64;
typedef unsigned U32;
typedef unsigned short W;
typedef unsigned char B;
typedef struct { U64 status, info; } IOSB;
#define API __declspec(dllimport)
API long NtWriteFile(H, H, void *, void *, IOSB *, const void *, U32, void *, void *);
API long NtQuerySystemInformation(U32, void *, U32, U32 *);
API long NtQuerySystemInformationEx(U32, void *, U32, void *, U32, U32 *);
API long NtSetSystemInformation(U32, void *, U32);
API long NtQuerySystemTime(I64 *);
API long NtDelayExecution(int, I64 *);
API long NtSetTimerResolution(U32, B, U32 *);
API long NtQueryTimerResolution(U32 *, U32 *, U32 *);
API long NtQueryPerformanceCounter(I64 *, I64 *);
API long NtCreateEvent(H *, U32, void *, U32, U32);
API long NtSetEvent(H, U32 *);
API long NtWaitForMultipleObjects(U32, H *, U32, B, I64 *);
API long NtTerminateProcess(H, long);
API long NtAllocateVirtualMemory(H, void **, U64, U64 *, U32, U32);
API long NtFreeVirtualMemory(H, void **, U64 *, U32);
API long NtProtectVirtualMemory(H, void **, U64 *, U32, U32 *);
API long NtFlushInstructionCache(H, void *, U64);
API long NtFlushProcessWriteBuffers(void);
API I64 RtlGetSystemTimePrecise(void);
API long RtlAdjustPrivilege(U32, B, B, B *);
API long RtlSystemTimeToLocalTime(I64 *, I64 *);
API long RtlGetVersion(void *);
API B RtlIsProcessorFeaturePresent(U32);
API int _snprintf(char *, U64, const char *, ...);
typedef struct { char pad[0x20]; H in, out, err; } PARAMS;
typedef struct { char pad[0x20]; PARAMS *params; } PEB;
#define SHARED(t, at) (*(volatile t *)(0x7FFE0000ull + (at)))
#define MINUTE 600000000ll

static PEB *peb;
static int bad, done;
static void say(const char *f, U64 a, U64 b, U64 c) {
  char s[200];
  IOSB io;
  int n = _snprintf(s, sizeof s, f, a, b, c);
  NtWriteFile(peb->params->out, 0, 0, 0, &io, s, n, 0, 0);
}
static void is(const char *what, U64 got, U64 want) {
  done++;
  if (got != want) bad++, say("FAILED %s: %llx, not %llx\n", (U64)what, got, want);
}
static U32 query(U32 class, void *p, U32 n, U32 *need) { return NtQuerySystemInformation(class, p, n, need); }

static I64 offset(void) {
  I64 utc, local;
  NtQuerySystemTime(&utc);
  RtlSystemTimeToLocalTime(&utc, &local);
  return (utc - local) / MINUTE;
}

// Where a translator reads which pages have code for the processor, the kernel does as well.
static void fixed(void) {
  char *map = *(char **)((char *)peb + 0x368);
  if (!map) return;
  for (int i = 0; i < 2; i++) {
    void *at = map + i * 0x3000;
    U64 size = 0x1000;
    U32 old;
    is("protecting the bitmap", (U32)NtProtectVirtualMemory((H)-1, &at, &size, 1, &old), 0xC0000045);
    is("decommitting the bitmap", (U32)NtFreeVirtualMemory((H)-1, &at, &size, 0x4000), 0xC0000045);
    is("committing the bitmap", (U32)NtAllocateVirtualMemory((H)-1, &at, 0, &size, 0x1000, 1), 0xC0000045);
    is("freeing a part of the bitmap", (U32)NtFreeVirtualMemory((H)-1, &at, &size, 0x8000), 0xC0000045);
  }
  U64 size = 0;
  is("freeing the bitmap", (U32)NtFreeVirtualMemory((H)-1, (void **)&map, &size, 0x8000), 0xC0000045);
  void *at = 0;
  size = 0x1000;
  is("memory after that", (U32)NtAllocateVirtualMemory((H)-1, &at, 0, &size, 0x3000, 4), 0);
  size = 0;
  is("and no more", (U32)NtFreeVirtualMemory((H)-1, &at, &size, 0x8000), 0);
}

static void zone(void) {
  static B was[0x1B0], now[0x1B0], again[0x1B0];
  B old;
  U32 stamp = SHARED(U32, 0x25C), n;
  is("the zone", query(0x66, was, sizeof was, &n), 0);
  for (int i = 0; i < sizeof now; i++) now[i] = 0;
  // Five and a half hours ahead, without daylight saving time.
  *(int *)now = -330;
  *(W *)(now + 4) = 'X';
  *(W *)(now + 172) = 'Y';
  RtlAdjustPrivilege(34, 0, 0, &old);
  is("set without the right", (U32)NtSetSystemInformation(0x66, now, sizeof now), 0xC0000061);
  RtlAdjustPrivilege(34, 1, 0, &old);
  is("set with a wrong length", (U32)NtSetSystemInformation(0x66, now, 100), 0xC0000004);
  is("set", (U32)NtSetSystemInformation(0x66, now, sizeof now), 0);
  is("local time", offset(), -330);
  // Odd would be that it is being changed.
  is("its stamp", SHARED(U32, 0x25C), stamp + 2);
  is("the stamp at rest", stamp & 1, 0);
  is("read again", query(0x66, again, sizeof again, &n), 0);
  for (int i = 0; i < sizeof now; i++) if (now[i] != again[i]) { is("what was set", i, ~0ull); break; }
  I64 day[6];
  is("the time of day", query(3, day, sizeof day, &n), 0);
  is("its bias", day[2], -330 * MINUTE);
  // The system started before now, by as much as the interrupt time says.
  I64 up = day[1] - day[0] - SHARED(I64, 8);
  is("time since the start", up > -MINUTE && up < MINUTE, 1);
  is("set back", (U32)NtSetSystemInformation(0x66, was, sizeof was), 0);
}

static void clocks(void) {
  I64 last = RtlGetSystemTimePrecise(), most = 0, least = 0, begin, end, f;
  U64 back = 0, same = 0, n = 300000;
  NtQueryPerformanceCounter(&begin, &f);
  for (U64 i = 0; i < n; i++) {
    I64 t = RtlGetSystemTimePrecise(), d, s;
    if (t < last) back++;
    if (t == last) same++;
    last = t;
    if (i % 64 == 0) {
      NtQuerySystemTime(&s);
      d = s - t;
      if (d > most) most = d;
      if (d < least) least = d;
    }
  }
  NtQueryPerformanceCounter(&end, &f);
  say("clocks: %llu reads, %llu went back, %llu the same\n", n, back, same);
  say("clocks: 100 ns each %llu, behind by at most %lld, ahead by %lld\n", (end - begin) / n, most, -least);
  // By the ticks alone, of a millisecond, there would be one value in each.
  is("precise time goes on", n - same > (U64)(end - begin) / 10000 * 20, 1);
  is("precise time never goes back", back, 0);
}

static void classes(void) {
  static B b[4096], v[0x12C];
  U32 n = 0, zero = 0, one = 1;
  is("records of processors", query(0x49, b, 0, &n), 0xC0000004);
  is("records of processors", query(0x49, b, n, &n), 0);
  is("their length", n % 32, 0);
  is("adjustment of the time", query(0x1C, b, 12, &n), 0);
  is("a tick", *(U32 *)b, 156250);
  is("the cache of files", query(0x51, b, 0x40, &n), 0);
  is("the partition of the firmware", query(0xC8, b, sizeof b, &n), 0);
  is("its name", *(W *)*(void **)(b + 8), '\\');
  is("secure boot", query(0x8F, b, 0x18, &n), 0x80430006);
  is("quota of processors", query(0x71, b, 12, &n), 0xC00001A9);
  is("protection by a secure kernel", query(0xA9, b, 4, &n), 0);
  is("estimation of energy", query(0x9E, b, 1, &n), 0);
  // Time of a GPU in all sessions.
  U64 used[2] = {1 | 0xFFFFFFFFull << 32, 5};
  U64 ask[4] = {0x6B756843ull << 32 | 45, 28, (U64)used, 16};
  is("time of a GPU", query(0x4F, ask, 32, &n), 0);
  is("how much", used[1], 0);
  *(U32 *)b = 0;
  is("code integrity without a length", query(0x67, b, 8, &n), 0xC0000004);
  *(U32 *)b = 8;
  is("code integrity", query(0x67, b, 8, &n), 0);
  is("a layer", NtQuerySystemInformationEx(0xDE, &zero, 4, b, 0x244, &n), 0);
  is("another layer", (U32)NtQuerySystemInformationEx(0xDE, &one, 4, b, 0x244, &n), 0xC000000D);
  for (int i = 0; i < sizeof v; i++) v[i] = 0;
  *(U32 *)v = sizeof v;
  is("the version", (U32)RtlGetVersion(v), 0);
  is("its build", *(U32 *)(v + 12), SHARED(U32, 0x260));
  is("its layers", *(W *)(v + 0x126), 1);
  say("version: layers %llu, number %llu, features %llx\n", *(W *)(v + 0x126), *(U32 *)(v + 0x10), *(U32 *)(v + 0x128));
}

static void shared(void) {
  B info[64];
  U32 n;
  query(0, info, sizeof info, &n);
  is("pages of memory", SHARED(U64, 0x310), *(U32 *)(info + 12));
  is("processors", SHARED(W, 0x36A), info[56]);
  is("no execution of data", SHARED(B, 0x2D5) & 3, 1);
#ifdef __x86_64__
  is("RDTSC", RtlIsProcessorFeaturePresent(8), 1);
#else
  is("version 8 of ARM", RtlIsProcessorFeaturePresent(29), 1);
#endif
  say("shared: flags %llx, bias %lld min, zone %llu\n", SHARED(U32, 0x2F0), (I64)SHARED(U64, 0x20) / MINUTE, SHARED(U32, 0x240));
}

// Code that is written again and again at one place, as compilers in programs do.
static void code(void) {
  void *p = 0;
  U64 size = 4096;
  int old = 0;
  is("memory for code", NtAllocateVirtualMemory((H)-1, &p, 0, &size, 0x3000, 0x40), 0);
  for (U32 i = 0; i < 1000; i++) {
#ifdef __x86_64__
    *(volatile B *)p = 0xB8, *(volatile U32 *)((B *)p + 1) = i, *((volatile B *)p + 5) = 0xC3;
#else
    ((volatile U32 *)p)[0] = 0x52800000 | i << 5, ((volatile U32 *)p)[1] = 0xD65F03C0;
#endif
    // At last without saying where.
    old += NtFlushInstructionCache((H)-1, i < 990 ? p : 0, i < 990 ? 8 : 0) != 0 || ((U32 (*)(void))p)() != i;
  }
  is("code that was replaced", old, 0);
  is("no code without a process", (U32)NtFlushInstructionCache((H)0x7770, p, 8) >> 30, 3);
  is("a barrier for all threads", NtFlushProcessWriteBuffers(), 0);
  void *was = p;
  size = 0;
  NtFreeVirtualMemory((H)-1, &p, &size, 0x8000);
  // It goes on, whatever is answered.
  NtFlushInstructionCache((H)-1, was, 4096);
}

static void waits(void) {
  H two[2];
  I64 soon = -100000;
  NtCreateEvent(&two[0], 0x1F0003, 0, 0, 1);
  NtCreateEvent(&two[1], 0x1F0003, 0, 0, 0);
  is("one of two, for all", NtWaitForMultipleObjects(2, two, 0, 0, &soon), 0x102);
  is("one of two, for any", NtWaitForMultipleObjects(2, two, 1, 0, &soon), 0);
  NtSetEvent(two[1], 0);
  is("both, for all", NtWaitForMultipleObjects(2, two, 0, 0, &soon), 0);
}

// The largest step of the time since the start, in units of 100 ns.
static U64 step(void) {
  U64 most = 0, last = SHARED(U64, 8);
  for (I64 end = last + 1000000; (I64)last < end;) {
    U64 now = SHARED(U64, 8);
    if (now - last > most) most = now - last;
    last = now;
  }
  return most;
}

static void resolution(void) {
  U32 most, least, now;
  U64 early = 0;
  // Whoever has waited finds by any clock that the time is up.
  for (int i = 0; i < 50; i++) {
    I64 from = RtlGetSystemTimePrecise(), wait = -20000, up = SHARED(I64, 8), t;
    NtDelayExecution(0, &wait);
    NtQuerySystemTime(&t);
    if (t - from < 19900 || SHARED(I64, 8) - up < 19900) early++;
  }
  is("waits that end early", early, 0);
  is("nothing to give up", (U32)NtSetTimerResolution(10000, 0, &now), 0xC0000245);
  is("the resolution", NtQueryTimerResolution(&most, &least, &now), 0);
  is("the coarsest", most, 156250);
  U64 usual = step();
  is("a finer one", NtSetTimerResolution(least, 1, &now), 0);
  is("as asked", now, least);
  U64 fine = step();
  say("clock steps of %llu us at most, %llu us if asked\n", usual / 10, fine / 10, 0);
  is("finer steps", fine < usual, 1);
  is("given up", NtSetTimerResolution(least, 0, &now), 0);
  is("as before", now, 156250);
}

void start(PEB *p) {
  peb = p;
  shared();
  code();
  zone();
  clocks();
  classes();
  waits();
  fixed();
  resolution();
  if (bad) say("%llu of %llu FAILED\n", bad, done, 0);
  else say("all %llu passed\n", done, 0, 0);
  NtTerminateProcess((H)-1, bad != 0);
}
