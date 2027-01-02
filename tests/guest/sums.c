// What the system counts for all its programs together: transfers, page faults, switches, exceptions,
// and what its disk has done.
typedef void *H;
typedef unsigned U32;
typedef unsigned long long U64;
typedef unsigned short W;
typedef unsigned char B;
typedef struct { W len, max; U32 pad; const W *text; } STR;
typedef struct { U32 len, pad; H root; STR *name; U32 flags, pad2; void *security, *quality; } OA;
typedef struct { U64 status, info; } IOSB;
#define API __declspec(dllimport)
API U32 NtOpenFile(H *, U32, OA *, IOSB *, U32, U32);
API U32 NtDeviceIoControlFile(H, H, void *, void *, IOSB *, U32, void *, U32, void *, U32);
API U32 NtReadFile(H, H, void *, void *, IOSB *, void *, U32, U64 *, void *);
API U32 NtQuerySystemInformation(U32, void *, U32, U32 *);
API void *AddVectoredExceptionHandler(U32, int (*)(void *));
API void *VirtualAlloc(void *, U64, U32, U32);
API void Sleep(U32);
API U32 NtClose(H);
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
#define IS(a, b) check(__LINE__, (U64)(a), (U64)(b))
#define U(at) (*(U32 *)(out + (at)))
#define Q(at) (*(U64 *)(out + (at)))

enum { PERFORMANCE = 2, PROCESSORS = 8, INTERRUPTS = 0x17, EXCEPTIONS = 0x21, IDLE = 0x2A, PAGE_FILES = 0x12, REGISTRY = 0x25, PROCESSOR = 1 };
static const U32 SHORT = 0xC0000004;
static B out[0x4000], data[0x10000];
static IOSB io;
static U32 size;
static U32 ask(U32 class, U32 room) { memset(out, 0, sizeof out); size = 0; return NtQuerySystemInformation(class, out, room, &size); }
static B *missing;
// Faults of the program, which the handler mends one page at a time.
static int mends(void *p) { VirtualAlloc(missing, 1, 0x1000, 4); return -1; }
static U32 exceptions(void) { IS(ask(EXCEPTIONS, 16), 0); IS(size, 16); return U(4); }

static void sizes(void) {
  IS(ask(PERFORMANCE, 0x130), SHORT); IS(size >= 0x158, 1); IS(ask(PERFORMANCE, 0x138), 0); IS(size, 0x138); IS(ask(PERFORMANCE, 0x158), 0); IS(size, 0x158);
  IS(ask(PROCESSORS, 0), SHORT); U32 n = size / 0x30; IS(size, n * 0x30); IS(n > 0, 1);
  IS(ask(PROCESSORS, 0x30), 0); IS(size, 0x30); IS(ask(PROCESSORS, 0x38), SHORT); IS(size, n * 0x30); IS(ask(PROCESSORS, n * 0x30), 0);
  IS(ask(INTERRUPTS, 8), SHORT); IS(size, n * 24); IS(ask(INTERRUPTS, n * 24), 0); IS(U(12) != 0, 1);
  IS(ask(IDLE, 8), SHORT); IS(size, n * 48); IS(ask(IDLE, n * 48), 0); IS(Q(0) != 0, 1);
  IS(ask(PAGE_FILES, sizeof out), 0); IS(ask(REGISTRY, 16), 0); IS(size, 16); IS(U(0), ~0u);
  IS(ask(PROCESSOR, 12), 0);
#ifdef __x86_64__
  // Data cannot be executed, in 32-bit programs neither. On ARM64 these bits are not known.
  IS(U(8) & 0xA0000000, 0xA0000000);
#endif
}

// The block of WMI that the performance counters of disks are made of has a node for each device.
static void block(U32 want) {
  static struct { U32 size, kind; U64 pad, h, rest[6]; } q; q.size = 0x48; STR n; OA o = {sizeof o, 0, 0, &n, 0x40}; H device;
  RtlInitUnicodeString(&n, L"\\Device\\WMIDataDevice"); IS(NtOpenFile(&device, 0x100001, &o, &io, 3, 0x20), 0);
  struct { void *o; U32 access, pad; H h; } a = {&o, 1}; o.flags = 0; RtlInitUnicodeString(&n, L"\\WmiGuid\\BDD865D1-D7C1-11D0-A501-00A0C9062910");
  IS(NtDeviceIoControlFile(device, 0, 0, 0, &io, 0x22413C, &a, sizeof a, &a, sizeof a), want); if (want) return;
  q.h = (U64)a.h; ((U32 *)&q)[11] = 1; IS(NtDeviceIoControlFile(device, 0, 0, 0, &io, 0x224000, &q, 0x48, out, sizeof out), 0);
  U32 at = 0, nodes = 1; for (; U(at + 0xC); at += U(at + 0xC)) nodes++;
  IS(nodes >= 2, 1); IS(at + U(at) <= io.info, 1); IS(U(at + 0x34), 1); IS(U(at + 0x40), 88 + 2 + *(W *)(out + at + 0x48 + 88));
}

// What was done here is in the sums of the system, which others add to.
static void sums(void) {
  IS(ask(PERFORMANCE, 0x158), 0); U64 bytes = Q(8); U32 reads = U(0x20), faults = U(0x3C), switches = U(0x128);
  STR n; OA o = {sizeof o, 0, 0, &n, 0x40}; H f; U64 at = 0;
  RtlInitUnicodeString(&n, L"\\SystemRoot\\System32\\ntdll.dll"); IS(NtOpenFile(&f, 0x100001, &o, &io, 7, 0x20), 0);
  for (int i = 0; i < 5; i++) IS(NtReadFile(f, 0, 0, 0, &io, data, sizeof data, &at, 0), 0);
  NtClose(f);
  B *p = VirtualAlloc(0, 1 << 20, 0x3000, 4); for (U32 i = 0; i < 1 << 20; i += 4096) p[i] = 1;
  for (int i = 0; i < 10; i++) Sleep(1);
  IS(ask(PERFORMANCE, 0x158), 0); IS(Q(8) - bytes >= 5 * sizeof data, 1); IS(U(0x20) - reads >= 5, 1); IS(U(0x3C) - faults > 0, 1); IS(U(0x128) - switches >= 10, 1);
  U32 before = exceptions(); AddVectoredExceptionHandler(1, mends); missing = VirtualAlloc(0, 3 * 4096, 0x2000, 4);
  for (int i = 0; i < 3; i++, missing += 4096) *(volatile B *)missing = 1;
  IS(exceptions() - before >= 3, 1);
}

static void disk(void) {
  STR n; OA o = {sizeof o, 0, 0, &n, 0x40}; H h; RtlInitUnicodeString(&n, L"\\??\\PhysicalDrive0"); IS(NtOpenFile(&h, 0x100080, &o, &io, 7, 0x20), 0);
  U32 s = NtDeviceIoControlFile(h, 0, 0, 0, &io, 0x70020, 0, 0, out, sizeof out);
  // Nobody may be counting.
  block(s ? 0xC0000295 : 0); if (s == 0xC0000010) return;
  s = NtDeviceIoControlFile(h, 0, 0, 0, &io, 0x70020, 0, 0, out, sizeof out);
  IS(s, 0); IS(io.info, 88); IS(U(40) + U(44) > 0, 1); IS(Q(0) + Q(8) > 0, 1);
}

void start(void) {
  sizes(); sums(); disk();
  text(bad ? "FAILED\r\n" : "all passed\r\n"); ExitProcess(bad);
}
