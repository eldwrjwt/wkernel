// The tables of the firmware, as programs get them from the system and from WMI, and what they say
// of the machine.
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
API U32 NtQuerySystemInformation(U32, void *, U32, U32 *);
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
#define U(p, at) (*(U32 *)((B *)(p) + (at)))
static int same(const B *a, const B *b, U32 n) { while (n--) if (*a++ != *b++) return 0; return 1; }

enum { OPEN = 0x22413C, ALL = 0x224000, SINGLE = 0x224004, DESCRIPTIONS = 0x224158 };
static B table[0x8000], node[0x8000];
static H device;
static IOSB io;
static U32 ask(U32 code, void *p, U32 in, U32 room) { io.info = 0; return NtDeviceIoControlFile(device, 0, 0, 0, &io, code, p, in, p, room); }
static H block(const W *guid, U32 access, U32 want) {
  STR n; OA o = {sizeof o, 0, 0, &n}; struct { void *o; U32 access, pad; H h; } a = {&o, access};
  RtlInitUnicodeString(&n, guid); IS(ask(OPEN, &a, sizeof a, sizeof a), want); return want ? 0 : a.h;
}
static void asks(H h, U32 size, U32 kind) { memset(node, 0, 0x100); U(node, 0) = size; *(H *)(node + 0x10) = h; U(node, 0x2C) = kind; }

static U32 raw(void) {
  U32 n = 0, *q = (void *)table; q[0] = 'RSMB'; q[1] = 1;
  IS(NtQuerySystemInformation(0x4C, table, 16, &n), 0xC0000023); q[3] = sizeof table - 16; IS(NtQuerySystemInformation(0x4C, table, sizeof table, &n), 0); IS(q[3], n - 16); IS(U(table, 20) + 8, q[3]);
  return q[3];
}
static void by_wmi(U32 size) {
  STR n; OA o = {sizeof o, 0, 0, &n, 0x40}; static const W name[] = L"SMBiosData";
  RtlInitUnicodeString(&n, L"\\Device\\WMIDataDevice"); IS(NtOpenFile(&device, 0x100001, &o, &io, 3, 0x20), 0);
  block(L"\\WmiGuid\\8F680851-0000-11D1-BF38-00A0C9062910", 1, 0xC0000295);
  H h = block(L"\\WmiGuid\\8F680850-A584-11D1-BF38-00A0C9062910", 1, 0); if (!h) return;
  asks(h, 0x48, 1); IS(ask(ALL, node, 0x48, sizeof node), 0); IS(io.info, U(node, 0)); IS(U(node, 0x2C) & 1, 1); IS(U(node, 0x34), 1); IS(U(node, 0x18), 0x8F680850);
  IS(U(node, 0x40), size); IS(same(node + U(node, 0x3C), table + 16, size), 1);
  B *at = node + U(node, U(node, 0x38)); IS(*(W *)at, sizeof name); IS(same(at + 2, (B *)name, sizeof name), 1);
  // Room for the header only: it says how much it takes.
  U32 whole = U(node, 0); asks(h, 0x48, 1); IS(ask(ALL, node, 0x48, 0x48), 0); IS(U(node, 0x2C) & 0x20, 0x20); IS(U(node, 0x30), whole);
  for (int i = 0; i < 2; i++) {
    asks(h, 0x60, 2); U(node, 0x30) = 0x40; U(node, 0x38) = 0x58; *(W *)(node + 0x40) = 20; memcpy(node + 0x42, name, 20); node[0x42] += i;
    IS(ask(SINGLE, node, 0x60, sizeof node), i ? 0xC0000296 : 0); if (i) break;
    IS(U(node, 0x2C) & 2, 2); IS(U(node, 0x3C), size); IS(same(node + U(node, 0x38), table + 16, size), 1);
  }
  // The header is enough to ask for all.
  asks(h, 0x30, 1); IS(ask(ALL, node, 0x30, sizeof node), 0); IS(U(node, 0), whole); NtClose(h);
  asks(h, 0x48, 1); IS(ask(ALL, node, 0x48, sizeof node), 0xC0000008);
  // Where WMI gets the classes from: the last part of a service's key, and a resource of its driver.
  static const W service[] = L"\\Services\\mssmbios\0MofResource"; int found = 0; enum { KEY = sizeof L"\\Services\\mssmbios" - 2 };
  IS(ask(DESCRIPTIONS, node, 0, sizeof node), 0);
  for (U32 i = 0; i < U(node, 0); i++) {
    B *key = node + U(node, 4 + 12 * i), *end = key; while (*(W *)end) end += 2;
    if (end - key > KEY && same(end - KEY, (B *)service, KEY)) found++, IS(U(node, 12 + 12 * i), 0), IS(same(node + U(node, 8 + 12 * i), (B *)service + KEY + 2, sizeof L"MofResource"), 1);
  }
  IS(found, 1); U32 takes = io.info; IS(ask(DESCRIPTIONS, node, 0, 0x20), 0); IS(io.info, 4); IS(U(node, 0), takes);
  NtClose(device);
}
// Firmware, system, processor, memory and the end are there, and the processors are as many as
// the system has.
static void contents(U32 size) {
  B *p = table + 24, *end = table + 16 + size; U32 seen = 0, cores = 0, basic[16]; U64 mb = 0;
  while (p < end && p[0] != 127) {
    if (p[0] < 32) seen |= 1u << p[0];
    if (p[0] == 4) cores += p[0x25];
    if (p[0] == 17) { U32 m = *(W *)(p + 0xC); mb += m == 0x7FFF ? U(p, 0x1C) & 0x7FFFFFFF : m; }
    for (p += p[1]; p[0] | p[1]; p++) {} p += 2;
  }
  IS(p < end && p[0] == 127, 1); IS(seen & 0x3001B, 0x3001B);
  IS(NtQuerySystemInformation(0, basic, 64, 0), 0); IS(cores, (B)basic[14]); IS(mb >= basic[3] / 256, 1);
}
void start(void) {
  U32 size = raw(); by_wmi(size); contents(size);
  text(bad ? "FAILED\r\n" : "all passed\r\n");
  ExitProcess(bad);
}
