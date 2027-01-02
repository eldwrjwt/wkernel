// What the first disk and the volume of the system say of themselves. The machine may have any disk:
// what is checked is that the answers fit each other. To be run by an administrator.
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
static int same(const B *a, const B *b, U32 n) { while (n--) if (*a++ != *b++) return 0; return 1; }

enum { LOOK = 0x100080, READ = 0x100081 };
enum { GEOMETRY = 0x70000, WITH_SIZE = 0x700A0, LENGTH = 0x7405C, PARTITION = 0x70048, TABLE = 0x70050, MEDIA = 0x2D0C04,
  NUMBER = 0x2D1080, PROPERTY = 0x2D1400, EXTENTS = 0x560000, OFFLINE = 0x560010, GPT = 0x560038 };
static const U32 SMALL = 0xC0000023, DENIED = 0xC0000022, INVALID = 0xC0000010;
static B out[0x4000], part[144];
static IOSB io;

static U32 opens(H *h, const W *name, U32 access) {
  STR n; OA o = {sizeof o, 0, 0, &n, 0x40}; RtlInitUnicodeString(&n, name); return NtOpenFile(h, access, &o, &io, 7, 0x20);
}
static U32 ask(H h, U32 code, U32 room) { memset(out, 0, sizeof out); io.info = 0; return NtDeviceIoControlFile(h, 0, 0, 0, &io, code, 0, 0, out, room); }
static U32 asks(H h, U32 property, U32 query, U32 room) {
  U32 q[3] = {property, query}; memset(out, 0, sizeof out); io.info = 0; return NtDeviceIoControlFile(h, 0, 0, 0, &io, PROPERTY, q, 12, out, room);
}

static U64 disk(const W *name) {
  H h; IS(opens(&h, name, LOOK), 0);
  IS(ask(h, GEOMETRY, 20), SMALL); IS(ask(h, GEOMETRY, 24), 0); IS(io.info, 24); IS(U(8), 12); IS(U(20), 512);
  U64 cylinders = Q(0), one = U(12) * U(16) * 512;
  IS(ask(h, WITH_SIZE, 32), 0); IS(io.info, 32); U64 size = Q(24); IS(size / one, cylinders);
  IS(ask(h, WITH_SIZE, sizeof out), 0); IS(io.info, 112); IS(Q(24), size); IS(U(32), 0x18); IS(U(56), 0x38);
  IS(ask(h, LENGTH, 8), DENIED); IS(ask(h, 0x2D4800, 0), DENIED); IS(ask(h, 0x2D0800, 0), 0);
  IS(ask(h, PARTITION, 144), 0); IS(Q(8), 0); IS(Q(16), size); IS(U(24), 0);
  IS(ask(h, NUMBER, 12), 0); IS(U(0), 7); IS(U(4), 0); IS(U(8), 0);
  IS(ask(h, MEDIA, 1024), 0); IS(io.info, 40); IS(Q(8), cylinders);
  IS(ask(h, EXTENTS, 256), INVALID); IS(ask(h, GPT, 16), INVALID); IS(ask(h, 0x7000C, 4096), INVALID);
  IS(asks(h, 0, 0, 1024), 0); IS(U(4), io.info); IS(U(16) != 0 && out[U(16)] > ' ', 1);
  U32 whole = io.info; IS(asks(h, 0, 0, 8), 0); IS(io.info, 8); IS(U(4), whole);
  IS(asks(h, 0, 1, 1024), 0); IS(io.info, 0); IS(asks(h, 9, 0, 1024), INVALID);
  IS(NtClose(h), 0); IS(opens(&h, name, READ), 0); IS(ask(h, LENGTH, 8), 0); IS(Q(0), size); IS(NtClose(h), 0);
  return size;
}

static void volume(const W *name, U64 size) {
  H h; IS(opens(&h, name, LOOK), 0);
  IS(ask(h, PARTITION, 144), 0); memcpy(part, out, 144); U64 at = Q(8), len = Q(16); U32 number = U(24);
  IS(at > 0 && at + len <= size, 1); IS(number != 0, 1);
  IS(ask(h, TABLE, 48), SMALL); IS(ask(h, TABLE, sizeof out), 0); IS(io.info, 48 + 144 * U(4)); IS(U(0), U(48));
  U32 found = 0; for (U32 i = 0; i < U(4); i++) found += same(out + 48 + 144 * i, part, 144); IS(found, 1);
  IS(ask(h, EXTENTS, 256), 0); IS(io.info, 32); IS(U(0), 1); IS(U(8), 0); IS(Q(16), at); IS(Q(24), len);
  IS(ask(h, NUMBER, 12), 0); IS(U(0), 7); IS(U(4), 0); IS(U(8), number);
  IS(ask(h, OFFLINE, 0), 0xC0000001); IS(ask(h, GPT, 16), 0); IS(io.info, 8); IS(ask(h, 0x560028, 0), 0); IS(ask(h, LENGTH, 8), DENIED);
  IS(NtClose(h), 0); IS(opens(&h, name, READ), 0); IS(ask(h, LENGTH, 8), 0); IS(Q(0), len); IS(NtClose(h), 0);
}

void start(void) {
  U64 size = disk(L"\\??\\PhysicalDrive0");
  IS(disk(L"\\??\\GLOBALROOT\\Device\\Harddisk0\\Partition0"), size); IS(disk(L"\\Device\\Harddisk0\\DR0"), size);
  volume(L"\\??\\C:", size);
  H h; IS(opens(&h, L"\\??\\Harddisk0Partition1", LOOK), 0); IS(ask(h, NUMBER, 12), 0); IS(U(8), 1); NtClose(h);
  IS(opens(&h, L"\\??\\PhysicalDrive1", LOOK), 0xC0000034);
  // Only the volume itself is asked about the disk, no directory on it.
  IS(opens(&h, L"\\??\\C:\\Windows", LOOK), 0); IS(ask(h, NUMBER, 12), 0xC000000D); NtClose(h);
  text(bad ? "FAILED\r\n" : "all passed\r\n"); ExitProcess(bad);
}
