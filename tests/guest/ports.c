// As whom a server acts when it takes the place of the client of an ALPC port: always with an
// impersonation token, no further than the client allows, and as the client was when it says so.
typedef void *H;
typedef unsigned int U32;
typedef unsigned long long U64;
typedef unsigned short W;
typedef struct { W len, max; U32 pad; const W *text; } STR;
typedef struct { U32 len, pad; H root; STR *name; U32 flags, pad2; void *security, *quality; } OA;
typedef struct { U32 len, level; unsigned char dynamic, effective; W pad; } QOS;
typedef struct { U32 flags; QOS quality; U64 max, rest[6]; } PORT;
typedef struct { W data, total, kind, view; U64 from[2]; U32 id, pad; U64 size; char text[88]; } MESSAGE;
typedef struct { U32 allocated, valid, flags, pad; QOS *quality; U64 context; } SECURITY;
#define API __declspec(dllimport)
API U32 NtAlpcCreatePort(H *, OA *, PORT *);
API U32 NtAlpcConnectPort(H *, STR *, OA *, PORT *, U32, void *, MESSAGE *, U64 *, void *, void *, void *);
API U32 NtAlpcAcceptConnectPort(H *, H, U32, OA *, PORT *, void *, MESSAGE *, void *, U32);
API U32 NtAlpcSendWaitReceivePort(H, U32, MESSAGE *, void *, MESSAGE *, U64 *, void *, long long *);
API U32 NtAlpcImpersonateClientOfPort(H, MESSAGE *, void *);
API U32 NtAlpcCreateSecurityContext(H, U32, void *);
API U32 NtAlpcDeleteSecurityContext(H, U32, U64);
API U32 NtSetInformationThread(H, U32, void *, U32);
API U32 NtImpersonateAnonymousToken(H);
API U32 NtOpenProcessToken(H, U32, H *);
API U32 NtFilterToken(H, U32, void *, void *, void *, H *);
API U32 NtDuplicateToken(H, U32, OA *, U32, U32, H *);
API U32 NtQueryInformationToken(H, U32, void *, U32, U32 *);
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
#define IS(a, b) check(__LINE__, (U32)(U64)(a), (U32)(b))

enum { IDENTIFY = 1, IMPERSONATE = 2, CONTEXT = 1u << 31, TYPE = 8, LEVEL = 9, PRIVILEGES = 3 };
static H server, limited;
static STR name;
static U32 few, all;

static void act(H token) { IS(NtSetInformationThread((H)-2, 5, &token, 8), 0); }
// The first number of what is known about a token; -6 is the one the thread acts with.
static U32 about(H token, U32 class) { U32 v[256] = {0}, n; IS(NtQueryInformationToken(token, class, v, sizeof v, &n), 0); return v[0]; }

static H client(U32 level, int dynamic) {
  PORT a = {0x10000, {12, level, dynamic}, 0x100}; H h, c; MESSAGE m = {0}; U64 n = sizeof m; long long soon = -50000000;
  IS(NtAlpcConnectPort(&h, &name, 0, &a, 0, 0, 0, 0, 0, 0, 0), 0); act(0);
  IS(NtAlpcSendWaitReceivePort(server, 0, 0, 0, &m, &n, 0, &soon), 0); IS(m.kind & 0xFF, 10);
  IS(NtAlpcAcceptConnectPort(&c, server, 0, 0, 0, 0, &m, 0, 1), 0);
  return h;
}
// Sends a message, and sees as whom the server acts. The message says that it is the kernel's, which
// services trust, and that must not get through.
static void send(int line, H h, SECURITY *a, U32 level, U32 privileges) {
  MESSAGE m = {8, sizeof m - 80, 0x8000}, in = {0}; U64 n = sizeof in; long long soon = -50000000; H none = 0;
  check(line, NtAlpcSendWaitReceivePort(h, 0, &m, a, 0, 0, 0, 0), 0); act(none);
  check(line, NtAlpcSendWaitReceivePort(server, 0, 0, 0, &in, &n, 0, &soon), 0);
  check(line, in.kind & 0x8000, 0);
  check(line, NtAlpcImpersonateClientOfPort(server, &in, 0), 0);
  check(line, about((H)-6, TYPE), 2); check(line, about((H)-6, LEVEL), level); check(line, about((H)-6, PRIVILEGES), privileges);
  act(none);
}
#define SEND(...) send(__LINE__, __VA_ARGS__)

void start(void) {
  OA oa = {sizeof oa, 0, 0, &name}, copy = {sizeof copy}; PORT a = {0, {12, IMPERSONATE}, 0x100}; H own, less, h;
  QOS full = {12, IMPERSONATE}; SECURITY s = {CONTEXT, CONTEXT, 0, 0, &full};
  RtlInitUnicodeString(&name, L"\\BaseNamedObjects\\ports test");
  IS(NtOpenProcessToken((H)-1, 0xF01FF, &own), 0); all = about(own, PRIVILEGES);
  IS(NtFilterToken(own, 1, 0, 0, 0, &less), 0); copy.quality = &full;
  IS(NtDuplicateToken(less, 0xF01FF, &copy, 0, 2, &limited), 0); few = about(limited, PRIVILEGES);
  IS(few < all, 1); IS(about(limited, LEVEL), IMPERSONATE);
  IS(NtAlpcCreatePort(&server, &oa, &a), 0);
  // The server sees who the client is at each message, and may only look.
  h = client(IDENTIFY, 1);
  SEND(h, 0, IDENTIFY, all); act(limited); SEND(h, 0, IDENTIFY, few); SEND(h, 0, IDENTIFY, all);
  // A message may be that of who the client was before.
  act(limited); IS(NtAlpcCreateSecurityContext(h, 0, &s.flags), 0); act(0);
  SEND(h, &s, IMPERSONATE, few); SEND(h, 0, IDENTIFY, all);
  IS(NtAlpcDeleteSecurityContext(h, 0, s.context), 0); IS(NtAlpcDeleteSecurityContext(h, 0, s.context), 0xC000000D);
  s.context = -2; act(limited); SEND(h, &s, IMPERSONATE, few); SEND(h, &s, IMPERSONATE, all);
  // Here it stays who connected.
  act(limited); h = client(IMPERSONATE, 0); SEND(h, 0, IMPERSONATE, few);
  h = client(IMPERSONATE, 0); act(limited); SEND(h, 0, IMPERSONATE, all);
  // No thread acts with the token of a process, and as nobody it may do nothing.
  IS(NtSetInformationThread((H)-2, 5, &own, 8), 0xC00000A8);
  IS(NtImpersonateAnonymousToken((H)-2), 0); IS(about((H)-6, TYPE), 2); IS(about((H)-6, PRIVILEGES), 0); act(0);
  text(bad ? "FAILED\r\n" : "all passed\r\n");
  ExitProcess(bad);
}
