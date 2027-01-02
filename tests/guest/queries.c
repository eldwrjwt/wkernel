// What programs ask about files by their names, processes, threads and ports, identifiers made of
// the time, and positions in pipes. All of it is as Windows 11 answers.
typedef void *H;
typedef unsigned int U32;
typedef unsigned long long U64;
typedef long long I64;
typedef unsigned short W;
typedef unsigned char B;
typedef struct { W len, max; U32 pad; const W *text; } STR;
typedef struct { U32 len, pad; H root; STR *name; U32 flags, pad2; void *security, *quality; } OA;
typedef struct { U64 status, info; } IOSB;
typedef struct { U32 flags, quality[3]; U64 max, rest[6]; } PORT;
typedef struct { W data, total, kind, view; U64 from[2]; U32 id, pad; U64 size; char text[88]; } MESSAGE;
typedef struct { U64 id, times[4], allocated, size; U32 attributes, tag, links, type, traits, zero; U64 volume, id2[2]; } STAT;
#define API __declspec(dllimport)
API U32 NtQueryInformationByName(OA *, IOSB *, void *, U32, U32);
API U32 NtQueryInformationFile(H, IOSB *, void *, U32, U32);
API U32 NtSetInformationFile(H, IOSB *, void *, U32, U32);
API U32 NtCreateFile(H *, U32, OA *, IOSB *, void *, U32, U32, U32, U32, void *, U32);
API U32 NtCreateNamedPipeFile(H *, U32, OA *, IOSB *, U32, U32, U32, U32, U32, U32, U32, U32, U32, I64 *);
API U32 NtWriteFile(H, H, void *, void *, IOSB *, const void *, U32, void *, void *);
API U32 NtAllocateUuids(U64 *, U32 *, U32 *, B *);
API U32 NtQueryInformationThread(H, U32, void *, U32, U32 *);
API U32 NtQueryInformationProcess(H, U32, void *, U32, U32 *);
API U32 NtQuerySystemInformation(U32, void *, U32, U32 *);
API U32 NtQuerySystemTime(U64 *);
API U32 NtAlpcCreatePort(H *, OA *, PORT *);
API U32 NtAlpcConnectPort(H *, STR *, OA *, PORT *, U32, void *, MESSAGE *, U64 *, void *, void *, void *);
API U32 NtAlpcAcceptConnectPort(H *, H, U32, OA *, PORT *, void *, MESSAGE *, void *, U32);
API U32 NtAlpcSendWaitReceivePort(H, U32, MESSAGE *, void *, MESSAGE *, U64 *, void *, I64 *);
API U32 NtAlpcQueryInformation(H, U32, void *, U32, U32 *);
API U32 NtAllocateVirtualMemory(H, void **, U64, U64 *, U32, U32);
API U32 NtClose(H);
API void RtlInitUnicodeString(STR *, const W *);
API void ExitProcess(U32);
API H GetStdHandle(U32);
API int WriteFile(H, const void *, U32, U32 *, void *);
API U32 GetTempPathW(U32, W *);
API U32 GetCurrentProcessId(void);
API U32 GetCurrentThreadId(void);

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

static U64 used(void) { U64 t[4]; IS(NtQueryInformationThread((H)-2, 1, t, sizeof t, 0), 0); return t[2] + t[3]; }
// What the list of processes says of this thread.
static U64 listed(B *p, U32 class) {
  U32 n, size = class == 5 ? 0x50 : 0x88; IS(NtQuerySystemInformation(class, p, 1 << 22, &n), 0);
  for (;; p += *(U32 *)p) {
    if (*(U64 *)(p + 0x50) == GetCurrentProcessId()) for (U32 i = 0; i < *(U32 *)(p + 4); i++) {
      U64 *t = (void *)(p + 0x100 + i * size); if (t[6] == GetCurrentThreadId()) return t[0] + t[1];
    }
    if (!*(U32 *)p) return 0;
  }
}
static void list(void) {
  void *p = 0; U64 size = 1 << 22;
  IS(NtAllocateVirtualMemory((H)-1, &p, 0, &size, 0x3000, 4), 0);
  for (int i = 0; i < 4; i++) {
    U64 from = used(), now; while ((now = used()) < from + 400000) {}
    IS(listed(p, i & 1 ? 57 : 5) >= now, 1);
  }
}

void start(void) {
  list();
  text(bad ? "FAILED\r\n" : "all passed\r\n");
  ExitProcess(bad);
}
