// Named pipes and asynchronous input and output, on ntdll alone.
typedef void *H;
typedef unsigned long U32;
typedef long NT;
typedef unsigned long long U64;
typedef unsigned short W;
typedef struct { U64 status, info; } IOSB;
typedef struct { W len, max; W *buf; } USTR;
typedef struct { U64 len; H root; USTR *name; U64 flags; void *sd; void *qos; } OA;
typedef struct { void *key, *ctx; IOSB io; } ENTRY;
#define API __declspec(dllimport)
API NT NtWriteFile(H, H, void *, void *, IOSB *, const void *, U32, void *, void *);
API NT NtReadFile(H, H, void *, void *, IOSB *, void *, U32, void *, void *);
API NT NtCreateNamedPipeFile(H *, U32, OA *, IOSB *, U32, U32, U32, U32, U32, U32, U32, U32, U32, long long *);
API NT NtCreateFile(H *, U32, OA *, IOSB *, void *, U32, U32, U32, U32, void *, U32);
API NT NtOpenFile(H *, U32, OA *, IOSB *, U32, U32);
API NT NtFsControlFile(H, H, void *, void *, IOSB *, U32, void *, U32, void *, U32);
API NT NtFlushBuffersFile(H, IOSB *);
API NT NtCancelIoFile(H, IOSB *);
API NT NtCancelIoFileEx(H, IOSB *, IOSB *);
API NT NtCancelSynchronousIoFile(H, IOSB *, IOSB *);
API NT NtSetInformationFile(H, IOSB *, void *, U32, U32);
API NT NtQueryInformationFile(H, IOSB *, void *, U32, U32);
API NT NtQueryVolumeInformationFile(H, IOSB *, void *, U32, U32);
API NT NtCreateEvent(H *, U32, void *, U32, U32);
API NT NtResetEvent(H, void *);
API NT NtCreateIoCompletion(H *, U32, void *, U32);
API NT NtRemoveIoCompletion(H, void **, void **, IOSB *, long long *);
API NT NtWaitForSingleObject(H, U32, long long *);
API NT NtDelayExecution(U32, long long *);
API NT NtClose(H);
API NT NtCreateThreadEx(H *, U32, void *, H, void *, void *, U32, U64, U64, U64, void *);
API NT NtTerminateThread(H, NT);
API NT NtTerminateProcess(H, NT);
API NT NtOpenThreadToken(H, U32, U32, H *);
API NT NtSetInformationThread(H, U32, void *, U32);
API NT NtQueryPerformanceCounter(U64 *, U64 *);
API NT NtAllocateVirtualMemory(H, void **, U64, U64 *, U32, U32);
API NT NtResumeThread(H, void *);
API NT RtlCreateProcessParametersEx(void **, USTR *, USTR *, USTR *, USTR *, void *, USTR *, USTR *, USTR *, USTR *, U32);
API NT RtlCreateUserProcess(USTR *, U32, void *, void *, void *, H, U32, H, H, void *);
API int _snprintf(char *, U64, const char *, ...);
typedef struct { char pad[0x20]; H in, out, err; char p2[0x60 - 0x38]; USTR image, cmd; } PARAMS;
typedef struct { char pad[0x20]; PARAMS *params; } PEB;

#define SYNC 0x20
#define ME ((H)-1)
#define PENDING 0x103
#define BROKEN 0xC000014B
static H out;
static int bad;
static PEB *peb;
static char big[1 << 20], big2[1 << 20];

static void say(const char *f, U64 a, U64 b, U64 c) {
  char s[200];
  IOSB io;
  int n = _snprintf(s, sizeof s, f, a, b, c);
  NtWriteFile(out, 0, 0, 0, &io, s, n, 0, 0);
}
static void is(int line, const char *what, U64 got, U64 want) {
  if (got == want) return;
  bad++;
  char s[200];
  IOSB io;
  int n = _snprintf(s, sizeof s, "FAIL line %d: %s is %llx, not %llx\n", line, what, got, want);
  NtWriteFile(out, 0, 0, 0, &io, s, n, 0, 0);
}
#define IS(e, v) is(__LINE__, #e, (U64)(e), (U64)(v))
#define ST(e, v) is(__LINE__, #e, (U32)(e), (U32)(v))
static USTR us(W *w) { W n = 0; while (w[n]) n++; USTR s = {n * 2, n * 2 + 2, w}; return s; }
static NT pause(int ms) { long long t = -10000LL * ms; return NtDelayExecution(0, &t); }
static NT waitfor(H h, int ms) { long long t = -10000LL * ms; return NtWaitForSingleObject(h, 0, &t); }
static H thread(void *f, void *a) { H h = 0; ST(NtCreateThreadEx(&h, 0x1FFFFF, 0, ME, f, a, 0, 0, 0, 0, 0), 0); return h; }
static H event(void) { H h = 0; ST(NtCreateEvent(&h, 0x1F0003, 0, 0, 0), 0); return h; }
static int same(const void *a, const void *b, U64 n) { const char *x = a, *y = b; while (n--) if (*x++ != *y++) return 0; return 1; }

static NT server(H *h, W *name, U32 options, U32 msg, U32 max, U32 quota) {
  USTR n = us(name); OA oa = {48, 0, &n, 0x40, 0, 0}; IOSB io; long long t = -500000;
  *h = 0;
  return NtCreateNamedPipeFile(h, 0xC0100000, &oa, &io, 3, 3, options, msg, msg, 0, max, quota, quota, &t);
}
static NT client(H *h, W *name, U32 options) {
  USTR n = us(name); OA oa = {48, 0, &n, 0x40, 0, 0}; IOSB io;
  *h = 0;
  return NtOpenFile(h, 0xC0100000, &oa, &io, 3, options);
}
static NT control(H h, U32 code, void *in, U32 n, void *o, U32 m) { IOSB io; return NtFsControlFile(h, 0, 0, 0, &io, code, in, n, o, m); }
static NT wr(H h, const void *b, U32 n) { IOSB io = {0, 0}; NT s = NtWriteFile(h, 0, 0, 0, &io, b, n, 0, 0); if (!s) IS(io.info, n); return s; }
static NT rd(H h, void *b, U32 n, U64 *got) { IOSB io = {0, 0}; NT s = NtReadFile(h, 0, 0, 0, &io, b, n, 0, 0); *got = io.info; return s; }
#define LISTEN 0x110008
#define DISCONNECT 0x110004

// As kernelbase's CreatePipe does it.
static void make(H *r, H *w, U32 quota, U32 inherit) {
  USTR n = us(L"\\Device\\NamedPipe\\"), none = {0, 0, 0}; IOSB io; H dir = 0; long long t = -1200000000;
  OA oa = {48, 0, &n, 0, 0, 0};
  ST(NtOpenFile(&dir, 0x80100000, &oa, &io, 3, SYNC), 0);
  OA a2 = {48, dir, &none, 0x40 | inherit, 0, 0};
  ST(NtCreateNamedPipeFile(r, 0x80100100, &a2, &io, 3, 2, SYNC, 0, 0, 0, 1, quota, quota, &t), 0);
  a2.root = *r;
  ST(NtOpenFile(w, 0x40100080, &a2, &io, 3, 0x60), 0);
  NtClose(dir);
}

static H g1, g2;
static void late_write(void *a) { pause(30); ST(wr(a, "late", 4), 0); NtTerminateThread(0, 0); }
static void late_close(void *a) { pause(30); NtClose(a); NtTerminateThread(0, 0); }
static void big_write(void *a) { ST(wr(a, big, 100000), 0); NtTerminateThread(0, 5); }

static void anonymous(void) {
  H r, w; char b[64]; U64 n; U32 v[10]; IOSB io;
  make(&r, &w, 4096, 0);
  ST(wr(w, "abc", 3), 0); ST(wr(w, "defg", 4), 0);
  ST(NtQueryInformationFile(r, &io, v, 40, 24), 0);
  IS(v[5], 7); IS(v[8], 3); IS(v[9], 1); IS(v[3], 1);
  ST(rd(r, b, 5, &n), 0); IS(n, 5); IS(same(b, "abcde", 5), 1);
  ST(rd(r, b, 64, &n), 0); IS(n, 2);
  ST(rd(w, b, 5, &n), 0xC0000022); ST(wr(r, b, 5), 0xC0000022);
  // An empty write is an empty read.
  ST(wr(w, "", 0), 0); ST(rd(r, b, 5, &n), 0); IS(n, 0);
  H t = thread(late_write, w);
  ST(rd(r, b, 64, &n), 0); IS(n, 4); IS(same(b, "late", 4), 1);
  NtWaitForSingleObject(t, 0, 0); NtClose(t);
  // More than the quota: the writer waits for the reader.
  for (U32 i = 0; i < sizeof big; i++) big[i] = i * 7 + (i >> 8);
  t = thread(big_write, w);
  pause(20);
  ST(waitfor(t, 0), 0x102);
  for (n = 0; n < 100000;) { U64 k; ST(rd(r, big2 + n, 3000, &k), 0); if (!k) break; n += k; }
  IS(n, 100000); IS(same(big, big2, 100000), 1);
  ST(waitfor(t, 1000), 0); NtClose(t);
  // What was written can be read after the writer has gone.
  ST(wr(w, "end", 3), 0); NtClose(w);
  ST(rd(r, b, 64, &n), 0); IS(n, 3);
  ST(rd(r, b, 64, &n), BROKEN);
  NtClose(r);
  make(&r, &w, 4096, 0);
  t = thread(late_close, w);
  ST(rd(r, b, 64, &n), BROKEN);
  NtClose(r); NtClose(t);
  make(&r, &w, 4096, 0);
  NtClose(r); ST(wr(w, "x", 1), 0xC00000B1); NtClose(w);
}

static void transact_server(void *h) {
  char b[64]; U64 n;
  ST(rd(h, b, 64, &n), 0); IS(n, 4); ST(wr(h, "answer!", 7), 0);
  NtTerminateThread(0, 0);
}
static void late_read(void *h) {
  char b[64]; U64 n; pause(40);
  ST(rd(h, b, 64, &n), 0); NtTerminateThread(0, 0);
}

static void messages(void) {
  H s, c, x; char b[64]; U64 n; IOSB io; U32 mode[2] = {1, 0}, v[10]; struct { U32 state, avail, count, len; char d[4]; } p;
  W *name = L"\\??\\pipe\\wk-msg";
  ST(client(&c, name, SYNC), 0xC0000034);
  ST(server(&s, name, SYNC, 1, 2, 4096), 0);
  ST(server(&x, L"\\Device\\NamedPipe\\WK-MSG", SYNC, 1, 2, 4096), 0);
  ST(server(&g1, name, SYNC, 1, 2, 4096), 0xC00000AB);
  NtClose(x);
  ST(rd(s, b, 1, &n), 0xC00000B3);
  ST(client(&c, name, SYNC), 0);
  ST(client(&x, name, SYNC), 0xC00000AC);
  ST(control(s, LISTEN, 0, 0, 0, 0), 0xC00000B2);
  ST(NtSetInformationFile(c, &io, mode, 8, 23), 0);
  ST(wr(s, "0123456789", 10), 0); ST(wr(s, "abc", 3), 0);
  ST(NtFsControlFile(c, 0, 0, 0, &io, 0x11400C, 0, 0, &p, 20), 0x80000005);
  IS(io.info, 20); IS(p.state, 3); IS(p.avail, 13); IS(p.count, 2); IS(p.len, 10); IS(same(p.d, "0123", 4), 1);
  ST(rd(c, b, 4, &n), 0x80000005); IS(n, 4);
  ST(rd(c, b, 64, &n), 0); IS(n, 6); IS(same(b, "456789", 6), 1);
  ST(rd(c, b, 64, &n), 0); IS(n, 3);
  H t = thread(transact_server, s);
  pause(20);
  ST(NtFsControlFile(c, 0, 0, 0, &io, 0x11C017, "ping", 4, b, 64), 0); IS(io.info, 7); IS(same(b, "answer!", 7), 1);
  ST(waitfor(t, 1000), 0); NtClose(t);
  // A flush ends when all is read.
  ST(wr(c, "flush", 5), 0);
  t = thread(late_read, s);
  ST(NtFlushBuffersFile(c, &io), 0);
  ST(NtQueryInformationFile(s, &io, v, 40, 24), 0); IS(v[5], 0);
  NtWaitForSingleObject(t, 0, 0); NtClose(t);
  // No waiting.
  mode[1] = 1;
  ST(NtSetInformationFile(c, &io, mode, 8, 23), 0);
  ST(rd(c, b, 1, &n), 0xC00000D9);
  // The server takes the client's token.
  H tok = 0, none = 0; U32 pid = 0; NtQueryVolumeInformationFile(s, &io, v, 8, 4); IS(v[0], 0x11);
  ST(control(s, 0x11001C, 0, 0, 0, 0), 0);
  ST(NtOpenThreadToken((H)-2, 8, 1, &tok), 0); NtClose(tok);
  ST(NtSetInformationThread((H)-2, 5, &none, 8), 0);
  ST(NtOpenThreadToken((H)-2, 8, 1, &tok), 0xC000007C);
  ST(control(s, 0x110030, "ClientProcessId", 16, &pid, 4), 0); IS(pid != 0, 1);
  ST(control(s, 0x110030, "ClientComputerName", 19, b, 64), 0xC0000225);
  // Disconnected, the old client stays out though a new one comes.
  ST(wr(c, "lost", 4), 0);
  ST(control(s, DISCONNECT, 0, 0, 0, 0), 0);
  ST(rd(c, b, 1, &n), 0xC00000B0); ST(rd(s, b, 1, &n), 0xC00000B0);
  ST(client(&x, name, SYNC), 0xC00000AC);
  mode[1] = 1; ST(NtSetInformationFile(s, &io, mode, 8, 23), 0);
  ST(control(s, LISTEN, 0, 0, 0, 0), 0xC00000B3);
  ST(client(&x, name, SYNC), 0);
  ST(rd(c, b, 1, &n), 0xC00000B0);
  NtClose(c);
  ST(wr(x, "new", 3), 0); ST(rd(s, b, 64, &n), 0); IS(n, 3);
  NtClose(x); NtClose(s);
  ST(client(&c, name, SYNC), 0xC0000034);
}

static W *async_name = L"\\??\\pipe\\wk-async";
static void late_connect(void *h) { pause(30); ST(client(&g1, async_name, SYNC), 0); NtTerminateThread(0, 0); }
static volatile U64 apc_ctx, apc_info, apc_tid;
static void apc(void *ctx, IOSB *io, U32 r) { apc_ctx = (U64)ctx; apc_info = io->info; }
static void read_and_exit(void *h) { static IOSB io; static char b[8]; ST(NtReadFile(h, g2, 0, 0, &io, b, 8, 0, 0), PENDING); NtTerminateThread(0, 0); }

static void overlapped(void) {
  H s, e = event(), port, t; IOSB io = {PENDING, 99}, i2; char b[64]; ENTRY x; U64 n;
  ST(server(&s, async_name, 0, 0, 1, 4096), 0);
  t = thread(late_connect, 0);
  ST(NtFsControlFile(s, e, 0, 0, &io, LISTEN, 0, 0, 0, 0), PENDING);
  IS(io.status, PENDING); ST(waitfor(e, 0), 0x102);
  ST(waitfor(e, 2000), 0); IS(io.status, 0);
  NtWaitForSingleObject(t, 0, 0); NtClose(t);
  // The file object, without an event.
  ST(NtReadFile(s, 0, 0, 0, &io, b, 64, 0, 0), PENDING);
  ST(waitfor(s, 0), 0x102);
  ST(wr(g1, "one", 3), 0);
  ST(waitfor(s, 1000), 0); IS(io.info, 3); IS(same(b, "one", 3), 1);
  // An APC.
  ST(NtReadFile(s, 0, apc, (void *)0x1234, &io, b, 64, 0, 0), PENDING);
  ST(wr(g1, "apc4", 4), 0);
  IS(apc_ctx, 0);
  long long now = 0; ST(NtDelayExecution(1, &now), 0xC0);
  IS(apc_ctx, 0x1234); IS(apc_info, 4);
  // Cancelled: by request, by file, with the thread.
  NtResetEvent(e, 0);
  ST(NtReadFile(s, e, 0, 0, &io, b, 64, 0, 0), PENDING);
  ST(NtCancelIoFileEx(s, &i2, &i2), 0xC0000225);
  ST(NtCancelIoFileEx(s, &io, &i2), 0);
  ST(waitfor(e, 0), 0); ST(io.status, 0xC0000120);
  ST(NtReadFile(s, e, 0, 0, &io, b, 64, 0, 0), PENDING);
  ST(NtCancelIoFile(s, &i2), 0); ST(io.status, 0xC0000120);
  ST(NtCancelIoFile(s, &i2), 0);
  g2 = e; t = thread(read_and_exit, s);
  NtWaitForSingleObject(t, 0, 0); NtClose(t);
  ST(waitfor(e, 0), 0);
  ST(wr(g1, "still", 5), 0); ST(NtReadFile(s, 0, 0, 0, &io, b, 64, 0, 0), 0); IS(io.info, 5);
  // A completion port.
  ST(NtCreateIoCompletion(&port, 0x1F0003, 0, 0), 0);
  struct { H port; void *key; } bind = {port, (void *)77};
  ST(NtSetInformationFile(s, &i2, &bind, 16, 30), 0);
  ST(NtSetInformationFile(s, &i2, &bind, 16, 30), 0xC000000D);
  ST(NtSetInformationFile(g1, &i2, &bind, 16, 30), 0xC000000D);
  ST(NtReadFile(s, 0, apc, 0, &io, b, 64, 0, 0), 0xC000000D);
  ST(NtReadFile(s, 0, 0, &io, &io, b, 64, 0, 0), PENDING);
  ST(NtRemoveIoCompletion(port, &x.key, &x.ctx, &x.io, &now), 0x102);
  ST(wr(g1, "port!", 5), 0);
  ST(NtRemoveIoCompletion(port, &x.key, &x.ctx, &x.io, &now), 0);
  IS(x.key, 77); IS(x.ctx, &io); IS(x.io.info, 5); IS(io.info, 5);
  // Done at once, there is an entry too, unless it is not wanted. Never without a context.
  ST(NtWriteFile(s, 0, 0, &io, &io, "abc", 3, 0, 0), 0);
  ST(NtRemoveIoCompletion(port, &x.key, &x.ctx, &x.io, &now), 0); IS(x.io.info, 3);
  ST(NtWriteFile(s, 0, 0, 0, &io, "abc", 3, 0, 0), 0);
  U32 skip = 3; ST(NtSetInformationFile(s, &i2, &skip, 4, 41), 0);
  ST(NtWriteFile(s, 0, 0, &io, &io, "abc", 3, 0, 0), 0);
  ST(NtRemoveIoCompletion(port, &x.key, &x.ctx, &x.io, &now), 0x102);
  ST(rd(g1, b, 64, &n), 0); IS(n, 9);
  // The client goes away.
  ST(NtReadFile(s, 0, 0, &io, &io, b, 64, 0, 0), PENDING);
  NtClose(g1);
  ST(NtRemoveIoCompletion(port, &x.key, &x.ctx, &x.io, &now), 0); ST(x.io.status, BROKEN);
  ST(NtReadFile(s, 0, 0, &io, &io, b, 64, 0, 0), BROKEN);
  // The handle goes away with a request pending.
  ST(control(s, DISCONNECT, 0, 0, 0, 0), 0);
  ST(NtFsControlFile(s, 0, 0, &io, &io, LISTEN, 0, 0, 0, 0), PENDING);
  NtClose(s);
  ST(NtRemoveIoCompletion(port, &x.key, &x.ctx, &x.io, &now), 0); ST(x.io.status, BROKEN);
  NtClose(port); NtClose(e);
}

static NT stuck_status; static U64 stuck_got;
static char stuck_buf[8];
static void stuck(void *h) { stuck_status = rd(h, stuck_buf, 8, &stuck_got); NtTerminateThread(0, 0); }

// On a busy machine the thread may not have come to its read yet.
static NT cancel(H t) {
  IOSB io; NT s = 0;
  for (int i = 0; i < 100 && (s = NtCancelSynchronousIoFile(t, 0, &io)) == (NT)0xC0000225; i++) pause(20);
  return s;
}

static void synchronous(void) {
  H r, w, t;
  make(&r, &w, 4096, 0);
  t = thread(stuck, r); pause(20);
  ST(cancel(t), 0);
  ST(waitfor(t, 1000), 0); ST(stuck_status, 0xC0000120); NtClose(t);
  t = thread(stuck, r); pause(20);
  ST(NtTerminateThread(t, 1), 0); ST(waitfor(t, 1000), 0); NtClose(t);
  ST(wr(w, "x", 1), 0); U64 n; char b[4]; ST(rd(r, b, 4, &n), 0); IS(n, 1);
  NtClose(r); NtClose(w);
  // The host's standard input, on which nothing comes.
  H in = peb->params->in;
  t = thread(stuck, in); pause(20);
  ST(cancel(t), 0);
  ST(waitfor(t, 1000), 0); ST(stuck_status, 0xC0000120); NtClose(t);
  t = thread(stuck, in); pause(20);
  ST(NtTerminateThread(t, 1), 0); ST(waitfor(t, 1000), 0); NtClose(t);
}

static W *wait_name = L"\\??\\pipe\\wk-wait";
static void late_listen(void *h) { pause(30); ST(control(h, DISCONNECT, 0, 0, 0, 0), 0); IOSB io; NtFsControlFile(h, 0, 0, 0, &io, LISTEN, 0, 0, 0, 0); NtTerminateThread(0, 0); }
static void waiting(void) {
  H s, c, dir, e = event(), t; IOSB io;
  USTR n = us(L"\\??\\pipe\\"); OA oa = {48, 0, &n, 0x40, 0, 0};
  struct { long long timeout; U32 len; unsigned char given; W name[8]; } __attribute__((packed)) q = {-300000, 14, 1, L"wk-wait"};
  char *p = (char *)&q, raw[14 + 14];
  for (int i = 0; i < 13; i++) raw[i] = p[i];
  for (int i = 0; i < 14; i++) raw[14 + i] = ((char *)L"wk-wait")[i];
  ST(NtOpenFile(&dir, 0x100080, &oa, &io, 3, SYNC), 0);
  ST(control(dir, 0x110018, raw, 28, 0, 0), 0xC0000034);
  ST(server(&s, wait_name, SYNC, 0, 1, 0), 0);
  ST(control(dir, 0x110018, raw, 28, 0, 0), 0);
  ST(client(&c, wait_name, SYNC), 0);
  ST(control(dir, 0x110018, raw, 28, 0, 0), 0xC00000B5);
  NtClose(dir);
  ST(NtOpenFile(&dir, 0x100080, &oa, &io, 3, 0), 0);
  ST(NtFsControlFile(dir, e, 0, 0, &io, 0x110018, raw, 28, 0, 0), PENDING);
  ST(waitfor(e, 1000), 0); ST(io.status, 0xC00000B5);
  *(long long *)raw = -20000000;
  ST(NtFsControlFile(dir, e, 0, 0, &io, 0x110018, raw, 28, 0, 0), PENDING);
  t = thread(late_listen, s);
  ST(waitfor(e, 1000), 0); ST(io.status, 0);
  NtClose(c);
  ST(client(&c, wait_name, SYNC), 0);
  NtWaitForSingleObject(t, 0, 0);
  NtClose(t); NtClose(s); NtClose(c); NtClose(dir); NtClose(e);
}

static void directories(void) {
  H h; IOSB io; USTR n = us(L"\\Device\\NamedPipe\\ProtectedPrefix"); OA oa = {48, 0, &n, 0x40, 0, 0};
  ST(NtCreateFile(&h, 0x100000, &oa, &io, 0, 0, 3, 3, 1, 0, 0), 0); IS(io.info, 2); NtClose(h);
  n = us(L"\\Device\\NamedPipe\\ProtectedPrefix\\Administrators");
  ST(NtCreateFile(&h, 0x100000, &oa, &io, 0, 0, 3, 2, 1, 0, 0), 0); NtClose(h);
  ST(NtCreateFile(&h, 0x100000, &oa, &io, 0, 0, 3, 2, 1, 0, 0), 0xC0000035);
  n = us(L"\\Device\\NamedPipe\\Missing\\Sub");
  // csrss makes one with nothing above it.
  ST(NtCreateFile(&h, 0x100000, &oa, &io, 0, 0, 3, 3, 1, 0, 0), 0); NtClose(h);
  n = us(L"\\Device\\NamedPipe\\"); 
  ST(NtOpenFile(&h, 0x11e0000, &oa, &io, 3, 0x20), 0); NtClose(h);
  H s, c; W *name = L"\\??\\pipe\\ProtectedPrefix\\Administrators\\x";
  ST(server(&s, name, SYNC, 0, 1, 10), 0); ST(client(&c, name, SYNC), 0); NtClose(s); NtClose(c);
}

// A regular file ends at once and still tells the port.
static void files(void) {
  H h, port, e = event(); IOSB io, i2; char b[64]; ENTRY x; long long now = 0, off = 0;
  USTR n = us(L"\\??\\C:\\pipes.exe"); OA oa = {48, 0, &n, 0x40, 0, 0};
  ST(NtOpenFile(&h, 0x80100000, &oa, &i2, 3, 0), 0);
  ST(NtReadFile(h, e, apc, (void *)5, &io, b, 64, &off, 0), 0); ST(waitfor(e, 0), 0); ST(waitfor(h, 0), 0x102);
  ST(NtDelayExecution(1, &now), 0xC0); IS(apc_ctx, 5); IS(apc_info, 64);
  ST(NtReadFile(h, 0, 0, 0, &io, b, 64, &off, 0), 0); ST(waitfor(h, 0), 0);
  ST(NtCreateIoCompletion(&port, 0x1F0003, 0, 0), 0);
  struct { H port; void *key; } bind = {port, (void *)7};
  ST(NtSetInformationFile(h, &i2, &bind, 16, 30), 0);
  ST(NtReadFile(h, 0, 0, &io, &io, b, 64, &off, 0), 0);
  ST(NtRemoveIoCompletion(port, &x.key, &x.ctx, &x.io, &now), 0); IS(x.key, 7); IS(x.io.info, 64);
  off = 1LL << 40;
  ST(NtReadFile(h, 0, 0, &io, &io, b, 64, &off, 0), 0xC0000011);
  ST(NtRemoveIoCompletion(port, &x.key, &x.ctx, &x.io, &now), 0x102);
  NtClose(h); NtClose(port); NtClose(e);
}

static U64 ticks(void) { U64 t, f; NtQueryPerformanceCounter(&t, &f); return t; }
#define ROUNDS 20000
#define BULK 512
static W *far_name = L"\\??\\pipe\\wk-far";

// The other process: echoes, then sends and receives a lot, then dies with a read pending.
static void child(void) {
  H h; char b[64]; U64 n; U32 bytes = 0;
  ST(client(&h, far_name, SYNC), 0);
  for (int i = 0; i < ROUNDS; i++) { if (rd(h, b, 64, &n) || wr(h, b, n)) { ST(1, 0); break; } }
  for (int i = 0; i < BULK; i++) if (wr(h, big, 1 << 16)) { ST(2, 0); break; }
  for (U64 all = 0; all < 1 << 20; all += n) if (rd(h, big + all, 1 << 20, &n)) { ST(3, 0); break; }
  for (U32 i = 0; i < 1 << 20; i++) bytes += (unsigned char)big[i];
  ST(wr(h, &bytes, 4), 0);
  rd(h, b, 1, &n);
  IOSB io; H c2;
  // Overlapped, so that the answer is put into this process by the other one.
  ST(client(&c2, L"\\??\\pipe\\wk-far2", 0), 0);
  H e = event();
  ST(NtReadFile(c2, e, apc, (void *)9, &io, b, 64, 0, 0), PENDING);
  ST(wr(h, "go", 2), 0);
  ST(NtWaitForSingleObject(e, 0, 0), 0); IS(io.info, 6); IS(same(b, "remote", 6), 1);
  long long now = 0; ST(NtDelayExecution(1, &now), 0xC0); IS(apc_ctx, 9);
  ST(NtReadFile(c2, e, 0, 0, &io, b, 64, 0, 0), PENDING);
  ST(wr(h, bad ? "no" : "ok", 2), 0);
  NtTerminateProcess(ME, 3);
}

static void processes(void) {
  H s, s2, r, w; char b[64]; U64 n, t; void *params = 0; IOSB io;
  struct { U64 len; H process, thread; U64 cid[2]; char image[0x80]; } info = {sizeof info};
  USTR image = us(L"\\??\\C:\\pipes.exe"), cmd = us(L"pipes.exe child"), dos = us(L"C:\\pipes.exe");
  ST(server(&s, far_name, SYNC, 0, 1, 65536), 0);
  ST(server(&s2, L"\\??\\pipe\\wk-far2", 0, 0, 1, 4096), 0);
  ST(RtlCreateProcessParametersEx(&params, &dos, 0, 0, &cmd, 0, 0, 0, 0, 0, 1), 0);
  ((PARAMS *)params)->out = peb->params->out;
  make(&r, &w, 100, 2);
  // Handles are inherited, the write end of this pipe too.
  NT st = RtlCreateUserProcess(&image, 0x40, params, 0, 0, 0, 1, 0, 0, &info);
  ST(st, 0);
  if (st) return;
  NtClose(w);
  NtResumeThread(info.thread, 0);
  st = control(s, LISTEN, 0, 0, 0, 0);
  if (st) ST(st, 0xC00000B2);
  U32 pid = 0;
  ST(control(s, 0x110030, "ClientProcessId", 16, &pid, 4), 0); IS(pid, info.cid[0]);
  t = ticks();
  // Exactly what was sent: after the last round the child's stream follows without a gap.
  for (int i = 0; i < ROUNDS; i++) { if (wr(s, b, 32) || rd(s, b, 32, &n)) { ST(1, 0); break; } }
  t = ticks() - t;
  say("round trip between processes: %llu ns\n", t * 100 / ROUNDS, 0, 0);
  t = ticks();
  for (U64 all = 0; all < (U64)BULK << 16; all += n) if (rd(s, big2, 1 << 16, &n)) { ST(2, 0); break; }
  t = ticks() - t;
  say("64 KiB writes: %llu MB/s\n", ((U64)BULK << 16) * 10 / t, 0, 0);
  // Far more than the quota, taken straight from here.
  U32 sum = 0, got = 0;
  for (U32 i = 0; i < 1 << 20; i++) sum += (unsigned char)big[i];
  ST(wr(s, big, 1 << 20), 0); ST(rd(s, &got, 4, &n), 0); IS(got, sum);
  ST(wr(s, "1", 1), 0);
  ST(rd(s, b, 2, &n), 0); IS(same(b, "go", 2), 1);
  ST(NtWriteFile(s2, 0, 0, 0, &io, "remote", 6, 0, 0), 0);
  ST(rd(s, b, 2, &n), 0); IS(same(b, "ok", 2), 1);
  ST(waitfor(info.process, 5000), 0);
  ST(rd(s, b, 1, &n), BROKEN); ST(wr(s2, b, 1), 0xC00000B1);
  // The child had the last write end.
  ST(rd(r, b, 1, &n), BROKEN);
  NtClose(s); NtClose(s2); NtClose(r); NtClose(info.process); NtClose(info.thread);
}

static void echo(void *h) { char b[64]; U64 n; while (!rd(h, b, 64, &n) && !wr(h, b, n)) {} NtTerminateThread(0, 0); }
static void speed(void) {
  H s, c, t; char b[64]; U64 n, d;
  ST(server(&s, async_name, SYNC, 0, 1, 4096), 0); ST(client(&c, async_name, SYNC), 0);
  d = ticks();
  for (int i = 0; i < ROUNDS; i++) { wr(s, b, 32); rd(c, b, 64, &n); }
  say("write and read without waiting: %llu ns\n", (ticks() - d) * 100 / ROUNDS, 0, 0);
  t = thread(echo, c);
  d = ticks();
  for (int i = 0; i < ROUNDS; i++) { wr(s, b, 32); rd(s, b, 64, &n); }
  say("round trip between threads: %llu ns\n", (ticks() - d) * 100 / ROUNDS, 0, 0);
  NtClose(s); ST(waitfor(t, 1000), 0); NtClose(c); NtClose(t);
}

void start(PEB *p) {
  peb = p; out = p->params->out;
  USTR *cmd = &p->params->cmd;
  if (cmd->len > 10 && cmd->buf[cmd->len / 2 - 1] == 'd') child();
#define RUN(f) say("%s\n", (U64)#f, 0, 0), f()
  RUN(anonymous); RUN(messages); RUN(overlapped); RUN(synchronous); RUN(waiting);
  RUN(directories); RUN(files); RUN(processes); RUN(speed);
  say(bad ? "%llu FAILED\n" : "all passed\n", bad, 0, 0);
  NtTerminateProcess(ME, bad);
}
