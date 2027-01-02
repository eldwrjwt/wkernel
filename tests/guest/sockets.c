// Sockets, through the system's own ws2_32, for programs of 64 and of 32 bits.
typedef void *H;
typedef unsigned int U32;
typedef unsigned long long U64;
typedef unsigned short W;
typedef __UINTPTR_TYPE__ S;
typedef struct { W family, port; unsigned char ip[4]; char zero[8]; } IN4;
typedef struct { W family, port; U32 flow; unsigned char ip[16]; U32 scope; } IN6;
typedef struct { U32 len; char *buf; } BUF;
typedef struct { S status, info; U64 offset; H event; } OV;
typedef struct { U32 count; S list[4]; } SET;
typedef struct { int sec, usec; } TV;
typedef struct { U32 events; int codes[10]; } EVENTS;
#define API __declspec(dllimport)
API int WSAStartup(W, void *);
API S WSASocketW(int, int, int, void *, U32, U32);
API int bind(S, const void *, int);
API int listen(S, int);
API S accept(S, void *, int *);
API int connect(S, const void *, int);
API int send(S, const char *, int, int);
API int recv(S, char *, int, int);
API int sendto(S, const char *, int, int, const void *, int);
API int recvfrom(S, char *, int, int, void *, int *);
API int select(int, SET *, SET *, SET *, const TV *);
API int shutdown(S, int);
API int closesocket(S);
API int getsockname(S, void *, int *);
API int getpeername(S, void *, int *);
API int setsockopt(S, int, int, const char *, int);
API int getsockopt(S, int, int, char *, int *);
API int ioctlsocket(S, int, U32 *);
API int WSARecv(S, BUF *, U32, U32 *, U32 *, OV *, void *);
API int WSASend(S, BUF *, U32, U32 *, U32, OV *, void *);
API int WSAGetOverlappedResult(S, OV *, U32 *, int, U32 *);
API int WSAIoctl(S, U32, void *, U32, void *, U32, U32 *, OV *, void *);
API int WSAEventSelect(S, H, int);
API int WSAEnumNetworkEvents(S, H, EVENTS *);
API int WSASendMsg(S, void *, U32, U32 *, OV *, void *);
API int WSAGetLastError(void);
API H GetStdHandle(U32);
API int WriteFile(H, const void *, U32, U32 *, void *);
API H CreateEventW(void *, int, int, const W *);
API U32 WaitForSingleObject(H, U32);
API H CreateThread(void *, S, void *, void *, U32, U32 *);
API int QueryPerformanceCounter(U64 *);
API U32 GetCurrentProcessId(void);
API void ExitProcess(U32);
API H CreateIoCompletionPort(H, H, S, U32);
API int GetQueuedCompletionStatus(H, U32 *, S *, OV **, U32);
API int NtSetInformationFile(H, void *, const void *, U32, U32);
API int CloseHandle(H);
API const W *GetCommandLineW(void);
API H CreateFileW(const W *, U32, U32, void *, U32, U32, H);
API void Sleep(U32);
API H LoadLibraryExW(const W *, H, U32);
API void *GetProcAddress(H, const char *);

#define NONE (~(S)0)
static int bad;
static void text(const char *s) { U32 n = 0, w; while (s[n]) n++; WriteFile(GetStdHandle(-11), s, n, &w, 0); }
static void number(long long v) {
  char b[24]; int i = 23, neg = v < 0; b[i] = 0; if (neg) v = -v;
  do b[--i] = '0' + v % 10; while (v /= 10);
  if (neg) b[--i] = '-'; text(b + i);
}
static void check(int line, long long got, long long want) {
  if (got == want) return;
  bad++; text("line "); number(line); text(": "); number(got); text(" instead of "); number(want);
  text(", error "); number(WSAGetLastError()); text("\n");
}
#define IS(a, b) check(__LINE__, (long long)(a), (long long)(b))
#define FAILS(a, e) (check(__LINE__, (int)(a), -1), check(__LINE__, WSAGetLastError(), e))
static W swap(W v) { return v << 8 | v >> 8; }
static IN4 at(int a, int port) { IN4 n = {2, swap(port), {a, 0, 0, a == 127}}; return n; }
static S tcp(void) { return WSASocketW(2, 1, 6, 0, 0, 1); }

static IN4 server(S *l, int port) {
  IN4 a = at(127, port); int n = sizeof a;
  *l = tcp(); IS(*l != NONE, 1);
  IS(bind(*l, &a, sizeof a), 0); IS(getsockname(*l, &a, &n), 0); IS(n, 16); IS(a.port != 0, 1);
  IS(listen(*l, 5), 0);
  return a;
}
static void pair(S *c, S *s) {
  S l; IN4 a = server(&l, 0), b; int n = sizeof b;
  *c = tcp(); IS(connect(*c, &a, sizeof a), 0);
  *s = accept(l, &b, &n); IS(*s != NONE, 1); IS(n, 16); IS(b.ip[0], 127);
  IS(closesocket(l), 0);
}

static void streams(void) {
  S c, s; char b[64]; IN4 a, d; int n = sizeof a, m = sizeof d;
  pair(&c, &s);
  IS(getpeername(c, &a, &n), 0); IS(getsockname(s, &d, &m), 0); IS(a.port, d.port);
  IS(send(c, "hello", 5, 0), 5); IS(recv(s, b, 64, 2), 5); IS(recv(s, b, 2, 0), 2); IS(recv(s, b, 64, 0), 3); IS(b[0], 'l');
  IS(shutdown(c, 1), 0); IS(recv(s, b, 64, 0), 0);
  IS(send(s, "bye", 3, 0), 3); IS(recv(c, b, 64, 0), 3);
  IS(closesocket(c), 0); IS(closesocket(s), 0);
}

static void errors(void) {
  S l, c = tcp(); IN4 a = server(&l, 0), own = at(127, 0); char b[4];
  FAILS(recv(c, b, 4, 0), 10057); IS(bind(c, &own, sizeof own), 0);
  IS(closesocket(l), 0);
  FAILS(connect(c, &a, sizeof a), 10061);
  closesocket(c); c = tcp();
  // No way out of the machine unless asked for.
  a = at(10, 80); FAILS(connect(c, &a, sizeof a), 10051);
  closesocket(c);
  a = server(&l, 7); c = tcp(); FAILS(bind(c, &a, sizeof a), 10048);
  closesocket(c); closesocket(l);
}

// What closesocket ends is over when it returns, whoever looked at the socket meanwhile.
static void ends(void) {
  for (int i = 0; i < 200 && !bad; i++) {
    // The client has a port first: it may be given the one that gets free, and then connects to itself.
    S l, c = tcp(); IN4 a = server(&l, 0), own = at(127, 0); IS(bind(c, &own, sizeof own), 0);
    IS(closesocket(l), 0);
    FAILS(connect(c, &a, sizeof a), 10061); closesocket(c);
    l = tcp(); IS(bind(l, &a, sizeof a), 0); closesocket(l);
  }
}

static void without_waiting(void) {
  S l, c, s; U32 yes = 1; IN4 a = server(&l, 0); char b[4]; TV now = {0, 0}, second = {1, 0};
  SET r = {1, {l}};
  IS(ioctlsocket(l, 0x8004667E, &yes), 0);
  // No change of the addresses: now, and for who asks to be told later.
  U32 n; OV o = {0}; o.event = CreateEventW(0, 1, 0, 0);
  FAILS(WSAIoctl(l, 0x28000017, 0, 0, 0, 0, &n, 0, 0), 10035); FAILS(WSAIoctl(l, 0x28000017, 0, 0, 0, 0, &n, &o, 0), 997);
  FAILS(accept(l, 0, 0), 10035); IS(select(0, &r, 0, 0, &now), 0); IS(r.count, 0);
  c = tcp(); IS(ioctlsocket(c, 0x8004667E, &yes), 0); FAILS(connect(c, &a, sizeof a), 10035);
  SET w = {1, {c}}; IS(select(0, 0, &w, 0, &second), 1);
  r.count = 1; r.list[0] = l; IS(select(0, &r, 0, 0, &second), 1);
  s = accept(l, 0, 0); IS(s != NONE, 1);
  FAILS(recv(c, b, 4, 0), 10035);
  IS(send(s, "x", 1, 0), 1);
  r.count = 2; r.list[0] = l; r.list[1] = c; IS(select(0, &r, 0, 0, &second), 1); IS(r.list[0], c);
  IS(ioctlsocket(c, 0x4004667F, &yes), 0); IS(yes, 1); IS(recv(c, b, 4, 0), 1);
  closesocket(l); closesocket(c); closesocket(s);
}

static void events(void) {
  S l, c, s; EVENTS e; H h = CreateEventW(0, 1, 0, 0); char b[4]; IN4 a = server(&l, 0);
  IS(WSAEventSelect(l, h, 8), 0); IS(WaitForSingleObject(h, 0), 258);
  c = tcp(); IS(connect(c, &a, sizeof a), 0);
  IS(WaitForSingleObject(h, 1000), 0); IS(WSAEnumNetworkEvents(l, h, &e), 0); IS(e.events, 8); IS(WaitForSingleObject(h, 0), 258);
  s = accept(l, 0, 0); IS(s != NONE, 1); IS(WSAEventSelect(s, h, 0x21), 0);
  IS(send(c, "ab", 2, 0), 2);
  IS(WaitForSingleObject(h, 1000), 0); IS(WSAEnumNetworkEvents(s, h, &e), 0); IS(e.events, 1);
  // What is left is news again after a part was read.
  IS(recv(s, b, 1, 0), 1); IS(WaitForSingleObject(h, 1000), 0); IS(WSAEnumNetworkEvents(s, h, &e), 0); IS(e.events, 1);
  IS(recv(s, b, 1, 0), 1); IS(WaitForSingleObject(h, 0), 258);
  closesocket(c); IS(WaitForSingleObject(h, 1000), 0); IS(WSAEnumNetworkEvents(s, h, &e), 0); IS(e.events, 0x20);
  closesocket(s); closesocket(l); CloseHandle(h);
}

static void overlapped(void) {
  S c, s; char b[8], d[8]; BUF v[2] = {{2, b}, {8, d}}; U32 n, flags = 0; S key; OV o = {0}, *p;
  pair(&c, &s); o.event = CreateEventW(0, 1, 0, 0);
  FAILS(WSARecv(s, v, 2, 0, &flags, &o, 0), 997); IS(WaitForSingleObject(o.event, 0), 258);
  IS(send(c, "12345", 5, 0), 5);
  IS(WSAGetOverlappedResult(s, &o, &n, 1, &flags), 1); IS(n, 5); IS(b[1], '2'); IS(d[2], '5');
  CloseHandle(o.event); o = (OV){0};
  H port = CreateIoCompletionPort((H)s, 0, 7, 0); IS(port != 0, 1);
  // Nothing to put anything in: this only waits for data.
  v[0].len = 0; FAILS(WSARecv(s, v, 1, 0, &flags, &o, 0), 997); IS(GetQueuedCompletionStatus(port, &n, &key, &p, 0), 0);
  IS(send(c, "z", 1, 0), 1);
  IS(GetQueuedCompletionStatus(port, &n, &key, &p, 1000), 1); IS(n, 0); IS(key, 7); IS(p, &o); IS(recv(s, b, 8, 0), 1);
  // Closing ends what waits.
  v[0].len = 2; o = (OV){0}; FAILS(WSARecv(s, v, 1, 0, &flags, &o, 0), 997); closesocket(s);
  IS(GetQueuedCompletionStatus(port, &n, &key, &p, 1000), 0); IS(p, &o);
  closesocket(c); CloseHandle(port);
}

typedef int ACCEPTEX(S, S, void *, U32, U32, U32, U32 *, OV *);
typedef void ADDRESSES(void *, U32, U32, U32, void **, int *, void **, int *);
static void accept_ex(void) {
  static const U32 ids[2][4] = {{0xb5367df1, 0x11cfcbac, 0x8000ca95, 0x92a1485f}, {0xb5367df2, 0x11cfcbac, 0x8000ca95, 0x92a1485f}};
  ACCEPTEX *accept_to; ADDRESSES *addresses; U32 n; S l, c, s = tcp(), x; IN4 a = server(&l, 0), b, *p, *q; int m, k; char d[80], e[8];
  IS(WSAIoctl(l, 0xC8000006, (void *)ids[0], 16, &accept_to, sizeof accept_to, &n, 0, 0), 0); IS(WSAIoctl(l, 0xC8000006, (void *)ids[1], 16, &addresses, sizeof addresses, &n, 0, 0), 0);
  S key; OV o = {0}, *r; H port = CreateIoCompletionPort((H)l, 0, 7, 0);
  // First with nobody there and no data wanted, as RPC does.
  IS(accept_to(l, s, d, 0, 32, 32, &n, &o), 0); IS(WSAGetLastError(), 997); FAILS(connect(s, &a, sizeof a), 10022);
  c = tcp(); IS(connect(c, &a, sizeof a), 0);
  IS(GetQueuedCompletionStatus(port, &n, &key, &r, 1000), 1); IS(n, 0); IS(r, &o);
  addresses(d, 0, 32, 32, (void **)&p, &m, (void **)&q, &k); IS(m, 16); IS(k, 16); IS(p->port, a.port);
  m = sizeof b; IS(getsockname(c, &b, &m), 0); IS(q->port, b.port);
  IS(setsockopt(s, 0xFFFF, 0x700B, (char *)&l, sizeof l), 0); IS(getpeername(s, &b, &m), 0); IS(b.port, q->port);
  IS(send(c, "ab", 2, 0), 2); IS(recv(s, e, 8, 0), 2); closesocket(c); closesocket(s);
  // Then with data, which comes later than the connection.
  s = tcp(); o = (OV){0}; IS(accept_to(l, s, d, 8, 32, 32, &n, &o), 0);
  c = tcp(); IS(connect(c, &a, sizeof a), 0); IS(GetQueuedCompletionStatus(port, &n, &key, &r, 20), 0);
  IS(send(c, "first", 5, 0), 5); IS(GetQueuedCompletionStatus(port, &n, &key, &r, 1000), 1); IS(n, 5); IS(d[4], 't');
  closesocket(c); closesocket(s);
  // Closing ends what waits, and the other socket is free again.
  s = tcp(); o = (OV){0}; IS(accept_to(l, s, d, 0, 32, 32, &n, &o), 0); closesocket(l);
  IS(GetQueuedCompletionStatus(port, &n, &key, &r, 1000), 0); IS(r, &o);
  a = server(&l, 0); IS(connect(s, &a, sizeof a), 0); x = accept(l, 0, 0); IS(x != NONE, 1);
  closesocket(x); closesocket(l); closesocket(s); CloseHandle(port);
}

// However near the other end is, this ends later. Who wants to hear of nothing that ends at once,
// as WinHTTP does, would wait for ever otherwise.
static void connect_ex(void) {
  static const U32 id[4] = {0x25a207b9, 0x4660ddf3, 0xe576e98e, 0x3e06748c};
  int (*connect_to)(S, const void *, int, void *, U32, U32 *, OV *);
  S l, c, key; U32 n; IN4 a = server(&l, 0), any = at(0, 0);
  for (int k = 0; k < 2; k++) {
    OV o = {0}, *r = 0; S io[2];
    c = tcp(); IS(bind(c, &any, sizeof any), 0);
    IS(WSAIoctl(c, 0xC8000006, (void *)id, 16, &connect_to, sizeof connect_to, &n, 0, 0), 0);
    H port = CreateIoCompletionPort((H)c, 0, 7, 0); n = 1; IS(NtSetInformationFile((H)c, io, &n, 4, 41), 0);
    IS(connect_to(c, &a, sizeof a, 0, 0, 0, &o), 0); IS(WSAGetLastError(), 997);
    IS(GetQueuedCompletionStatus(port, &n, &key, &r, 5000), !k); IS(r, &o); IS(key, 7);
    if (!k) { IS(setsockopt(c, 0xFFFF, 0x7010, 0, 0), 0); IS(send(c, "x", 1, 0), 1); }
    // Then nobody is there.
    closesocket(c); CloseHandle(port); if (!k) closesocket(l);
  }
}

static void datagrams(void) {
  S x = WSASocketW(2, 2, 17, 0, 0, 1), y = WSASocketW(2, 2, 17, 0, 0, 1); char b[8]; IN4 a = at(127, 0), f; int n = sizeof a;
  IS(bind(x, &a, sizeof a), 0); IS(getsockname(x, &a, &n), 0);
  IS(sendto(y, "datagram", 8, 0, &a, sizeof a), 8); n = sizeof f; IS(recvfrom(x, b, 8, 0, &f, &n), 8); IS(n, 16); IS(f.ip[3], 1);
  IS(sendto(y, "longer", 6, 0, &a, sizeof a), 6); FAILS(recv(x, b, 3, 0), 10040);
  closesocket(x); closesocket(y);
}

#ifdef _WIN64
// As the filtering engine, with a token for its service, gives the kernel filters.
typedef struct { void *sid; U64 attributes; } WHO;
typedef struct { W len, max; const W *s; } NAME;
typedef struct { U32 len; H root; NAME *name; U32 flags; void *sd, *qos; } ATTRIBUTES;
API long NtCreateToken(H *, U32, void *, int, U64 *, U64 *, WHO *, void *, void *, void *, void *, void *, void *);
API long NtSetInformationThread(H, int, void *, U32);
API long NtCreateFile(H *, U32, ATTRIBUTES *, U64 *, void *, U32, U32, U32, U32, void *, U32);
API long NtDeviceIoControlFile(H, H, void *, void *, U64 *, U32, void *, U32, void *, U32);
API long NtClose(H);
API long NtGetNextProcess(H, U32, U32, U32, H *);
API long NtOpenProcessToken(H, U32, H *);
API long NtDuplicateToken(H, U32, ATTRIBUTES *, int, int, H *);
API long NtAdjustPrivilegesToken(H, int, void *, U32, void *, U32 *);
static unsigned char request[256]; static U32 used;
static void align(U32 to) { while (used % to) request[used++] = 0; }
static void d(U32 v) { align(4); *(U32 *)(request + used) = v; used += 4; }
static void w(W v) { align(2); *(W *)(request + used) = v; used += 2; }
static void q(U64 v) { align(8); *(U64 *)(request + used) = v; used += 8; }
static long engine(H h, U32 code) {
  U64 io[2]; static unsigned char out[0x63];
  *(U32 *)(request + 8) = used - 16;
  long r = NtDeviceIoControlFile(h, 0, 0, 0, io, code, used ? request : 0, used, out, code == 0x128030 ? sizeof out : 0);
  used = 0; return r;
}
static void begin(U32 adds, U32 removes) {
  used = 16; *(U64 *)request = 0xCCCCCCCC00081001; *(U64 *)(request + 8) = 0;
  d(1); d(-1); d(adds); w(0); d(adds); d(adds); d(removes); d(removes);
}
// One that blocks at a layer, up to its only condition: a field and how to compare it.
static void blocking(U32 layer, W field, U32 how) {
  begin(1, 0);
  d(1); for (int i = 0; i < 4; i++) d(0); d(layer); d(0); d(1); d(1);
  q(7); d(4); d(4); d(1); w(1); w(0); d(1); d(1); d(0x1001); d(0); q(0); d(0); q(5);
  d(1); w(field); w(0); d(how);
}
static long give(H h, int now) {
  align(8); long r = engine(h, 0x128018);
  return r || !now ? r : engine(h, 0x128030);
}
// Whatever has a 16-bit value in the field, in force at once or not.
static long block(H h, U32 layer, W field, W value, int now) {
  blocking(layer, field, 0); d(2); d(2); w(value);
  return give(h, now);
}
// Those whose package is that of no app, S-1-0-0, or all others.
static long block_no_app(H h, U32 layer, W field, int others) {
  blocking(layer, field, others ? 10 : 0); d(13); d(13); d(1);
  d(1); d(0x101); d(0); d(0);
  return give(h, 1);
}
static long unblock(H h, U32 layer) {
  begin(0, 1); d(1); align(8); d(layer); d(0); q(7);
  long r = engine(h, 0x128018);
  return r ? r : engine(h, 0x128030);
}
static long state(H h, U32 v) { U64 io[2]; return NtDeviceIoControlFile(h, 0, 0, 0, io, 0x128040, &v, 4, 0, 0); }
static long open_engine(H *h) {
  static const W path[] = L"\\Device\\WFP"; NAME n = {sizeof path - 2, sizeof path, path};
  ATTRIBUTES a = {sizeof a, 0, &n, 0x40, 0, 0}; U64 io[2];
  return NtCreateFile(h, 0xC0100000, &a, io, 0, 0, 3, 1, 0x20, 0, 0);
}
// Acts as a process of the system that may make tokens, as this one may not. Those that start the
// session do not give that right away.
static long as_a_maker(ATTRIBUTES *a) {
  struct { U32 n, id, high, attributes; } right = {1, 2, 0, 2};
  H p = 0, next, t, own;
  while (NtGetNextProcess(p, 0x1000, 0, 0, &next) == 0) {
    p = next;
    if (NtOpenProcessToken(p, 0xA, &t)) continue;
    long r = NtDuplicateToken(t, 0x2C, a, 0, 2, &own);
    NtClose(t);
    // More than success says that it has no such right.
    if (r == 0 && NtAdjustPrivilegesToken(own, 0, &right, 0, 0, 0) == 0) return NtSetInformationThread((H)-2, 5, &own, 8);
  }
  return -1;
}
static void filters(void) {
  static U32 system[] = {0x101, 0x05000000, 18}, service[] = {0x601, 0x05000000, 80, 1383147646, 27650227, 2710666058, 1662982300, 1023958487};
  static struct { U64 n; WHO who; } groups = {1, {service, 7}}; static U32 none[4];
  WHO me = {system, 0}; void *owner = system, *acl = 0; U64 logon = 999, never = ~0ull >> 1; static char source[16] = "test";
  struct { U32 len, level; char tracking, effective; } qos = {12, 2, 0, 0}; ATTRIBUTES a = {sizeof a, 0, 0, 0, 0, &qos};
  H token, h = 0, off = 0; U32 yes = 1; char b[8]; IN4 f; int n = sizeof f;
  IS(open_engine(&h), (int)0xC0000022);
  IS(as_a_maker(&a), 0);
  IS(NtCreateToken(&token, 0xF01FF, &a, 2, &logon, &never, &me, &groups, none, &owner, &owner, &acl, source), 0);
  IS(NtSetInformationThread((H)-2, 5, &token, 8), 0);
  IS(open_engine(&h), 0);
  IS(NtSetInformationThread((H)-2, 5, &off, 8), 0);
  IS(state(h, 3), 0);

  // To a port; only once it is in force, and no longer.
  S l, c, s; IN4 to = server(&l, 0); pair(&c, &s);
  IN4 peer; IS(getpeername(c, &peer, &n), 0);
  IS(block(h, 48, 7, swap(to.port), 0), 0);
  S x = tcp(); IS(connect(x, &to, sizeof to), 0); closesocket(x);
  IS(engine(h, 0x128030), 0);
  x = tcp(); FAILS(connect(x, &to, sizeof to), 10013); closesocket(x);
  IS(send(c, "there", 5, 0), 5); IS(recv(s, b, 8, 0), 5);
  IS(unblock(h, 48), 0);
  x = tcp(); IS(connect(x, &to, sizeof to), 0); closesocket(x);
  // What there is already ends.
  IS(block(h, 48, 7, swap(peer.port), 1), 0);
  FAILS(send(c, "x", 1, 0), 10054); IS(recv(s, b, 8, 0), 0);
  IS(unblock(h, 48), 0); closesocket(c); closesocket(s);
  // Apps are kept from the machine itself, as the firewall does it; this is none.
  IS(block_no_app(h, 48, 33, 1), 0);
  x = tcp(); IS(connect(x, &to, sizeof to), 0); closesocket(x);
  IS(unblock(h, 48), 0); IS(block_no_app(h, 48, 33, 0), 0);
  x = tcp(); FAILS(connect(x, &to, sizeof to), 10013); closesocket(x);
  IS(unblock(h, 48), 0);
  // From anybody: nobody gets to know of the connection.
  closesocket(l); to = server(&l, 0);
  IS(block(h, 44, 4, swap(to.port), 1), 0);
  IS(ioctlsocket(l, 0x8004667E, &yes), 0);
  x = tcp(); IS(connect(x, &to, sizeof to), 0);
  FAILS(accept(l, 0, 0), 10035); FAILS(recv(x, b, 8, 0), 10054); closesocket(x);
  IS(unblock(h, 44), 0);
  x = tcp(); IS(connect(x, &to, sizeof to), 0); s = accept(l, 0, 0); IS(s != NONE, 1);
  closesocket(x); closesocket(s); closesocket(l);

  // Datagrams, out and in.
  S in = WSASocketW(2, 2, 17, 0, 0, 1), out = WSASocketW(2, 2, 17, 0, 0, 1); to = at(127, 0);
  IS(bind(in, &to, sizeof to), 0); n = sizeof to; IS(getsockname(in, &to, &n), 0); IS(ioctlsocket(in, 0x8004667E, &yes), 0);
  IS(block(h, 48, 7, swap(to.port), 1), 0);
  FAILS(sendto(out, "no", 2, 0, &to, sizeof to), 10013);
  IS(unblock(h, 48), 0); IS(block(h, 44, 4, swap(to.port), 1), 0);
  IS(sendto(out, "no", 2, 0, &to, sizeof to), 2);
  b[0] = 0; n = sizeof f; FAILS(recvfrom(in, b, 8, 0, &f, &n), 10035); IS(b[0], 0);
  IS(unblock(h, 44), 0);
  IS(sendto(out, "yes", 3, 0, &to, sizeof to), 3); n = sizeof f; IS(recvfrom(in, b, 8, 0, &f, &n), 3); IS(b[0], 'y');
  closesocket(in); closesocket(out);

  // To take an address, and to wait.
  IS(block(h, 36, 4, 4711, 1), 0);
  to = at(127, 4711); x = tcp(); FAILS(bind(x, &to, sizeof to), 10013);
  IS(unblock(h, 36), 0); IS(bind(x, &to, sizeof to), 0);
  IS(block(h, 40, 4, 4711, 1), 0); FAILS(listen(x, 5), 10013);
  // What cannot be done is refused: a layer at which nobody asks, and a request cut short.
  IS(block(h, 0, 4, 1, 1), (int)0xC00000BB);
  begin(1, 0); IS(engine(h, 0x128018), (int)0xC000000D);
  // All of it goes with the engine.
  IS(NtClose(h), 0); IS(listen(x, 5), 0); closesocket(x);
}
#endif

static void version6(void) {
  S l = WSASocketW(23, 1, 6, 0, 0, 1), c = WSASocketW(23, 1, 6, 0, 0, 1), s; IN6 a = {23}, b; int n = sizeof a; U32 v = 0;
  a.ip[15] = 1;
  IS(bind(l, &a, sizeof a), 0); IS(getsockname(l, &a, &n), 0); IS(n, 28); IS(a.family, 23); IS(listen(l, 1), 0);
  IS(connect(c, &a, sizeof a), 0); n = sizeof b; s = accept(l, &b, &n); IS(s != NONE, 1); IS(b.family, 23); IS(b.ip[15], 1);
  n = 4; IS(getsockopt(l, 41, 27, (char *)&v, &n), 0); IS(v, 1);
  closesocket(l); closesocket(c); closesocket(s);
}

static void options(void) {
  S s = tcp(); U32 v = 1, w = 0; int n = 4; W linger[2] = {1, 3}, got[2] = {0, 0};
  IS(setsockopt(s, 6, 1, (char *)&v, 4), 0); IS(getsockopt(s, 6, 1, (char *)&w, &n), 0); IS(w & 0xFF, 1);
  n = 4; IS(setsockopt(s, 0xFFFF, 8, (char *)&v, 4), 0); IS(getsockopt(s, 0xFFFF, 8, (char *)&w, &n), 0); IS(w, 1);
  n = 4; IS(setsockopt(s, 0xFFFF, 0x80, (char *)linger, 4), 0); IS(getsockopt(s, 0xFFFF, 0x80, (char *)got, &n), 0); IS(got[1], 3);
  n = 4; IS(getsockopt(s, 0xFFFF, 0x1008, (char *)&w, &n), 0); IS(w, 1);
  closesocket(s);
}

// With --net, on a machine 10.0.0.2 next to which 10.0.0.1:80 answers with what it gets. So does
// UDP, after another port has answered. Both machines, and 169.254.169.254, listen everywhere.
// The host asks a server on 127.0.0.11 for names, which answers in the same way.
static void outside(void) {
  S c = tcp(), u = WSASocketW(2, 2, 17, 0, 0, 1); IN4 a = at(10, 80), f; char b[8]; int n = sizeof f; U32 on = 1;
  a.ip[3] = 1;
  IS(setsockopt(c, 6, 1, (char *)&on, 4), 0);
  IS(connect(c, &a, sizeof a), 0); IS(send(c, "ping", 4, 0), 4); IS(recv(c, b, 8, 0), 4); IS(b[1], 'i');
  n = 4; on = 0; IS(getsockopt(c, 6, 1, (char *)&on, &n), 0); IS(on & 0xFF, 1);
  n = sizeof f; IS(sendto(u, "pong", 4, 0, &a, sizeof a), 4); IS(recvfrom(u, b, 8, 0, &f, &n), 4); IS(f.ip[0], 10);
  closesocket(c);
  // What is on the host's own loopback interface is not there for guests, before or after.
  a = at(127, 80); FAILS(sendto(u, "x", 1, 0, &a, sizeof a), 10051);
  c = tcp(); FAILS(connect(c, &a, sizeof a), 10061);
  a = at(239, 80); FAILS(sendto(u, "x", 1, 0, &a, sizeof a), 10051);
  // The machine's address is there, and nothing of the host behind it.
  a = (IN4){2, swap(80), {10, 0, 0, 2}}; FAILS(connect(c, &a, sizeof a), 10061); FAILS(sendto(u, "x", 1, 0, &a, sizeof a), 10051);
  S l = tcp(), d = tcp(); IS(bind(l, &a, sizeof a), 0); IS(listen(l, 1), 0); IS(connect(d, &a, sizeof a), 0);
  n = sizeof f; S e = accept(l, &f, &n); IS(e != NONE, 1); IS(f.ip[0], 10); IS(f.ip[3], 2); closesocket(l); closesocket(d); closesocket(e);
  // Nor is where a cloud has its metadata, or another port of who knows the names, on new sockets
  // and on those that have been outside.
  for (int i = 0; i < 2; i++) {
    a = (IN4){2, swap(80), {192, 0, 2, 53}}; if (i) a = (IN4){2, swap(80), {169, 254, 169, 254}};
    FAILS(connect(c, &a, sizeof a), 10051); FAILS(sendto(u, "x", 1, 0, &a, sizeof a), 10051);
    S v = WSASocketW(2, 2, 17, 0, 0, 1); FAILS(sendto(v, "x", 1, 0, &a, sizeof a), 10051); FAILS(connect(v, &a, sizeof a), 10051); closesocket(v);
    IN6 m = {23, swap(80)}; m.ip[10] = m.ip[11] = 255; for (int j = 0; j < 4; j++) m.ip[12 + j] = a.ip[j];
    for (int k = 1; k < 3; k++) {
      v = WSASocketW(23, k, k == 1 ? 6 : 17, 0, 0, 1); on = 0; IS(setsockopt(v, 41, 27, (char *)&on, 4), 0);
      FAILS(connect(v, &m, sizeof m), 10051); if (k == 2) FAILS(sendto(v, "x", 1, 0, &m, sizeof m), 10051); closesocket(v);
    }
  }
  a = (IN4){2, swap(80), {10, 0, 0, 1}}; IS(sendto(u, "last", 4, 0, &a, sizeof a), 4); IS(recv(u, b, 8, 0), 4); IS(b[0], 'l');
  closesocket(c); closesocket(u);
}

static void names(void) {
  IN4 a = {2, swap(53), {192, 0, 2, 53}}, h = {2, swap(53), {127, 0, 0, 11}}, f; char b[8]; int n = sizeof f; U32 off = 0;
  S u = WSASocketW(2, 2, 17, 0, 0, 1), c = tcp();
#define IS_RESOLVER(x) (IS((x).ip[0], 192), IS((x).ip[3], 53), IS((x).port, swap(53)))
  IS(sendto(u, "name", 4, 0, &a, sizeof a), 4); IS(recvfrom(u, b, 8, 0, &f, &n), 4); IS(b[0], 'n'); IS_RESOLVER(f);
  // Where that server really is stays out of reach, before and after.
  FAILS(sendto(u, "x", 1, 0, &h, sizeof h), 10051); FAILS(connect(c, &h, sizeof h), 10061);
  IS(connect(c, &a, sizeof a), 0); IS(send(c, "name", 4, 0), 4); IS(recv(c, b, 8, 0), 4); IS(b[3], 'e');
  n = sizeof f; IS(getpeername(c, &f, &n), 0); IS_RESOLVER(f);
  n = sizeof f; IS(getsockname(c, &f, &n), 0); IS(f.ip[0], 10); IS(f.ip[3], 2);
  // One socket for it and others.
  IN4 o = {2, swap(80), {10, 0, 0, 1}};
  IS(sendto(u, "pong", 4, 0, &o, sizeof o), 4); n = sizeof f; IS(recvfrom(u, b, 8, 0, &f, &n), 4); IS(f.ip[0], 10); IS(b[0], 'p');
  IS(sendto(u, "last", 4, 0, &a, sizeof a), 4); n = sizeof f; IS(recvfrom(u, b, 8, 0, &f, &n), 4); IS_RESOLVER(f); IS(b[0], 'l');
  closesocket(c); closesocket(u);
  IN6 m = {23, swap(53), 0, {[10] = 255, 255, 192, 0, 2, 53}}, g;
  u = WSASocketW(23, 2, 17, 0, 0, 1); IS(setsockopt(u, 41, 27, (char *)&off, 4), 0);
  IS(sendto(u, "name", 4, 0, &m, sizeof m), 4); n = sizeof g; IS(recvfrom(u, b, 8, 0, &g, &n), 4); IS(g.ip[10], 255); IS(g.ip[12], 192); IS(g.ip[15], 53);
  closesocket(u);
}

// What the system tells of the adapter, where it has the library for that.
static void adapters(void) {
  static const W dll[] = u"iphlpapi.dll"; static U64 all[2048], row[170]; U32 size = sizeof all, n = 0; IN4 to = {2, 0, {11, 9, 9, 9}}, from[2];
  H l = LoadLibraryExW(dll, 0, 0x800); if (!l) { text("  no library\n"); return; }
#define CALL(f, ...) ((U32 (*)())GetProcAddress(l, #f))(__VA_ARGS__)
  IS(CALL(GetAdaptersAddresses, 0, 0x80, 0, all, &size), 0);
  // In it: the number, the next one, its addresses, its servers for names, and its gateways.
#define AT(p, i32, i64) (*(unsigned char **)((char *)(p) + (sizeof(S) == 8 ? i64 : i32)))
  U32 index = ((U32 *)all)[1];
  // After it only the loopback interface, by its kind.
  U32 *near = (U32 *)AT(all, 8, 8); IS(near != 0, 1); if (near) IS(near[1], 1), IS(near[sizeof(S) == 8 ? 25 : 16], 24), IS((S)AT(near, 8, 8), 0);
  unsigned char *a = AT(all, 16, 24), *s = AT(all, 28, 48), *g = AT(all, 164, 208);
  IS(a && s && g, 1);
  if (a) a = AT(a, 12, 16), IS(a[4], 10), IS(a[7], 2);
  if (s) s = AT(s, 12, 16), IS(s[4], 192), IS(s[7], 53);
  if (g) g = AT(g, 12, 16), IS(g[4], 10), IS(g[7], 1);
  IS(CALL(GetBestInterfaceEx, &to, &n), 0); IS(n, index);
  IS(CALL(GetBestRoute2, 0, 0, 0, &to, 0, row, from), 0); IS(((IN4 *)from)->ip[3], 2); IS(((IN4 *)((char *)row + 0x2C))->ip[3], 1);
  // Of its row: the size of packets, the kind, and that it is up.
  for (U32 i = 0; i < 170; i++) row[i] = 0;
  ((U32 *)row)[2] = index; IS(CALL(GetIfEntry2, row), 0); IS(((U32 *)row)[0x464 / 4], 1500); IS(((U32 *)row)[0x468 / 4], 6); IS(((U32 *)row)[0x484 / 4], 1);
}

// Echoes of this machine and of `other` ones, which the system itself asks for through a service.
static void echoes_of(int other) {
  static const W dll[] = u"iphlpapi.dll"; static U64 answer[64]; static const unsigned char near[4] = {127, 0, 0, 1}, own[4] = {10, 0, 0, 2}, far[4] = {10, 0, 0, 1}, none[4] = {10, 0, 0, 77};
  H l = LoadLibraryExW(dll, 0, 0x800); if (!l) { text("  no library\n"); return; }
  H h = ((H (*)(void))GetProcAddress(l, "IcmpCreateFile"))(); IS(h != (H)NONE, 1);
  // Of an answer: who gave it, how it went, and how much came back.
#define ECHO(a, n) (IS(CALL(IcmpSendEcho, h, *(U32 *)a, answer, n, 0, answer + 32, 256, 3000), 1), IS(((U32 *)(answer + 32))[0], *(U32 *)a), IS(((U32 *)(answer + 32))[1], 0), IS(((W *)(answer + 32))[6], n))
  answer[0] = 0x6F68636520796E61; ECHO(near, 32);
  // And what: its place is in the answer.
  U64 *data = (U64 *)AT(answer + 32, 16, 16); IS(data > answer + 32 && data < answer + 64 && *data == answer[0], 1);
  if (other) {
    ECHO(own, 32); ECHO(far, 32); ECHO(far, 0);
    IS(CALL(IcmpSendEcho, h, *(U32 *)none, answer, 32, 0, answer + 32, 256, 500), 0); IS(WSAGetLastError(), 11010);
    // Came in, with the answers, and went out, with the questions.
    static U32 all[2][258]; IS(CALL(GetIcmpStatisticsEx, all, 2), 0); IS(all[0][2] >= 2, 1); IS(all[1][2 + 8] >= 3, 1); IS(all[1][0] >= all[1][2 + 8], 1);
  }
  IS(CALL(IcmpCloseHandle, h), 1);
}
static void echo_here(void) { echoes_of(0); }
static void echoes(void) { echoes_of(1); }

// The network of the host changes while programs look. It does so when this one says so, by a file.
// What is told of the addresses 10.0.0.2 and 10.0.0.3 is counted: that they are there, and gone.
static int came[2], went[2];
static void told(void *c, const unsigned char *row, U32 kind) {
  if (!row || row[4] != 10 || row[7] < 2 || row[7] > 3) return;
  if (kind == 1) __atomic_add_fetch(&came[row[7] - 2], 1, 5); if (kind == 2) __atomic_add_fetch(&went[row[7] - 2], 1, 5);
}
static void step(char n) {
  W name[] = u"C:\\step0"; name[7] = n; H f = CreateFileW(name, 0x40000000, 7, 0, 2, 0, 0); IS(f != (H)NONE, 1); CloseHandle(f);
}
static void reaches(int own) {
  IN4 a = {2, swap(80), {10, 0, 0, 1}}, b; S c = tcp(); char t[8]; int n = sizeof b;
  // Its neighbours the host still reaches.
  if (!own) { a.ip[0] = 11; FAILS(connect(c, &a, sizeof a), 10051); closesocket(c); return; }
  IS(connect(c, &a, sizeof a), 0); IS(send(c, "here", 4, 0), 4); IS(recv(c, t, 8, 0), 4); IS(getsockname(c, &b, &n), 0); IS(b.ip[3], own); closesocket(c);
}
static void changes(void) {
  static const W dll[] = u"iphlpapi.dll"; static U64 all[2048]; static OV o[2]; static EVENTS e; H l = LoadLibraryExW(dll, 0, 0x800), h = 0, d = 0; U32 n;
  S s = tcp(), q = tcp(); H v = CreateEventW(0, 0, 0, 0); o[0].event = CreateEventW(0, 0, 0, 0); o[1].event = CreateEventW(0, 0, 0, 0);
  // Whether the adapter is connected, and that there is one in any case.
#define STATE(x) if (l) { U32 size = sizeof all; IS(CALL(GetAdaptersAddresses, 0, 0, 0, all, &size), 0); IS(((U32 *)all)[sizeof(S) == 8 ? 25 : 16], 6); IS(((U32 *)all)[sizeof(S) == 8 ? 26 : 17], x); }
#define ASK() (FAILS(WSAIoctl(s, 0x28000017, 0, 0, 0, 0, &n, o, 0), 997), FAILS(WSAIoctl(q, 0x28000017, 0, 0, 0, 0, &n, 0, 0), 10035)); if (l) IS(CALL(NotifyAddrChange, &d, o + 1), 997)
#define TOLD() IS(WaitForSingleObject(o[0].event, 5000), 0); IS(WaitForSingleObject(v, 5000), 0); IS(WSAEnumNetworkEvents(q, v, &e), 0); IS(e.events, 1 << 9); IS(e.codes[9], 0); if (l) IS(WaitForSingleObject(o[1].event, 5000), 0); Sleep(700)
#define COUNTS(a, b, c, d) if (l) IS(came[0], a), IS(went[0], b), IS(came[1], c), IS(went[1], d)
  IS(WSAEventSelect(q, v, 1 << 9), 0); if (l) IS(CALL(NotifyUnicastIpAddressChange, 2, told, 0, 0, &h), 0);
  STATE(2); reaches(0); ASK(); IS(WaitForSingleObject(o[0].event, 300), 258);
  // A way to others, another address, no way, and one again.
  step('1'); TOLD(); COUNTS(1, 0, 0, 0); STATE(1); reaches(2); ASK();
  step('2'); TOLD(); COUNTS(1, 1, 1, 0); STATE(1); reaches(3); ASK();
  step('3'); TOLD(); COUNTS(1, 1, 1, 1); STATE(2); reaches(0); ASK();
  step('4'); TOLD(); COUNTS(1, 1, 2, 1); STATE(1); reaches(3);
  // Who has enough of waiting is told so.
  if (l) { IS(CALL(NotifyAddrChange, &d, o + 1), 997); IS(CALL(CancelIPChangeNotify, o + 1), 1); IS(o[1].status, 0xC0000120); IS(CALL(CancelMibChangeNotify2, h), 0); }
  closesocket(s); closesocket(q);
}

// What others see of sockets: rows of state, own address and port, the others', and the process.
static int seen(H l, int kind, U32 state, W port, W other) {
  static U32 t[4096]; U32 size = sizeof t, n = 0;
  IS(CALL(GetExtendedTcpTable, t, &size, 1, 2, kind, 0), 0);
  for (U32 *r = t + 1; r < t + 1 + 6 * t[0]; r += 6)
    n += r[0] == state && r[1] == 0x100007F && (W)r[2] == port && (W)r[4] == other && r[5] == GetCurrentProcessId();
  return n;
}
static void tables(void) {
  static const W dll[] = u"iphlpapi.dll"; static U32 t[4096]; U32 size = sizeof t, n = 0;
  H l = LoadLibraryExW(dll, 0, 0x800); if (!l) { text("  no library\n"); return; }
  enum { LISTENERS = 3, CONNECTIONS = 4, ALL = 5, LISTENS = 2, IS_UP = 5 };
  S on, c = tcp(), s; IN4 a = server(&on, 0), b, d = at(127, 0); int m = sizeof b;
  IS(connect(c, &a, sizeof a), 0); IS(getsockname(c, &b, &m), 0);
  // Also before it is accepted.
  for (int i = 0; i < 2; i++) {
    IS(seen(l, ALL, LISTENS, a.port, 0), 1); IS(seen(l, LISTENERS, LISTENS, a.port, 0), 1); IS(seen(l, CONNECTIONS, LISTENS, a.port, 0), 0);
    IS(seen(l, ALL, IS_UP, b.port, a.port), 1); IS(seen(l, CONNECTIONS, IS_UP, b.port, a.port), 1); IS(seen(l, LISTENERS, IS_UP, b.port, a.port), 0);
    if (i) IS(seen(l, CONNECTIONS, IS_UP, a.port, b.port), 1), closesocket(s); else s = accept(on, 0, 0);
  }
  closesocket(on); closesocket(c);
  IS(seen(l, ALL, LISTENS, a.port, 0), 0); IS(seen(l, ALL, IS_UP, b.port, a.port), 0);
  s = WSASocketW(2, 2, 17, 0, 0, 1); m = sizeof d; IS(bind(s, &d, sizeof d), 0); IS(getsockname(s, &d, &m), 0);
  IS(CALL(GetExtendedUdpTable, t, &size, 1, 2, 1, 0), 0);
  for (U32 *r = t + 1; r < t + 1 + 3 * t[0]; r += 3) n += r[0] == 0x100007F && (W)r[1] == d.port && r[2] == GetCurrentProcessId();
  IS(n, 1); closesocket(s);
}

// What the system has counted. Others may be at work too, so there may be more.
static void counts_of(int other) {
  static const W dll[] = u"iphlpapi.dll"; enum { CALLS = 4, ANSWERS, FAILURES, OPEN = 8, IN, OUT, ALL = 14 };
  U32 a[15], b[15], u[5], v[5]; S c, s, d = WSASocketW(2, 2, 17, 0, 0, 1); IN4 to = at(127, 1); char t[8];
  H l = LoadLibraryExW(dll, 0, 0x800); if (!l) { text("  no library\n"); return; }
#define GREW(x, n) IS((int)(b[x] - a[x]) >= n, 1)
  IS(CALL(GetTcpStatisticsEx, a, 2), 0); IS(CALL(GetUdpStatisticsEx, u, 2), 0);
  if (!other) {
    pair(&c, &s); IS(connect(WSASocketW(2, 1, 6, 0, 0, 1), &to, sizeof to), -1);
    IS(CALL(GetTcpStatisticsEx, b, 2), 0); GREW(CALLS, 2); GREW(ANSWERS, 1); GREW(FAILURES, 1); IS(b[OPEN] >= 2, 1); IS(b[ALL] >= b[OPEN], 1);
    to.port = 0; IS(bind(d, &to, sizeof to), 0); IS(CALL(GetUdpStatisticsEx, v, 2), 0); IS(v[4] >= 1, 1);
    closesocket(s); closesocket(c); closesocket(d); return;
  }
  IN4 far = {2, swap(80), {10, 0, 0, 1}}; c = tcp(); IS(connect(c, &far, sizeof far), 0); IS(send(c, "here", 4, 0), 4); IS(recv(c, t, 8, 0), 4);
  IS(CALL(GetTcpStatisticsEx, b, 2), 0); GREW(CALLS, 1); GREW(IN, 2); GREW(OUT, 3);
  // They stay when the connection has gone.
  closesocket(c); IS(CALL(GetTcpStatisticsEx, a, 2), 0); IS(a[IN] >= b[IN] && a[OUT] >= b[OUT], 1);
  IS(sendto(d, "here", 4, 0, &far, sizeof far), 4); IS(recv(d, t, 8, 0), 4);
  IS(CALL(GetUdpStatisticsEx, v, 2), 0); IS(v[0] > u[0] && v[3] > u[3], 1); closesocket(d);
}
static void counts_here(void) { counts_of(0); }
static void counts(void) { counts_of(1); }

// What comes beside the data: where it arrived, and the mark of a busy way.
static void beside(void) {
  typedef struct { void *name; int len; BUF *bufs; U32 count; BUF control; U32 flags; } MSG;
  typedef struct { S len; int level, kind; unsigned char data[8]; } ITEM;
  U32 id[4] = {0xF689D7C8, 0x436B6F1F, 0x4FE5538A, 0x22C351E3}, n, on = 1; int (*receive)(S, MSG *, U32 *, OV *, void *) = 0;
  S a = WSASocketW(2, 2, 17, 0, 0, 1), b = WSASocketW(2, 2, 17, 0, 0, 1); IN4 to = at(127, 0), from; int len = sizeof to; char c[8];
  IS(bind(a, &to, sizeof to), 0); IS(getsockname(a, &to, &len), 0);
  IS(WSAIoctl(a, 0xC8000006, id, 16, &receive, sizeof receive, &n, 0, 0), 0); if (!receive) return;
  IS(setsockopt(a, 0, 19, (char *)&on, 4), 0); IS(setsockopt(a, 0, 50, (char *)&on, 4), 0);
  ITEM mark = {sizeof(S) + 12, 0, 50, {2}}, got[4]; BUF data = {3, "way"}, room = {8, c};
  MSG m = {&to, sizeof to, &data, 1, {sizeof mark, (char *)&mark}, 0}, r = {&from, sizeof from, &room, 1, {sizeof got, (char *)got}, 0};
  IS(WSASendMsg(b, &m, 0, &n, 0, 0), 0); IS(n, 3); IS(receive(a, &r, &n, 0, 0), 0); IS(n, 3); IS(c[2], 'y'); IS(from.ip[0], 127); IS(r.flags, 0);
  int seen = 0;
  for (char *p = (char *)got; p < (char *)got + r.control.len; p += ((ITEM *)p)->len + sizeof(S) - 1 & ~(sizeof(S) - 1)) {
    ITEM *i = (ITEM *)p; IS(i->level, 0);
    if (i->kind == 19) seen |= 1, IS(i->data[0], 127), IS(i->data[4], 1); else IS(i->kind, 50), IS(i->data[0], 2), seen |= 2;
  }
  IS(seen, 3);
  // Later, and without room for all.
  OV o = {0}; o.event = CreateEventW(0, 1, 0, 0); r.control.len = 8; r.len = sizeof from;
  FAILS(receive(a, &r, &n, &o, 0), 997); IS(WSASendMsg(b, &m, 0, &n, 0, 0), 0);
  IS(WSAGetOverlappedResult(a, &o, &n, 1, &on), 1); IS(n, 3); IS(r.control.len, 0); IS(r.flags, 0x200);
  // From an address of ours, as the DNS client says it, and from one that is not.
  struct { S len; int level, kind; unsigned char from[4]; U32 on, zone; } way = {sizeof(S) + 20, 0, 51, {127, 0, 0, 1}, 1, 0};
  m.control.len = sizeof way; m.control.buf = (char *)&way; r.control.len = sizeof got; r.len = sizeof from; r.flags = 0;
  IS(WSASendMsg(b, &m, 0, &n, 0, 0), 0); IS(receive(a, &r, &n, 0, 0), 0); IS(n, 3); IS(from.ip[3], 1);
  way.from[0] = 11; FAILS(WSASendMsg(b, &m, 0, &n, 0, 0), 10049);
  way.from[0] = 127; way.kind = 77; FAILS(WSASendMsg(b, &m, 0, &n, 0, 0), 10045);
  // Over an interface that there is, and over one that there is not.
  U32 over = 1 << 24; IS(setsockopt(b, 0, 31, (char *)&over, 4), 0); over = 77 << 24; FAILS(setsockopt(b, 0, 31, (char *)&over, 4), 10049);
  closesocket(a); closesocket(b); CloseHandle(o.event);
}

static char big[1 << 20];
static U32 drain(void *p) { S s = (S)p; static char b[1 << 16]; U64 all = 0; int n; while ((n = recv(s, b, sizeof b, 0)) > 0) all += n; IS(all, 64ull << 20); return 0; }
static U32 echo(void *p) { S s = (S)p; char b[64]; int n; while ((n = recv(s, b, 64, 0)) > 0) send(s, b, n, 0); return 0; }
static void speed(void) {
  S c, s; U64 t, u; char b[64]; U32 on = 1;
  pair(&c, &s);
  H h = CreateThread(0, 0, drain, (void *)s, 0, 0);
  QueryPerformanceCounter(&t);
  for (int i = 0; i < 64; i++) IS(send(c, big, sizeof big, 0), sizeof big);
  shutdown(c, 1); IS(WaitForSingleObject(h, 20000), 0); QueryPerformanceCounter(&u);
  text("  64 MB in us: "); number((u - t) / 10); text("\n");
  closesocket(c); closesocket(s); CloseHandle(h);
  pair(&c, &s); setsockopt(c, 6, 1, (char *)&on, 4); setsockopt(s, 6, 1, (char *)&on, 4);
  h = CreateThread(0, 0, echo, (void *)s, 0, 0);
  QueryPerformanceCounter(&t);
  for (int i = 0; i < 10000; i++) { send(c, "0123456789abcdef", 16, 0); recv(c, b, 64, 0); }
  QueryPerformanceCounter(&u); text("  round trip in ns: "); number((u - t) / 100); text("\n");
  closesocket(c); WaitForSingleObject(h, 1000); closesocket(s); CloseHandle(h);
}

void start(void) {
  static char data[512];
  IS(WSAStartup(0x202, data), 0);
#define RUN(f) text(#f "\n"), f()
  const W *w = GetCommandLineW(); while (w[1]) w++;
  if (*w == 't') { RUN(outside); RUN(names); RUN(adapters); RUN(counts); RUN(echoes); } else if (*w == 'r') { RUN(changes); } else {
  RUN(streams); RUN(errors); RUN(ends); RUN(without_waiting); RUN(events); RUN(overlapped); RUN(accept_ex); RUN(connect_ex); RUN(datagrams); RUN(beside); RUN(tables); RUN(counts_here); RUN(echo_here); RUN(version6); RUN(options); RUN(speed);
#ifdef _WIN64
  RUN(filters);
#endif
  }
  if (bad) number(bad), text(" FAILED\n"); else text("all passed\n");
  ExitProcess(bad);
}
