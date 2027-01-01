// Sockets, through the system's own ws2_32.
typedef void *H;
typedef unsigned int U32;
typedef unsigned long long U64;
typedef unsigned short W;
typedef U64 S;
typedef struct { W family, port; unsigned char ip[4]; char zero[8]; } IN4;
typedef struct { W family, port; U32 flow; unsigned char ip[16]; U32 scope; } IN6;
typedef struct { U32 len; char *buf; } BUF;
typedef struct { U64 status, info; U64 offset; H event; } OV;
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
API int WSAGetLastError(void);
API H GetStdHandle(U32);
API int WriteFile(H, const void *, U32, U32 *, void *);
API H CreateEventW(void *, int, int, const W *);
API U32 WaitForSingleObject(H, U32);
API H CreateThread(void *, U64, void *, void *, U32, U32 *);
API int QueryPerformanceCounter(U64 *);
API void ExitProcess(U32);
API H CreateIoCompletionPort(H, H, U64, U32);
API int GetQueuedCompletionStatus(H, U32 *, U64 *, OV **, U32);
API int CloseHandle(H);
API const W *GetCommandLineW(void);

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
#define FAILS(a, e) (check(__LINE__, (long long)(a), -1), check(__LINE__, WSAGetLastError(), e))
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
  S l, c = tcp(); IN4 a = server(&l, 0); char b[4];
  FAILS(recv(c, b, 4, 0), 10057);
  IS(closesocket(l), 0);
  FAILS(connect(c, &a, sizeof a), 10061);
  closesocket(c); c = tcp();
  // No way out of the machine unless asked for.
  a = at(10, 80); FAILS(connect(c, &a, sizeof a), 10051);
  closesocket(c);
  a = server(&l, 7); c = tcp(); FAILS(bind(c, &a, sizeof a), 10048);
  closesocket(c); closesocket(l);
}

static void without_waiting(void) {
  S l, c, s; U32 yes = 1; IN4 a = server(&l, 0); char b[4]; TV now = {0, 0}, second = {1, 0};
  SET r = {1, {l}};
  IS(ioctlsocket(l, 0x8004667E, &yes), 0);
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
  S c, s; char b[8], d[8]; BUF v[2] = {{2, b}, {8, d}}; U32 n, flags = 0; U64 key; OV o = {0}, *p;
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
  IS(WSAIoctl(l, 0xC8000006, (void *)ids[0], 16, &accept_to, 8, &n, 0, 0), 0); IS(WSAIoctl(l, 0xC8000006, (void *)ids[1], 16, &addresses, 8, &n, 0, 0), 0);
  U64 key; OV o = {0}, *r; H port = CreateIoCompletionPort((H)l, 0, 7, 0);
  // First with nobody there and no data wanted, as RPC does.
  IS(accept_to(l, s, d, 0, 32, 32, &n, &o), 0); IS(WSAGetLastError(), 997); FAILS(connect(s, &a, sizeof a), 10022);
  c = tcp(); IS(connect(c, &a, sizeof a), 0);
  IS(GetQueuedCompletionStatus(port, &n, &key, &r, 1000), 1); IS(n, 0); IS(r, &o);
  addresses(d, 0, 32, 32, (void **)&p, &m, (void **)&q, &k); IS(m, 16); IS(k, 16); IS(p->port, a.port);
  m = sizeof b; IS(getsockname(c, &b, &m), 0); IS(q->port, b.port);
  IS(setsockopt(s, 0xFFFF, 0x700B, (char *)&l, 8), 0); IS(getpeername(s, &b, &m), 0); IS(b.port, q->port);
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

static void datagrams(void) {
  S x = WSASocketW(2, 2, 17, 0, 0, 1), y = WSASocketW(2, 2, 17, 0, 0, 1); char b[8]; IN4 a = at(127, 0), f; int n = sizeof a;
  IS(bind(x, &a, sizeof a), 0); IS(getsockname(x, &a, &n), 0);
  IS(sendto(y, "datagram", 8, 0, &a, sizeof a), 8); n = sizeof f; IS(recvfrom(x, b, 8, 0, &f, &n), 8); IS(n, 16); IS(f.ip[3], 1);
  IS(sendto(y, "longer", 6, 0, &a, sizeof a), 6); FAILS(recv(x, b, 3, 0), 10040);
  closesocket(x); closesocket(y);
}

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
  // Nor are the machine's other addresses, and where a cloud has its metadata, on new sockets
  // and on those that have been outside.
  for (int i = 0; i < 2; i++) {
    a = (IN4){2, swap(80), {10, 0, 0, 2}}; if (i) a = (IN4){2, swap(80), {169, 254, 169, 254}};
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
  if (*w == 't') { RUN(outside); } else {
  RUN(streams); RUN(errors); RUN(without_waiting); RUN(events); RUN(overlapped); RUN(accept_ex); RUN(datagrams); RUN(version6); RUN(options); RUN(speed); }
  if (bad) number(bad), text(" FAILED\n"); else text("all passed\n");
  // FIXME: the console host ends without showing what was written just before the last program ended.
  WaitForSingleObject((H)-1, 500);
  ExitProcess(bad);
}
