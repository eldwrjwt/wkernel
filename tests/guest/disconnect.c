// What a port says of the messages that it got, and what becomes of them when it is disconnected.
// The RPC library gives up what belongs to a port once it has received as many messages as were
// counted; each completion that comes after that is one too many. With an argument, or when
// something is not as expected, each step is told of.
typedef void *H;
typedef unsigned int U32;
typedef unsigned long long U64;
typedef unsigned short W;
typedef struct { W len, max; U32 pad; const W *text; } STR;
typedef struct { U32 len, level; unsigned char dynamic, effective; W pad; } QOS;
typedef struct { U32 flags; QOS quality; U64 max, rest[6]; } PORT;
typedef struct { U32 len, pad; H root; STR *name; U32 flags, pad2; void *security, *quality; } OA;
typedef struct { W data, total, kind, view; U64 from[2]; U32 id, pad; U64 size; char text[88]; } MESSAGE;
typedef struct { U32 flags, number; U64 context; } ABOUT;
#define API __declspec(dllimport)
API U32 NtAlpcCreatePort(H *, OA *, PORT *);
API U32 NtAlpcConnectPort(H *, STR *, OA *, PORT *, U32, void *, MESSAGE *, U32 *, void *, void *, void *);
API U32 NtAlpcAcceptConnectPort(H *, H, U32, OA *, PORT *, void *, MESSAGE *, void *, U32);
API U32 NtAlpcSendWaitReceivePort(H, U32, MESSAGE *, void *, MESSAGE *, U64 *, void *, long long *);
API U32 NtAlpcSetInformation(H, U32, void *, U32);
API U32 NtAlpcQueryInformation(H, U32, void *, U32, U32 *);
API U32 NtAlpcDisconnectPort(H, U32);
API U32 NtAlpcCancelMessage(H, U32, void *);
API U32 NtCreateIoCompletion(H *, U32, void *, U32);
API U32 NtRemoveIoCompletion(H, U64 *, U64 *, void *, long long *);
API U32 NtClose(H);
API void RtlInitUnicodeString(STR *, const W *);
API H CreateThread(void *, U64, U32 (*)(void *), void *, U32, U32 *);
API U32 WaitForSingleObject(H, U32);
API void Sleep(U32);
API void ExitProcess(U32);
API H GetStdHandle(U32);
API const W *GetCommandLineW(void);
API int WriteFile(H, const void *, U32, U32 *, void *);

void *memset(void *p, int v, U64 n) { char *c = p; while (n--) *c++ = v; return p; }
void *memcpy(void *p, const void *q, U64 n) { char *c = p; const char *d = q; while (n--) *c++ = *d++; return p; }

static int bad, tell, count;
static char row[400]; static U32 end;
static void text(const char *s) { U32 n = 0, w; while (s[n]) n++; WriteFile(GetStdHandle(-11), s, n, &w, 0); }
// Words of a row, with one space between them.
static void add(const char *s) { for (; *s && end < sizeof row - 1; s++) if (*s != ' ' || (end && row[end - 1] != ' ')) row[end++] = *s; row[end] = 0; }
static void hex(U64 v) { char b[19]; int i = 18; b[i] = 0; do b[--i] = "0123456789abcdef"[v & 15]; while (v >>= 4); add(b + i); }

static void fail(U32 r) { if (r) { add("!"); hex(r); add(" "); } }

static STR name;
static PORT attributes = {0x10000, {12, 2, 1}, 0x100}, client = {0x30000, {12, 2, 1}, 0x100};
static PORT *own = &client;
static H S, P, C, queue[2];
enum { RELEASE = 0x10000, SYNC = 0x20000 };

// The numbers of the last message of the ports, "-" where there is none.
static void numbers(void) {
  H all[3] = {S, P, C};
  for (int i = 0; i < 3; i++) {
    ABOUT a = {0}; U32 n, r = all[i] ? NtAlpcQueryInformation(all[i], 0, &a, sizeof a, &n) : 1;
    char who[3] = {' ', "SPC"[i]}; add(who);
    if (r == 1) add("-"); else if (r) { add("!"); hex(r); } else hex(a.number);
  }
}
// How many completions there are for the server and the client; they are taken.
static void completions(void) {
  for (int i = 0; i < 2; i++) {
    U64 key, value, io[2]; long long now = 0; int n = 0;
    while (NtRemoveIoCompletion(queue[i], &key, &value, io, &now) == 0) n++;
    add(i ? " c" : " s"); hex(n);
  }
}
static MESSAGE in;
// Receives all that there is: the kind of each message, and how it ended.
static void receive(const char *who, H h) {
  add(" "); add(who); add(":");
  for (int i = 0; i < 12; i++) {
    U64 n = sizeof in; long long now = 0; U32 r = NtAlpcSendWaitReceivePort(h, 0, 0, 0, &in, &n, 0, &now);
    if (r) { add("/"); hex(r); return; }
    add(i ? "," : ""); hex(in.kind);
  }
}
// One message. Where completions tell of them, nobody waits in a receive.
static void once(H h) {
  U32 r = 1;
  for (int i = 0; i < 500; i++) {
    U64 n = sizeof in; long long now = 0;
    r = NtAlpcSendWaitReceivePort(h, 0, 0, 0, &in, &n, 0, &now);
    if (!r) return;
    Sleep(10);
  }
  fail(r);
}
static void send(H h, U32 flags) { MESSAGE m = {8, 48}; fail(NtAlpcSendWaitReceivePort(h, flags, &m, 0, 0, 0, 0, 0)); }
// A request that can be canceled, as its sender is told its number.
static struct { U32 allocated, valid; struct { U64 port, message; U32 number, id, callback, pad; } context; } about;
static void ask(H h) {
  MESSAGE m = {8, 48};
  about.allocated = about.valid = 1 << 29; about.context.number = about.context.id = 0;
  fail(NtAlpcSendWaitReceivePort(h, 0, &m, &about, 0, 0, 0, 0));
}
static void cancel(H h) { fail(NtAlpcCancelMessage(h, 0, &about.context)); }
static void reply(H h) { MESSAGE m = {8, 48}; m.id = in.id; fail(NtAlpcSendWaitReceivePort(h, RELEASE, &m, 0, 0, 0, 0, 0)); }

static const char *title;
// What Windows 11 (26100) says at each step: what was done, and the row.
static const char *wants[] = {
  "a port: S0 P- C- s0 c0",
  "request: S1 P- C0 s1 c0",
  "client listens: S1 P- C0 s0 c0",
  "request read: S1 P- C0 s0 c0",
  "accepted: S1 P0 C1 s0 c1",
  "answer read: S1 P0 C1 s0 c0",
  "client asks: S1 P1 C1 s1 c0",
  "read: S1 P1 C1 s0 c0",
  "replied: S1 P1 C2 s0 c1",
  "reply read: S1 P1 C2 s0 c0",
  "client tells: S1 P2 C2 s1 c0",
  "read: S1 P2 C2 s0 c0",
  "server tells: S1 P2 C3 s0 c1",
  "read: S1 P2 C3 s0 c0",
  "server asks: S1 P2 C4 s0 c1",
  "read: S1 P2 C4 s0 c0",
  "replied: S1 P3 C4 s1 c0",
  "reply read: S1 P3 C4 s0 c0",
  "request read: S1 P- C- s1 c0",
  "connected: S1 P0 C1 s0 c0",
  "client listens: S1 P0 C1 s0 c0",
  "request read: S1 P1 C1 s1 c0",
  "replied: S1 P1 C2 s0 c0",
  "sent: S1 P0 C4",
  "disconnected: S1 P0 C4 s0 c3",
  "read: C:3,3,3/c0000001 S:/c0000001 P:/102 S1 P0 C4 s0 c0",
  "server tells: !c0000037 S1 P0 C4 s0 c0",
  "server too: S1 P0 C4 s0 c0",
  "read: C:/c0000001 S:/c0000001 S1 P0 C4 s0 c0",
  "sent: s0 c3",
  "disconnected: S1 P0 C4 s0 c0",
  "read: C:3,3,3/c0000001 S1 P0 C4 s0 c0",
  "disconnected: S1 P3 C1 s3 c0",
  "read: S:3,3,3/c0000001 P:/102 C:/c0000001 S1 P3 C1 s0 c0",
  "client too: S1 P3 C1 s0 c0",
  "read: S:/c0000001 C:/c0000001 S1 P3 C1 s0 c0",
  "sent: s3 c0",
  "disconnected: S1 P3 C1 s0 c0",
  "read: S:3,3,3/c0000001 S1 P3 C1 s0 c0",
  "disconnected: S1 P2 C1 s2 c0",
  "read: S:2001/c0000001 C:/c0000001 S1 P2 C1 s0 c0",
  "disconnected: S1 P3 C1 s3 c0",
  "read: S:3,3,3/c0000001 P:/102 C:/c0000001 S1 P3 C1 s0 c0",
  "client tells: !c0000037 S1 P3 C1 s0 c0",
  "port of the client too: S1 P3 C1 s0 c0",
  "read: S:/c0000001 C:/c0000001 S1 P3 C1 s0 c0",
  "disconnected: S1 P- C0 s1 c0",
  "read: S:200a/c0000001 C:/c0000001 S1 P- C0 s0 c0",
  "disconnected: S1 P3 C1 s3 c0",
  "read: S:3,3,3/c0000001 S1 P3 C1 s0 c0",
  "client too: S1 P3 C1 s0 c0",
  "read: S:/c0000001 C:/c0000001 S1 P3 C1 s0 c0",
  "closed: S1 P2 C- s2 c1",
  "read: S:c,5/c0000001 S1 P2 C- s0 c0",
  "server too: S1 P- C- s0 c0",
  "read: S:/c0000001 S1 P- C- s0 c0",
  "closed: S1 P- C3 s1 c2",
  "read: S:/c0000001 C:c,5/c0000001 S1 P- C3 s0 c0",
  "disconnected: S1 P1 C1 s1 c0",
  "read: S:c/c0000001 S1 P1 C1 s0 c0",
  "closed: S1 P2 C- s1 c0",
  "read: S:5/c0000001 S1 P2 C- s0 c0",
  "disconnected: S1 P0 C2 s0 c1",
  "closed: S1 P- C3 s0 c1",
  "read: C:c,5/c0000001 S1 P- C3 s0 c0",
  "replied: S1 P1 C2 s1 c1",
  "read: C:2/c0000001 S1 P1 C2 s0 c0",
  "then: server's port cut, unread, waits S:2001/c0000001 S1 P1 C1 s1 c0",
  "client closed: !c0000701 S:/c0000001 S1 P1 C- s0 c0",
  "then: server's port cut, read, waits S:/c0000001 S1 P1 C1 s1 c0",
  "client closed: !c0000701 S:/c0000001 S1 P1 C- s0 c0",
  "then: listening port cut, unread, waits S:2001/c0000001 S1 P1 C1 s1 c0",
  "client closed: !c0000701 S:/c0000001 S1 P1 C- s0 c0",
  "then: listening port cut, read, waits S:/c0000001 S1 P1 C1 s1 c0",
  "client closed: !c0000701 S:/c0000001 S1 P1 C- s0 c0",
  "then: client cut, unread, !c0000701 S:c/c0000001 S1 P1 C1 s1 c0",
  "client closed: S:5/c0000001 S1 P2 C- s1 c0",
  "then: client cut, read, !c0000701 S:/c0000001 S1 P1 C1 s1 c0",
  "replied: !c0000703 S1 P1 C1 s0 c0",
  "client closed: S:5/c0000001 S1 P2 C- s1 c0",
  "then: server's port closed, unread, !c0000701 S:/c0000001 S1 P- C2 s1 c1",
  "client closed: S:/c0000001 S1 P- C- s0 c0",
  "then: server's port closed, read, !c0000701 S:/c0000001 S1 P- C2 s1 c1",
  "client closed: S:/c0000001 S1 P- C- s0 c0",
  "then: listening port closed, unread, !c0000701 S- P1 C1 s1 c0",
  "client closed: S- P1 C- s0 c0",
  "then: listening port closed, read, !c0000701 S- P1 C1 s1 c0",
  "client closed: S- P1 C- s0 c0",
  "then: client closed, unread, !c0000701 S:c,5/c0000001 S1 P2 C- s2 c0",
  "client closed: S:/c0000001 S1 P2 C- s0 c0",
  "then: client closed, read, !c0000701 S:5/c0000001 S1 P2 C- s2 c0",
  "client closed: S:/c0000001 S1 P2 C- s0 c0",
  "read: S:/c0000001 S1 P0 C- s0 c0",
  "read: S:/c0000001 S1 P- C- s0 c1",
  "read: S:/c0000001 S1 P0 C- s0 c0",
  "read: S:/c0000001 S1 P0 C- s0 c0",
  "server's port cut: S1 P1 C2 s1 c1",
  "read: C:2/c0000001 S1 P1 C2 s0 c0",
  "client cut: S1 P1 C2 s1 c1",
  "read: S:c/c0000001 S1 P1 C2 s0 c0",
  "server's port cut: S1 P0 C1 s1 c1",
  "read: C:c/c0000001 S1 P0 C1 s0 c0",
  "client cut: S1 P1 C2 s1 c1",
  "replied: !c0000703 S1 P1 C2 s0 c0",
  "read: C:c/c0000001 S1 P1 C2 s0 c0",
  "client closed: S1 P2 C- s2 c1",
  "replied: !c0000703 S1 P2 C- s0 c0",
  "read: S:5/c0000001 S1 P2 C- s0 c0",
  "server's port cut: S1 P1 C2 s1 c1",
  "replied: !c0000703 S1 P1 C2 s0 c0",
  "read: S:c/c0000001 S1 P1 C2 s0 c0",
  "client cut: S1 P2 C3 s0 c2",
  "read: C:c,c/c0000001 S:c/c0000001 S1 P2 C3 s0 c0",
  "client closed: S1 P3 C- s1 c2",
  "read: S:c,5/c0000001 S1 P3 C- s0 c0",
  "server's port closed: S1 P- C4 s0 c3",
  "read: C:5,c,c/c0000001 S:/c0000001 S1 P- C4 s0 c0",
  "listening port closed: S- P2 C3 s0 c2",
  "read: C:c,c/c0000001 S- P2 C3 s0 c0",
  "listening port closed: S- P- C1 s0 c1",
  "read: C:c/c0000001 S- P- C1 s0 c0",
  "listening port closed: S- P- C1 s0 c1",
  "read: C:c/c0000001 S- P- C1 s0 c0",
  "refused: S1 P- C1 s0 c1",
  "read: C:/c0000041 S1 P- C1 s0 c0",
  "asked: S1 P1 C1 s1 c0",
  "canceled: S1 P1 C1 s0 c0",
  "read: S:c/c0000001 C:/c0000001 S1 P1 C1 s0 c0",
  "asked: S1 P1 C1 s1 c0",
  "canceled: !4000002e S1 P1 C1 s0 c0",
  "replied: !c0000703 S1 P1 C1 s0 c0",
  "read: S:/c0000001 C:/c0000001 S1 P1 C1 s0 c0",
  "given up: !102 S1 P1 C1 s1 c0",
  "read: S:c/c0000001 C:/c0000001 S1 P1 C1 s0 c0",
  "read: P:/102 S:3/c0000001 S1 P1 C1 s1 c0",
  "sent: S1 P0 C2 s0 c1",
  "read: C:3/c0000001 S1 P0 C2 s0 c0",
  "closed: S1 P- C- s1 c1",
  "accepted: !c0000703 S1 P- C- s0 c0",
  "read: S:/c0000001 S1 P- C- s0 c0",
  "closed: S1 P- C- s1 c1",
  "read: S:c/c0000001 S1 P- C- s0 c0",
  "server tells: !c0000707 S1 P0 C1 s0 c0",
  "closed: S1 P- C1 s0 c0",
  "read: C:/c0000001 S1 P- C1 s0 c0",
  "server tells: !c0000707 S1 P0 C1 s0 c0",
  "closed: S1 P- C1 s0 c0",
  "read: C:/c0000001 S1 P- C1 s0 c0",
  "read: cut client S:c/102 P:/102 C:3/102 S1 P1 C2 s0 c0",
  "read: cut server's port S:3/102 P:/102 C:c/102 S1 P1 C2 s0 c0",
  "read: cut listening port S:3/102 P:/102 C:3/102 S1 P1 C2 s0 c0",
  "read: closed client S:c,5/102 P:/102 S1 P2 C- s0 c0",
  "read: closed server's port S:/102 C:c,5/102 S1 P- C3 s0 c0",
  "read: closed listening port S:3/102 P:/102 C:3/102 S1 P1 C2 s0 c0",
  ": client cut waits 102 S1 P0 C1 s0 c0",
  ": client closed ends c0000700 S1 P1 C- s0 c0",
  ": server's port cut waits 102 S1 P0 C1 s0 c0",
  ": server's port closed ends c0000700 S1 P- C2 s0 c0",
  ": listening port cut waits 102 S1 P0 C1 s0 c0",
  ": listening port closed ends c0000700 S- P0 C1 s0 c0",
};
static void step(const char *what) {
  char all[500]; U32 n = 0; const char *want = count < (int)(sizeof wants / sizeof *wants) ? wants[count] : "nothing";
  for (const char *c = what; *c; c++) all[n++] = *c;
  all[n++] = ':'; all[n++] = ' ';
  while (end && row[end - 1] == ' ') end--;
  for (U32 k = 0; k < end; k++) all[n++] = row[k];
  all[n] = 0; end = 0; row[0] = 0; count++;
  int k = 0; while (want[k] && want[k] == all[k]) k++;
  int differs = want[k] != all[k]; bad += differs;
  if (tell || differs) { text(title); text(", "); text(all); if (differs) { text("   expected "); text(want); } text("\r\n"); }
}
#define STEP(what) (numbers(), completions(), step(what))

static int plain;
static void listen(const char *t) {
  OA oa = {sizeof oa, 0, 0, &name}; U64 info[2] = {1}; U32 r;
  title = t; P = C = 0;
  for (int i = 0; i < 2; i++) NtCreateIoCompletion(&queue[i], 0x1F0003, 0, 1);
  if ((r = NtAlpcCreatePort(&S, &oa, &attributes))) { text("no port: "); hex(r); text(row); text("\r\n"); ExitProcess(99); }
  info[1] = (U64)queue[0]; if (!plain) NtAlpcSetInformation(S, 2, info, 16);
}
static void hear(void) { U64 info[2] = {2, (U64)queue[1]}; if (!plain) NtAlpcSetInformation(C, 2, info, 16); }
static U32 connect(void) { return NtAlpcConnectPort(&C, &name, 0, own, 0, 0, 0, 0, 0, 0, 0); }
static U32 decide(U32 yes) { MESSAGE m = {0, 40}; m.id = in.id; return NtAlpcAcceptConnectPort(&P, S, 0, 0, &attributes, (void *)7, &m, 0, yes); }
static U32 accept(void) { return decide(1); }
static U32 refuse(void) { return decide(0); }
// A server and a client that are connected, with nothing left to read.
static void pair(const char *t) { listen(t); connect(); hear(); once(S); accept(); once(C); completions(); end = 0; row[0] = 0; }
static void leave(void) { if (C) NtClose(C); if (P) NtClose(P); if (S) NtClose(S); NtClose(queue[0]); NtClose(queue[1]); }
static void cut(H h) { fail(NtAlpcDisconnectPort(h, 0)); }

static U32 sync_connect(void *u) {
  MESSAGE m = {0, 40}; U32 n = sizeof m; H h;
  U32 r = NtAlpcConnectPort(&h, &name, 0, &client, SYNC, 0, &m, &n, 0, 0, 0);
  if (r) fail(r); else C = h;
  return r;
}
static U32 sync_request(void *u) {
  MESSAGE m = {8, 48}, a; U64 n = sizeof a;
  U32 r = NtAlpcSendWaitReceivePort(C, SYNC, &m, 0, &a, &n, 0, 0);
  fail(r);
  return r;
}

static U32 short_request(void) {
  MESSAGE m = {8, 48}, a; U64 n = sizeof a; long long soon = -1000000;
  return NtAlpcSendWaitReceivePort(C, SYNC, &m, 0, &a, &n, 0, &soon);
}

static H blocked; static U32 result;
static U32 sit(void *u) { static MESSAGE m; U64 n = sizeof m; long long soon = -20000000; return result = NtAlpcSendWaitReceivePort(blocked, 0, 0, 0, &m, &n, 0, &soon); }

void start(void) {
  H t; const W *line = GetCommandLineW(); while (*line) if (*line++ == ' ' && *line > ' ') tell = 1;
  RtlInitUnicodeString(&name, L"\\RPC Control\\disconnect test");

  listen("connected without waiting");
  STEP("a port");
  connect(); STEP("request"); hear(); STEP("client listens");
  once(S); STEP("request read"); accept(); STEP("accepted");
  once(C); STEP("answer read");
  send(C, 0); STEP("client asks"); once(S); STEP("read"); reply(S); STEP("replied"); once(C); STEP("reply read");
  send(C, RELEASE); STEP("client tells"); once(S); STEP("read");
  send(P, RELEASE); STEP("server tells"); once(C); STEP("read");
  send(P, 0); STEP("server asks"); once(C); STEP("read"); reply(C); STEP("replied"); once(S); STEP("reply read");
  leave();

  listen("connected with waiting");
  t = CreateThread(0, 0, sync_connect, 0, 0, 0); once(S); STEP("request read"); accept(); WaitForSingleObject(t, 5000); STEP("connected");
  hear(); STEP("client listens");
  t = CreateThread(0, 0, sync_request, 0, 0, 0); once(S); STEP("request read"); reply(S); WaitForSingleObject(t, 5000); STEP("replied");
  leave();

  pair("client with three unread");
  for (int i = 0; i < 3; i++) send(P, RELEASE);
  numbers(); step("sent"); cut(C); STEP("disconnected");
  receive("C", C); receive("S", S); receive("P", P); STEP("read"); send(P, RELEASE); STEP("server tells");
  cut(P); STEP("server too"); receive("C", C); receive("S", S); STEP("read"); leave();

  pair("client with three that were told of");
  for (int i = 0; i < 3; i++) send(P, RELEASE);
  completions(); step("sent"); cut(C); STEP("disconnected"); receive("C", C); STEP("read"); leave();

  pair("server's port with three unread");
  for (int i = 0; i < 3; i++) send(C, RELEASE);
  cut(P); STEP("disconnected"); receive("S", S); receive("P", P); receive("C", C); STEP("read");
  cut(C); STEP("client too"); receive("S", S); receive("C", C); STEP("read"); leave();

  pair("server's port with three that were told of");
  for (int i = 0; i < 3; i++) send(C, RELEASE);
  completions(); step("sent"); cut(P); STEP("disconnected"); receive("S", S); STEP("read"); leave();

  pair("server's port with an open request");
  send(C, 0); once(S); send(C, 0); cut(P); STEP("disconnected"); receive("S", S); receive("C", C); STEP("read"); leave();

  pair("listening port with three unread");
  for (int i = 0; i < 3; i++) send(C, RELEASE);
  cut(S); STEP("disconnected"); receive("S", S); receive("P", P); receive("C", C); STEP("read");
  send(C, RELEASE); STEP("client tells"); cut(P); STEP("port of the client too"); receive("S", S); receive("C", C); STEP("read"); leave();

  listen("listening port with a request to connect");
  connect(); hear(); cut(S); STEP("disconnected"); receive("S", S); receive("C", C); STEP("read"); leave();

  pair("as a server ends");
  for (int i = 0; i < 3; i++) send(C, RELEASE);
  cut(P); cut(S); STEP("disconnected"); receive("S", S); STEP("read"); cut(C); STEP("client too"); receive("S", S); receive("C", C); STEP("read"); leave();

  pair("closed by the client");
  send(C, RELEASE); send(P, RELEASE); NtClose(C); C = 0; STEP("closed"); receive("S", S); STEP("read");
  NtClose(P); P = 0; STEP("server too"); receive("S", S); STEP("read"); leave();

  pair("closed by the server");
  send(C, RELEASE); send(P, RELEASE); NtClose(P); P = 0; STEP("closed"); receive("S", S); receive("C", C); STEP("read"); leave();

  pair("client that left");
  send(C, RELEASE); cut(C); STEP("disconnected"); receive("S", S); STEP("read"); NtClose(C); C = 0; STEP("closed"); receive("S", S); STEP("read"); leave();

  pair("server's port that is closed after all");
  send(P, RELEASE); cut(P); STEP("disconnected"); NtClose(P); P = 0; STEP("closed"); receive("C", C); STEP("read"); leave();

  pair("late reply");
  send(C, 0); once(S); cut(P); reply(S); STEP("replied"); receive("C", C); STEP("read"); leave();

  for (int i = 0; i < 12; i++) {
    static const char *how[] = {"server's port cut, ", "listening port cut, ", "client cut, ", "server's port closed, ", "listening port closed, ", "client closed, "};
    pair("somebody waits for the reply"); add(how[i / 2]); add(i & 1 ? "read, " : "unread, ");
    t = CreateThread(0, 0, sync_request, 0, 0, 0);
    if (i & 1) once(S); else Sleep(300);
    H *h = i / 2 % 3 == 0 ? &P : i / 2 % 3 == 1 ? &S : &C;
    if (i < 6) cut(*h); else { NtClose(*h); *h = 0; }
    add(WaitForSingleObject(t, 1000) ? "waits " : "");
    if (S) receive("S", S); STEP("then");
    if (i == 5) { reply(S); STEP("replied"); }
    if (C) NtClose(C); C = 0; add(WaitForSingleObject(t, 1000) ? "waits " : ""); if (S) receive("S", S); STEP("client closed"); leave();
  }

  pair("client closes after the server's port was cut"); cut(P); NtClose(C); C = 0; receive("S", S); STEP("read"); leave();
  pair("client closes after the server's port was closed"); NtClose(P); NtClose(C); P = C = 0; receive("S", S); STEP("read"); leave();
  pair("client closes after the listening port was cut"); cut(S); NtClose(C); C = 0; receive("S", S); STEP("read"); leave();
  pair("client closes after both were cut"); cut(P); cut(S); NtClose(C); C = 0; receive("S", S); STEP("read"); leave();

  pair("unread answer");
  send(C, 0); once(S); reply(S); cut(P); STEP("server's port cut"); receive("C", C); STEP("read"); leave();
  pair("unread answer of the client");
  send(P, 0); once(C); reply(C); cut(C); STEP("client cut"); receive("S", S); STEP("read"); leave();
  listen("unread answer to a connection");
  connect(); hear(); once(S); accept(); cut(P); STEP("server's port cut"); receive("C", C); STEP("read"); leave();
  pair("answer to a client that was cut");
  send(C, 0); once(S); cut(C); STEP("client cut"); reply(S); STEP("replied"); receive("C", C); STEP("read"); leave();
  pair("answer to a client that is gone");
  send(C, 0); once(S); NtClose(C); C = 0; STEP("client closed"); reply(S); STEP("replied"); receive("S", S); STEP("read"); leave();
  pair("answer to a port that was cut");
  send(P, 0); once(C); cut(P); STEP("server's port cut"); reply(C); STEP("replied"); receive("S", S); STEP("read"); leave();
  for (int i = 0; i < 4; i++) {
    static const char *how[] = {"client cut", "client closed", "server's port closed", "listening port closed"};
    pair("one of two requests is read"); send(C, 0); once(S); send(C, 0); completions(); end = 0;
    H *h = i < 2 ? &C : i < 3 ? &P : &S; if (i) { NtClose(*h); *h = 0; } else cut(*h);
    STEP(how[i]); if (C) receive("C", C); if (S) receive("S", S); STEP("read"); leave();
  }
  listen("request to connect");
  connect(); hear(); completions(); end = 0; NtClose(S); S = 0; STEP("listening port closed"); receive("C", C); STEP("read"); leave();
  listen("request to connect that is read");
  connect(); hear(); once(S); completions(); end = 0; NtClose(S); S = 0; STEP("listening port closed"); receive("C", C); STEP("read"); leave();
  listen("request to connect that is refused");
  connect(); hear(); once(S); completions(); end = 0; fail(refuse()); STEP("refused"); receive("C", C); STEP("read"); leave();
  pair("canceled before it is read");
  ask(C); STEP("asked"); cancel(C); STEP("canceled"); receive("S", S); receive("C", C); STEP("read"); leave();
  pair("canceled after it is read");
  ask(C); once(S); STEP("asked"); cancel(C); STEP("canceled"); reply(S); STEP("replied"); receive("S", S); receive("C", C); STEP("read"); leave();
  pair("given up before it is read");
  fail(short_request()); STEP("given up"); receive("S", S); receive("C", C); STEP("read"); leave();
  pair("read through the server's port");
  send(C, RELEASE); receive("P", P); receive("S", S); STEP("read"); leave();
  pair("server tells after the listening port was cut");
  cut(S); send(P, RELEASE); STEP("sent"); receive("C", C); STEP("read"); leave();
  listen("client that is gone before it is accepted");
  connect(); hear(); once(S); NtClose(C); C = 0; STEP("closed"); fail(accept()); STEP("accepted"); receive("S", S); STEP("read"); leave();
  listen("client that is gone before it is read");
  connect(); hear(); NtClose(C); C = 0; STEP("closed"); receive("S", S); STEP("read"); leave();
  static PORT quiet = {0x10000, {12, 2, 1}, 0x100};
  for (int i = 0; i < 2; i++) {
    own = i ? 0 : &quiet;
    pair(i ? "client without attributes" : "client that takes no requests");
    send(P, RELEASE); STEP("server tells"); NtClose(P); P = 0; STEP("closed"); receive("C", C); STEP("read"); leave();
  }
  own = &client;

  plain = 1;
  for (int i = 0; i < 6; i++) {
    static const char *all[] = {"client", "server's port", "listening port"};
    pair("no completions"); send(C, RELEASE); send(P, RELEASE);
    H *h = i % 3 == 0 ? &C : i % 3 == 1 ? &P : &S; if (i < 3) cut(*h); else if (*h != S) { NtClose(*h); *h = 0; }
    add(i < 3 ? "cut " : "closed "); add(all[i % 3]);
    if (S) receive("S", S); if (P) receive("P", P); if (C) receive("C", C); STEP("read"); leave();
  }

  for (int i = 0; i < 6; i++) {
    static const char *how[] = {"client cut", "client closed", "server's port cut", "server's port closed", "listening port cut", "listening port closed"};
    pair("somebody waits for messages"); add(how[i]); H *h = i < 2 ? &C : i < 4 ? &P : &S; blocked = *h;
    t = CreateThread(0, 0, sit, 0, 0, 0); Sleep(300);
    if (i & 1) { NtClose(*h); *h = 0; } else cut(*h);
    add(WaitForSingleObject(t, 300) ? " waits " : " ends "); WaitForSingleObject(t, 5000); hex(result); STEP(""); leave();
  }

  text(bad ? "FAILED\r\n" : "all passed\r\n");
  ExitProcess(bad);
}
