// Who may open devices and named pipes, and what the handle to a pipe is good for then. Every answer
// here is what Windows 11 gave to the same.
typedef void *H;
typedef unsigned int U32;
typedef unsigned short W;
typedef unsigned char U8;
typedef unsigned long long U64;
typedef int NT;
typedef struct { W len, max; const W *s; } USTR;
typedef struct { U64 a, b; } IOSB;
typedef struct { void *sid; U64 attributes; } WHO;
typedef struct { U32 n, pad; WHO who[1]; } GROUPS;
typedef struct { U32 len, level; char tracking, effective; } QOS;
typedef struct { unsigned char revision, zero; W control; void *owner, *group, *sacl, *dacl; } SD;
typedef struct { U64 len; H root; USTR *name; U64 flags; SD *sd; QOS *qos; } OA;
typedef struct { char pad[0x20]; H in, out; } PARAMS;
typedef struct { char pad[0x20]; PARAMS *params; } PEB;
#define API __declspec(dllimport)
API NT NtWriteFile(H, H, void *, void *, IOSB *, const void *, U32, void *, void *);
API NT NtReadFile(H, H, void *, void *, IOSB *, void *, U32, void *, void *);
API NT NtCreateFile(H *, U32, OA *, IOSB *, U64 *, U32, U32, U32, U32, void *, U32);
API NT NtFlushBuffersFile(H, IOSB *);
API NT NtQueryInformationFile(H, IOSB *, void *, U32, U32);
API NT NtSetInformationFile(H, IOSB *, void *, U32, U32);
API NT NtCreateNamedPipeFile(H *, U32, OA *, IOSB *, U32, U32, U32, U32, U32, U32, U32, U32, U32, long long *);
API NT NtFsControlFile(H, H, void *, void *, IOSB *, U32, void *, U32, void *, U32);
API NT NtQuerySecurityObject(H, U32, void *, U32, U32 *);
API NT NtSetSecurityObject(H, U32, SD *);
API NT NtQueryObject(H, U32, void *, U32, U32 *);
API NT NtFilterToken(H, U32, void *, void *, void *, H *);
API NT NtDuplicateToken(H, U32, OA *, U32, U32, H *);
API NT NtSetInformationToken(H, U32, void *, U32);
API NT NtOpenProcessToken(H, U32, H *);
API NT NtAdjustPrivilegesToken(H, U8, void *, U32, void *, void *);
API NT NtSetInformationThread(H, U32, void *, U32);
API NT NtTerminateProcess(H, NT);
API NT NtClose(H);
API PEB *RtlGetCurrentPeb(void);
API int _snprintf(char *, U64, const char *, ...);

enum { DENIED = 0xC0000022, MISSING = 0xC0000034, PRIVILEGE = 0xC0000061, LEVEL = 0xC00000A5, BUSY = 0xC00000AC };
static H out; static int bad; static IOSB io;
static void say(const char *f, U64 a, U64 b, U64 c) {
  char s[200]; int n = _snprintf(s, sizeof s, f, a, b, c);
  NtWriteFile(out, 0, 0, 0, &io, s, n, 0, 0);
}
static void check(int line, U64 got, U64 want) { if (got != want) { bad++; say("line %llu: %llx, not %llx\n", line, got, want); } }
#define IS(a, b) check(__LINE__, (U32)(a), (U32)(b))

static U32 admins[] = {0x201, 0x05000000, 32, 544}, everyone[] = {0x101, 0x01000000, 0}, nobody[] = {0x101, 0, 0};
static U32 medium[] = {0x101, 0x10000000, 0x2000}, low[] = {0x101, 0x10000000, 0x1000};
static OA *at(const W *name) {
  static USTR n[2]; static OA a[2]; static int i; W k = 0; i ^= 1; while (name[k]) k++;
  n[i] = (USTR){2 * k, 2 * k, name}; a[i] = (OA){48, 0, &n[i], 0x40, 0, 0}; return &a[i];
}
#define ALL 0x1F01FF
#define MOST 0x2000000
#define PIPE(s) L"\\Device\\NamedPipe\\ends" s
static NT act(H token) { return NtSetInformationThread((H)-2, 5, &token, 8); }
static U32 rights(NT e, H h) { U32 b[14]; if (e) return e; e = NtQueryObject(h, 0, b, 56, 0); NtClose(h); return e ? e : b[1]; }
static U32 open(const W *name, U32 want) { H h = 0; NT e = NtCreateFile(&h, want, at(name), &io, 0, 0, 7, 1, 0, 0, 0); return rights(e, h); }
// In the list everybody has `to` and administrators all.
static SD *given(U32 to) {
  static U32 list[] = {2 | 52 << 16, 2, 20 << 16, 0, 0x101, 0x01000000, 0, 24 << 16, ALL, 0x201, 0x05000000, 32, 544}; static SD sd = {1, 0, 0x1004, admins, admins, 0, list};
  list[3] = to; return &sd;
}
static NT make(H *h, const W *name, U32 want, SD *sd, U32 how, U32 share) {
  OA *a = at(name); long long wait = -500000; a->sd = sd; *h = 0;
  return NtCreateNamedPipeFile(h, want, a, &io, share, how, 0x20, 0, 0, 0, 10, 4096, 4096, &wait);
}
enum { PLAIN, LESS, TOLD, CONFINED }; static H who[4];
#define AS(t) IS(act(t), 0)

static H as(H own, GROUPS *only, void *level, int kind) {
  static GROUPS deny = {1, 0, {{admins, 0}}}; WHO label = {level, 0x20}; static U32 through[] = {1, 23, 0, 4};
  QOS q = {12, kind, 0, 0}; OA a = {48, 0, 0, 0, 0, &q}; H t, s;
  IS(NtFilterToken(own, 1, &deny, 0, only, &t), 0); IS(NtSetInformationToken(t, 25, &label, 16), 0);
  if (only) IS(NtAdjustPrivilegesToken(t, 0, through, 0, 0, 0), 0);
  IS(NtDuplicateToken(t, 0xF01FF, &a, 0, 2, &s), 0); NtClose(t); return s;
}

static void devices(void) {
  static const struct { const W *name; U32 want, gets[4]; } t[] = {
    {L"\\Device\\Null", 0x100080, {0x100080, 0x100080, DENIED, DENIED}}, {L"\\Device\\Null", MOST, {ALL, ALL, DENIED, DENIED}}, {L"\\Device\\Null", 0, {DENIED, DENIED, DENIED, DENIED}},
    {L"\\Device\\KsecDD", 0xC0100000, {0x12019F, 0x12019F, DENIED, DENIED}}, {L"\\Device\\KsecDD", 0x100001, {0x100001, 0x100001, DENIED, DENIED}},
    {L"\\Device\\Nsi", 0xC0100000, {0x12019F, DENIED, DENIED, DENIED}}, {L"\\Device\\Nsi", MOST, {ALL, 0x1200A9, DENIED, DENIED}}, {L"\\Device\\Nsi", 0x100001, {0x100001, 0x100001, DENIED, DENIED}},
    {L"\\??\\C:", 0xC0100000, {0x12019F, DENIED, DENIED, DENIED}},
    // What is in these decides for itself, but one has to get there.
    {L"\\Device\\DeviceApi\\CMApi", 0xC0100000, {0x12019F, 0x12019F, 0x12019F, DENIED}}, {L"\\Device\\DeviceApi\\CMApi", 0, {DENIED, DENIED, DENIED, DENIED}},
    {L"\\Device\\NamedPipe", 0x100080, {0x100080, 0x100080, DENIED, DENIED}}, {PIPE(L"-none"), 0x100080, {MISSING, MISSING, MISSING, DENIED}}};
  for (int i = 0; i < sizeof t / sizeof *t; i++) for (int k = 0; k < 4; k++) {
    AS(who[k]); U32 got = open(t[i].name, t[i].want); AS(0);
    if (got != t[i].gets[k]) { bad++; say("device %llu as %llu: %llx\n", i, k, got); }
  }
}
static U32 due(U32 to, U32 want, int k) {
  U32 may = k == LESS ? to & 0x1200A9 : to;
  if (want == 0) return DENIED;
  if (k >= TOLD) return k == TOLD ? LEVEL : DENIED;
  if (want == 0x1000000) return k == LESS ? DENIED : PRIVILEGE;
  if (want == MOST) return may;
  U32 all = want == 0x80000000 ? 0x120089 : want == 0x40000000 ? 0x120116 : want;
  // To make another instance is not for clients, and no matter if they ask for it as well.
  return all == 4 || all & ~may & ~4 ? DENIED : all;
}
static void clients(void) {
  static const U32 to[] = {0x120089, 0x120116, ALL, 0x100001, 0x12019B, 0x100000}, want[] = {1, 2, 4, 8, 0x10, 0x20, 0x80, 0x100, 0x10000, 0x20000, 0x40000, 0x80000, 0x100000, 0x1000000, MOST, 0x80000000, 0x40000000, 0};
  H h, s;
  for (int i = 0; i < sizeof to / 4; i++) {
    IS(make(&h, PIPE(L""), 0xC0140000, given(to[i]), 2, 3), 0);
    for (int k = 0; k < 4; k++) {
      for (int j = 0; j < sizeof want / 4; j++) {
        // Somebody listens again.
        NtFsControlFile(h, 0, 0, 0, &io, 0x110004, 0, 0, 0, 0); H l; IS(make(&l, PIPE(L""), 0xC0100000, 0, 1, 3), 0);
        AS(who[k]); U32 got = open(PIPE(L""), want[j]); AS(0); NtClose(l);
        if (got != due(to[i], want[j], k)) { bad++; say("pipe %llu, %llx as %llu: ", i, want[j], k); say("%llx\n", got, 0, 0); }
      }
      AS(who[k]); NT e = make(&s, PIPE(L""), 0x100001, 0, 3, 3); AS(0);
      IS(rights(e, s), k == TOLD ? LEVEL : k == PLAIN && to[i] == ALL ? 0x100005 : DENIED);
    }
    NtClose(h);
  }
}
static void rules(void) {
  H h, s, c; char b[512]; U32 n; 
  // All instances have one descriptor, from who was first; rights count before it matters who is free.
  IS(make(&h, PIPE(L"-one"), 0xC0160000, given(ALL), 2, 3), 0); IS(make(&s, PIPE(L"-one"), 0xC0160000, given(0x120089), 3, 3), 0);
  IS(NtSetSecurityObject(s, 4, given(0x120089)), 0); IS(NtQuerySecurityObject(h, 4, b, 512, &n), 0); IS(*(U32 *)(b + 20 + 8 + 4), 0x120089);
  AS(who[PLAIN]); IS(open(PIPE(L"-one"), 0xC0100000), DENIED); AS(0); NtClose(s);
  IS(NtCreateFile(&c, 0x80100000, at(PIPE(L"-one")), &io, 0, 0, 7, 1, 0, 0, 0), 0);
  AS(who[PLAIN]); IS(open(PIPE(L"-one"), 0x40100000), DENIED); IS(open(PIPE(L"-one"), 0x80100000), BUSY); AS(0); NtClose(c); NtClose(h);
  // One that only sends has clients who only read.
  IS(make(&h, PIPE(L"-out"), 0xC0100000, given(0x120089), 2, 1), 0); IS(open(PIPE(L"-out"), MOST), DENIED); IS(open(PIPE(L"-out"), 0x80100000), 0x120089); NtClose(h);
  // The other end of one without a name.
  H root; static USTR empty; long long wait = -500000; IS(NtCreateFile(&root, 0x100080, at(L"\\Device\\NamedPipe\\"), &io, 0, 0, 3, 1, 0x20, 0, 0), 0);
  for (int k = 0; k < 4; k++) {
    OA a = {48, root, &empty, 0x40, given(0x120089)}, o = {48, 0, &empty, 0x40}; static const U32 reads[] = {0x120089, 0x120089, LEVEL, DENIED}, writes[] = {DENIED, DENIED, LEVEL, DENIED};
    IS(NtCreateNamedPipeFile(&h, 0xC0100000, &a, &io, 3, 2, 0x20, 0, 0, 0, 1, 4096, 4096, &wait), 0); o.root = h; c = 0;
    AS(who[k]); NT e = NtCreateFile(&c, 0x40100080, &o, &io, 0, 0, 3, 1, 0x60, 0, 0); AS(0); IS(rights(e, c), writes[k]);
    AS(who[k]); e = NtCreateFile(&c, 0x80100000, &o, &io, 0, 0, 3, 1, 0x60, 0, 0); AS(0); IS(rights(e, c), reads[k]); NtClose(h);
  }
  // Who may make one.
  static const U32 makes[] = {0x12019F, 0x12019F, LEVEL, DENIED};
  for (int k = 0; k < 4; k++) { AS(who[k]); NT e = make(&h, PIPE(L"-new"), 0xC0100000, 0, 2, 3); AS(0); IS(rights(e, h), makes[k]); }
}
// What a client can do with each right: read and write, flush and look ahead; its attributes read and
// set; its way of reading set; what is known of the pipe; its descriptor read and set.
static void handling(void) {
  static const struct { U32 rights; char can[12]; } t[] = {
    {0x100000, "----------"}, {0x100001, "r--p------"}, {0x100002, "-wf-------"}, {0x100080, "----q--k--"}, {0x100100, "-----sm---"}, {0x120000, "--------d-"}, {0x140000, "---------e"}, {0x12019B, "rwfpqsmkd-"}, {ALL, "rwfpqsmkde"}};
  static const char all[] = "rwfpqsmkde";
  for (int i = 0; i < sizeof t / sizeof *t; i++) {
    H h, c; U64 times[5] = {0}; U32 mode[2] = {0, 0}, n; char b[512]; NT e[10];
    IS(make(&h, PIPE(L"-handle"), 0xC0100000, given(ALL), 2, 3), 0); IS(NtCreateFile(&c, t[i].rights, at(PIPE(L"-handle")), &io, 0, 0, 7, 1, 0x20, 0, 0), 0);
    IS(NtWriteFile(h, 0, 0, 0, &io, "zz", 2, 0, 0), 0);
    e[2] = NtFlushBuffersFile(c, &io); e[3] = NtFsControlFile(c, 0, 0, 0, &io, 0x11400C, 0, 0, b, 100); e[0] = NtReadFile(c, 0, 0, 0, &io, b, 1, 0, 0); e[1] = NtWriteFile(c, 0, 0, 0, &io, "a", 1, 0, 0);
    e[4] = NtQueryInformationFile(c, &io, b, 40, 4); e[5] = NtSetInformationFile(c, &io, times, 40, 4); e[6] = NtSetInformationFile(c, &io, mode, 8, 23); e[7] = NtQueryInformationFile(c, &io, b, 40, 24);
    e[8] = NtQuerySecurityObject(c, 4, b, 512, &n); e[9] = NtSetSecurityObject(c, 4, given(ALL));
    for (int j = 0; j < 10; j++) if ((U32)e[j] != (t[i].can[j] == all[j] ? 0 : DENIED)) { bad++; say("with %llx, %llu: %llx\n", t[i].rights, j, (U32)e[j]); }
    IS(NtQueryInformationFile(c, &io, b, 24, 5), 0); IS(NtQueryInformationFile(c, &io, b, 4, 8), 0); NtClose(c); NtClose(h);
  }
}

void start(void) {
  out = RtlGetCurrentPeb()->params->out; H own; static GROUPS only = {1, 0, {{nobody, 0}}};
  IS(NtOpenProcessToken((H)-1, 0xF01FF, &own), 0);
  who[PLAIN] = as(own, 0, medium, 2); who[LESS] = as(own, 0, low, 2); who[TOLD] = as(own, 0, medium, 1); who[CONFINED] = as(own, &only, medium, 2);
  devices(); clients(); rules(); handling();
  say(bad ? "FAILED\n" : "all passed\n", 0, 0, 0);
  NtTerminateProcess((H)-1, bad);
}
