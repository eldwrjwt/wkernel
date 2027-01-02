// Who may open processes and threads, and what a handle is good for. What lesser tokens of the
// system get is what Windows 11 gave them; the plain users here were not tried there.
typedef void *H;
typedef unsigned int U32;
typedef unsigned short W;
typedef unsigned long long U64;
typedef int NT;
typedef struct { W len, max; const W *s; } USTR;
typedef struct { U64 a, b; } IOSB;
typedef struct { void *sid; U64 attributes; } WHO;
typedef struct { U32 len, level; char tracking, effective; } QOS;
typedef struct { U64 len; H root; void *name; U64 flags; void *sd; QOS *qos; } OA;
typedef struct { U32 n; struct { U32 id, high, attributes; } p[1]; } RIGHTS;
typedef struct { char pad[0x20]; H in, out; char rest[0x40]; USTR cmd; } PARAMS;
typedef struct { char pad[0x20]; PARAMS *params; } PEB;
typedef struct { U64 size, basic[6], flags; } EXTENDED;
typedef struct { U64 len; H process, thread; char rest[0x50]; } MADE;
#define API __declspec(dllimport)
API NT NtWriteFile(H, H, void *, void *, IOSB *, const void *, U32, void *, void *);
API NT RtlAdjustPrivilege(U32, char, char, char *);
API NT NtCreateToken(H *, U32, OA *, U32, U64 *, U64 *, WHO *, void *, void *, void *, void *, void *, void *);
API NT NtOpenProcess(H *, U32, OA *, U64 *);
API NT NtOpenThread(H *, U32, OA *, U64 *);
API NT NtOpenProcessToken(H, U32, H *);
API NT NtDuplicateToken(H, U32, OA *, U32, U32, H *);
API NT NtFilterToken(H, U32, void *, void *, void *, H *);
API NT NtCreateLowBoxToken(H *, H, U32, OA *, void *, U32, void *, U32, void *);
API NT NtQueryInformationToken(H, U32, void *, U32, U32 *);
API NT NtSetInformationToken(H, U32, void *, U32);
API NT NtSetInformationThread(H, U32, void *, U32);
API NT NtQueryInformationThread(H, U32, void *, U32, U32 *);
API NT NtQueryInformationProcess(H, U32, void *, U32, U32 *);
API NT NtSetSecurityObject(H, U32, void *);
API NT NtAccessCheck(void *, H, U32, U32 *, void *, U32 *, U32 *, U32 *);
API NT NtAllocateVirtualMemory(H, void **, U64, U64 *, U32, U32);
API NT NtReadVirtualMemory(H, void *, void *, U64, U64 *);
API NT NtWriteVirtualMemory(H, void *, void *, U64, U64 *);
API NT NtDuplicateObject(H, H, H, H *, U32, U32, U32);
API NT NtCreateEvent(H *, U32, OA *, U32, U32);
API NT NtSetEvent(H, U32 *);
API NT NtWaitForSingleObject(H, U32, long long *);
API NT NtResumeThread(H, void *);
API NT NtSuspendThread(H, U32 *);
API NT NtTerminateProcess(H, NT);
API NT NtClose(H);
API NT RtlCreateUserThread(H, void *, int, U32, U64, U64, void *, void *, H *, U64 *);
API NT RtlCreateProcessParametersEx(void **, USTR *, USTR *, USTR *, USTR *, void *, USTR *, USTR *, USTR *, USTR *, U32);
API NT RtlCreateUserProcess(USTR *, U32, void *, void *, void *, H, U32, H, H, MADE *);
API PEB *RtlGetCurrentPeb(void);
API int _snprintf(char *, U64, const char *, ...);

#define ME ((H)-1)
#define HERE ((H)-2)
#define ALL 0xF01FF
enum { DENIED = 0xC0000022 };
static H out; static int bad; static U64 id[2];
static void say(const char *f, U64 a, U64 b, U64 c) {
  char s[200]; IOSB io; int n = _snprintf(s, sizeof s, f, a, b, c);
  NtWriteFile(out, 0, 0, 0, &io, s, n, 0, 0);
}
static void check(int line, U64 got, U64 want) { if (got != want) { bad++; say("line %llu: %llx, not %llx\n", line, got, want); } }
#define IS(a, b) check(__LINE__, (U32)(a), (U32)(b))

static U32 system[] = {0x101, 0x05000000, 18}, user[] = {0x501, 0x05000000, 21, 1, 2, 3, 1001}, everyone[] = {0x101, 0x01000000, 0};
static U32 package[] = {0x801, 0x0F000000, 2, 1, 2, 3, 4, 5, 6, 7};
static U32 level[] = {0x101, 0x10000000, 0};
static QOS full = {12, 2, 0, 0}; static OA plain = {48, 0, 0, 0, 0, &full}; static OA none = {48};

// Which of these rights the process and its thread give, a bit for each.
static const U32 of_process[] = {1, 2, 8, 0x10, 0x20, 0x40, 0x200, 0x400, 0x1000, 0x100000, 0x1FFFFF, 0x2000000};
static const U32 of_thread[] = {1, 2, 8, 0x10, 0x20, 0x40, 0x200, 0x800, 0x100000, 0x1FFFFF, 0x2000000};
static U32 opened(NT (*open)(H *, U32, OA *, U64 *), U64 *who, const U32 *rights, U32 n) {
  U32 r = 0;
  for (U32 i = 0; i < n; i++) { H h; NT e = open(&h, rights[i], &none, who); if (!e) { r |= 1 << i; NtClose(h); } else IS(e, DENIED); }
  return r;
}
static U32 processes(void) { U64 who[2] = {id[0], 0}; return opened(NtOpenProcess, who, of_process, 12); }
static U32 threads(void) { U64 who[2] = {0, id[1]}; return opened(NtOpenThread, who, of_thread, 11); }
static void act(H token) { IS(NtSetInformationThread(HERE, 5, &token, 8), 0); }
static H lesser(H token, U32 integrity) {
  H t; WHO w = {level, 0x60}; level[2] = integrity;
  IS(NtDuplicateToken(token, ALL, &plain, 0, 2, &t), 0); IS(NtSetInformationToken(t, 25, &w, 16), 0);
  return t;
}
static H made(U32 integrity, U32 debug) {
  static struct { U64 n; WHO who[2]; } groups = {2, {{everyone, 7}, {level, 0x60}}};
  RIGHTS rights = {1, {{debug ? 20 : 23, 0, 3}}}; static char source[16] = "test";
  WHO who = {user, 0}; void *owner = user, *acl = 0; U64 never = ~0ull >> 1, logon = 77; H t = 0;
  level[2] = integrity;
  IS(NtCreateToken(&t, ALL, &plain, 2, &logon, &never, &who, &groups, &rights, &owner, &owner, &acl, source), 0);
  return t;
}
// Whether an object without a label that gives its user and `who` the rights 0x10001 gives them to the
// caller. So apps find out whether they have a capability.
static U32 given(H token, U32 *who) {
  static U32 list[32], map[] = {0x20001, 0x30000, 0x20000, 0x1F0001}; U64 sd[] = {0x00040001, (U64)system, (U64)system, 0, (U64)list}; U32 n = 2, set[64], size = sizeof set, got = 0, e = 0;
  for (int i = 0; i < 2; i++) {
    U32 *sid = i ? who : system, k = 2 + (sid[0] >> 8 & 15);
    list[n++] = (8 + 4 * k) << 16; list[n++] = 0x10001;
    for (U32 j = 0; j < k; j++) list[n++] = sid[j];
  }
  list[0] = 2 | 4 * n << 16; list[1] = 2;
  IS(NtAccessCheck(sd, token, 0x10001, map, set, &size, &got, &e), 0); IS(got, e ? 0 : 0x10001); if (e) IS(e, DENIED);
  return !e;
}
// A process in an app container has every right to itself and to what it makes, as its package is in the
// default list of its token.
static void boxed(void) {
  H t, h; U64 list[64]; U32 n, *acl, *ace;
  IS(processes(), 0xFFF); IS(threads(), 0x7FF);
  IS(RtlCreateUserThread(ME, 0, 1, 0, 0, 0, boxed, 0, &h, id), 0); IS(threads(), 0x7FF);
  IS(NtOpenProcessToken(ME, ALL, &t), 0); IS(NtQueryInformationToken(t, 6, list, sizeof list, &n), 0);
  acl = (U32 *)list[0]; ace = acl + 2;
  for (n = acl[1] & 0xFFFF; n > 1; n--) ace += ace[0] >> 18;
  IS(ace[0], 0x300000); IS(ace[1], 0x10000000);
  for (n = 0; n < 10; n++) IS(ace[2 + n], package[n]);
  // Its integrity is low, but what has no label may still be for it to write.
  static U32 apps[] = {0x201, 0x0F000000, 2, 1}, lesser[] = {0x201, 0x0F000000, 2, 2}, capability[] = {0x201, 0x0F000000, 3, 1};
  IS(NtDuplicateToken(t, ALL, &plain, 0, 2, &h), 0);
  IS(given(h, package), 1); IS(given(h, apps), 1); IS(given(h, lesser), 1); IS(given(h, capability), 0); IS(given(h, everyone), 0);
}
static void contained(H mine) {
  static const W path[] = L"\\??\\C:\\access.exe", line[] = L"access.exe boxed";
  USTR image = {sizeof path - 2, sizeof path, path}, dos = {sizeof path - 10, sizeof path - 8, path + 4}, cmd = {sizeof line - 2, sizeof line, line};
  H box; void *params = 0; MADE m = {sizeof m}; U64 b[6] = {1}; U32 n;
  IS(NtCreateLowBoxToken(&box, mine, ALL, &none, package, 0, 0, 0, 0), 0);
  IS(RtlCreateProcessParametersEx(&params, &dos, 0, 0, &cmd, 0, 0, 0, 0, 0, 1), 0);
  ((PARAMS *)params)->out = out;
  IS(RtlCreateUserProcess(&image, 0x40, params, 0, 0, 0, 1, 0, box, &m), 0);
  IS(NtResumeThread(m.thread, 0), 0); IS(NtWaitForSingleObject(m.process, 0, 0), 0);
  IS(NtQueryInformationProcess(m.process, 0, b, 48, &n), 0); IS(b[0], 0);
}
void start(void) {
  U64 basic[6], n64, size = 0x1000; U32 n, old; H mine, t, h, more, event; void *at = 0; EXTENDED e = {64};
  out = RtlGetCurrentPeb()->params->out;
  IS(NtQueryInformationThread(HERE, 0, basic, 48, &n), 0); id[0] = basic[2]; id[1] = basic[3];
  if (RtlGetCurrentPeb()->params->cmd.len == sizeof L"access.exe boxed" - 2) { boxed(); NtTerminateProcess(ME, bad); }
  // The system has the right to make tokens, but off.
  char was; IS(RtlAdjustPrivilege(2, 1, 0, &was), 0); IS(was, 0);
  IS(NtOpenProcessToken(ME, ALL, &mine), 0);
  contained(mine);
  // The system itself, and with less integrity: then the label lets it see and end the process, as
  // it only keeps from reading and writing, and the privilege to debug does not help.
  IS(processes(), 0xFFF); IS(threads(), 0x7FF);
  for (U32 i = 0; i <= 0x2000; i += 0x1000) { act(t = lesser(mine, i)); IS(processes(), 0xB01); IS(threads(), 0x580); act(0); IS(given(t, everyone), i == 0x2000); IS(given(t, package), i == 0x2000); NtClose(t); }
  // Without privileges and restricted to everyone, who is not given anything.
  struct { U32 n; WHO who[1]; } only = {1, {{everyone, 0}}};
  IS(NtFilterToken(mine, 1, 0, 0, &only, &h), 0); IS(NtDuplicateToken(h, ALL, &plain, 0, 2, &t), 0);
  act(t); IS(processes(), 0); IS(threads(), 0); act(0);
  // A plain user gets nothing of the system's, unless he may debug.
  act(made(0x3000, 0)); IS(processes(), 0); IS(threads(), 0); act(0);
  act(made(0x2000, 1)); IS(processes(), 0); IS(threads(), 0); act(0);
  act(made(0x3000, 1)); IS(processes(), 0xFFF); IS(threads(), 0x7FF); act(0);

  // A handle is good for the rights it was opened with.
  IS(NtOpenProcess(&h, 0x1000, &none, (U64[]){id[0], 0}), 0);
  IS(NtQueryInformationProcess(h, 0, &e, 64, &n), 0); IS(e.basic[4], id[0]); IS(e.flags, 0);
  IS(NtTerminateProcess(h, 1), DENIED); IS(NtAllocateVirtualMemory(h, &at, 0, &size, 0x1000, 4), DENIED);
  IS(NtReadVirtualMemory(h, &bad, &n, 4, &n64), DENIED); IS(NtWriteVirtualMemory(h, &n, &n, 4, &n64), DENIED);
  IS(NtDuplicateObject(h, ME, ME, &more, 0, 0, 2), DENIED);
  // A copy may have more only if the process that gets it may: here it may.
  IS(NtDuplicateObject(ME, h, ME, &more, 0x1000, 0, 0), 0); IS(NtTerminateProcess(more, 1), DENIED);
  IS(NtDuplicateObject(ME, h, ME, &more, 0x10, 0, 0), 0); IS(NtReadVirtualMemory(more, &bad, &n, 4, &n64), 0);
  IS(NtOpenThread(&h, 0x800, &none, (U64[]){0, id[1]}), 0); IS(NtSuspendThread(h, &old), DENIED);
  // A part of a TEB: the thread's own number.
  struct { void *to; U32 from, n; } part = {&n64, 0x48, 8};
  IS(NtQueryInformationThread(h, 26, &part, 16, &n), DENIED);
  for (U32 i = 26; i <= 58; i += 32) { n64 = 0; IS(NtQueryInformationThread(HERE, i, &part, 16, &n), 0); IS(n64, id[1]); IS(n, 16); }
  part.from = 0x1FFC; IS(NtQueryInformationThread(HERE, 26, &part, 16, &n), 0xC000000D);
  IS(NtCreateEvent(&event, 0x100000, 0, 0, 1), 0); IS(NtWaitForSingleObject(event, 0, 0), 0); IS(NtSetEvent(event, 0), DENIED);
  IS(NtCreateEvent(&event, 2, 0, 0, 1), 0); IS(NtSetEvent(event, 0), 0); IS(NtWaitForSingleObject(event, 0, 0), DENIED);

  // A new descriptor counts at once: an empty list is for nobody, no list for all.
  act(made(0x3000, 0));
  U64 empty[] = {0x00040001, 0, 0, 0, 0}; U32 acl[] = {0x00080002, 0}; empty[4] = (U64)acl;
  act(0); IS(NtSetSecurityObject(ME, 4, empty), 0); empty[4] = 0;
  act(t = made(0x3000, 0)); IS(processes(), 0);
  act(0); IS(NtSetSecurityObject(ME, 4, empty), 0);
  // The label counts all the same.
  act(t); IS(processes(), 0xB01); act(0);
  say(bad ? "FAILED\n" : "all passed\n", 0, 0, 0);
  NtTerminateProcess(ME, bad);
}
