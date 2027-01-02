// Who may be whom: what makes a token or takes one of somebody else is for those who hold the
// privilege. The first process, which is the system, tries it as a plain user, and then starts a
// process that is one.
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
typedef struct { U32 n; struct { U32 id, high, attributes; } p[3]; } RIGHTS;
typedef struct { char pad[0x20]; H in, out, err; char p2[0x60 - 0x38]; USTR image, cmd; } PARAMS;
typedef struct { char pad[0x20]; PARAMS *params; } PEB;
typedef struct { USTR name; W kind, zero; U32 flags, n, pad; USTR *values; } CLAIM;
typedef struct { W version, zero; U32 n; CLAIM *all; } CLAIMS;
typedef struct { U64 len; H process, thread; U64 cid[2]; char image[0x80]; } MADE;
#define API __declspec(dllimport)
API NT NtWriteFile(H, H, void *, void *, IOSB *, const void *, U32, void *, void *);
API NT RtlAdjustPrivilege(U32, char, char, char *);
API NT NtCreateToken(H *, U32, OA *, U32, U64 *, U64 *, WHO *, void *, void *, void *, void *, void *, void *);
API NT NtOpenProcess(H *, U32, OA *, U64 *);
API NT NtOpenProcessToken(H, U32, H *);
API NT NtOpenThreadToken(H, U32, U32, H *);
API NT NtDuplicateToken(H, U32, OA *, U32, U32, H *);
API NT NtFilterToken(H, U32, void *, void *, void *, H *);
API NT NtAdjustPrivilegesToken(H, U32, void *, U32, void *, U32 *);
API NT NtSetInformationToken(H, U32, void *, U32);
API NT NtQueryInformationToken(H, U32, void *, U32, U32 *);
API NT NtQuerySecurityAttributesToken(H, USTR *, U32, void *, U32, U32 *);
API NT NtCreateLowBoxToken(H *, H, U32, OA *, void *, U32, void *, U32, H *);
API NT NtReadVirtualMemory(H, U64, void *, U64, U64 *);
API NT NtSetInformationThread(H, U32, void *, U32);
API NT NtImpersonateThread(H, H, QOS *);
API NT NtSetInformationProcess(H, U32, void *, U32);
API NT NtQueryInformationProcess(H, U32, void *, U32, U32 *);
API NT NtWaitForSingleObject(H, U32, long long *);
API NT NtResumeThread(H, void *);
API NT NtTerminateProcess(H, NT);
API NT NtClose(H);
API NT NtDuplicateObject(H, H, H, H *, U32, U32, U32);
API NT RtlCreateProcessParametersEx(void **, USTR *, USTR *, USTR *, USTR *, void *, USTR *, USTR *, USTR *, USTR *, U32);
API NT RtlCreateUserProcess(USTR *, U32, void *, void *, void *, H, U32, H, H, MADE *);
API PEB *RtlGetCurrentPeb(void);
API int _snprintf(char *, U64, const char *, ...);

#define ME ((H)-1)
#define HERE ((H)-2)
#define ALL 0xF01FF
enum { DENIED = 0xC0000022, REFUSED = 0xC0000061, BAD_TYPE = 0xC00000A8, BAD_LEVEL = 0xC00000A5, MISSING = 0x106, NOT_THERE = 0xC0000225, BAD_LENGTH = 0xC0000004, COLLISION = 0xC0000035 };
enum { LEVEL = 9, SESSION = 12, ORIGIN = 17, UI_ACCESS = 26, INTEGRITY = 25, CLAIMED = 39 };
static H out, self, lent; static PEB *peb; static int bad;
static void say(const char *f, U64 a, U64 b, U64 c) {
  char s[200]; IOSB io; int n = _snprintf(s, sizeof s, f, a, b, c);
  NtWriteFile(out, 0, 0, 0, &io, s, n, 0, 0);
}
static void check(int line, U64 got, U64 want) { if (got != want) { bad++; say("line %llu: %llx, not %llx\n", line, got, want); } }
#define IS(a, b) check(__LINE__, (U32)(a), (U32)(b))

static U32 system[] = {0x101, 0x05000000, 18}, user[] = {0x501, 0x05000000, 21, 1, 2, 3, 1001}, everyone[] = {0x101, 0x01000000, 0}, users[] = {0x201, 0x05000000, 32, 545};
static U32 medium[] = {0x101, 0x10000000, 0x2000}, high[] = {0x101, 0x10000000, 0x3000}, low[] = {0x101, 0x10000000, 0x1000};
static QOS full = {12, 2, 0, 0}; static OA plain = {48, 0, 0, 0, 0, &full};

static NT make(H *token, U32 kind, U32 *sid, U64 logon) {
  static struct { U64 n; WHO who[2]; } groups = {2, {{everyone, 7}, {medium, 0x60}}};
  static RIGHTS rights = {1, {{23, 0, 3}}}; static char source[16] = "test";
  WHO who = {sid, 0}; void *owner = sid, *acl = 0; U64 never = ~0ull >> 1;
  return NtCreateToken(token, ALL, &plain, kind, &logon, &never, &who, &groups, &rights, &owner, &owner, &acl, source);
}
// The groups of a token made with these, by what each begins and ends with.
typedef struct { U32 *sid; U32 marks; } GROUP;
static NT groups(GROUP *of, U32 count, GROUP *then, U32 left) {
  static U64 in[20], b[100]; static RIGHTS none; static char source[16] = "test"; H t; U32 n;
  WHO who = {user, 0}; void *owner = user, *acl = 0; U64 logon = 77, never = ~0ull >> 1;
  in[0] = count; for (U32 i = 0; i < count; i++) { in[1 + 2 * i] = (U64)of[i].sid; in[2 + 2 * i] = of[i].marks; }
  NT e = NtCreateToken(&t, ALL, &plain, 1, &logon, &never, &who, in, &none, &owner, &owner, &acl, source); if (e) return e;
  IS(NtQueryInformationToken(t, 2, b, sizeof b, &n), 0); IS(b[0], left);
  for (U32 i = 0; i < left && i < b[0]; i++) { U32 *sid = (U32 *)b[1 + 2 * i], last = *(unsigned char *)((char *)then[i].sid + 1) + 1; IS(sid[1], then[i].sid[1]); IS(sid[last], then[i].sid[last]); IS(b[2 + 2 * i], then[i].marks); }
  NtClose(t); return 0;
}
#define GROUPS(...) (GROUP[]){__VA_ARGS__}, sizeof (GROUP[]){__VA_ARGS__} / sizeof(GROUP)
static void distinct(void) {
  // Nobody is in there twice, where the first counts, or is a group of himself. The last fills the gap.
  IS(groups(GROUPS({users, 0}, {everyone, 7}, {users, 15}), GROUPS({users, 0}, {everyone, 7})), 0);
  IS(groups(GROUPS({user, 7}, {users, 7}, {medium, 0x60}, {users, 7}, {everyone, 7}), GROUPS({everyone, 7}, {users, 7}, {medium, 0x60})), 0);
  // The label is one of them, and only one.
  IS(groups(GROUPS({medium, 0x60}, {users, 7}, {high, 0x60}), GROUPS({users, 7})), 0xC000000D);
}
static NT act(H token) { return NtSetInformationThread(HERE, 5, &token, 8); }
static NT integrity(H token, U32 *sid) { WHO w = {sid, 0x60}; return NtSetInformationToken(token, INTEGRITY, &w, 16); }
static U32 level(void) {
  H t; U32 v = ~0u, n; IS(NtOpenThreadToken(HERE, 8, 1, &t), 0);
  IS(NtQueryInformationToken(t, LEVEL, &v, 4, &n), 0); NtClose(t); return v;
}
static NT child(H token, MADE *m) {
  static const W path[] = L"\\??\\C:\\tokens.exe", line[] = L"tokens.exe child"; void *params = 0;
  USTR image = {sizeof path - 2, sizeof path, path}, dos = {sizeof path - 10, sizeof path - 8, path + 4}, cmd = {sizeof line - 2, sizeof line, line};
  m->len = sizeof *m;
  IS(RtlCreateProcessParametersEx(&params, &dos, 0, 0, &cmd, 0, 0, 0, 0, 0, 1), 0);
  ((PARAMS *)params)->out = out; ((PARAMS *)params)->in = self; ((PARAMS *)params)->err = lent;
  return RtlCreateUserProcess(&image, 0x40, params, 0, 0, 0, 1, 0, token, m);
}
// Says of a token which app it is for.
#define TEXT(s) {sizeof s - 2, sizeof s, s}
static USTR app_name = TEXT(L"WIN://SYSAPPID");
static NT name_app(H token) {
  static USTR values[3] = {TEXT(L"Some.Package_1.0.0.0_x64__abc"), TEXT(L"App"), TEXT(L"Some.Package_abc")};
  CLAIM c = {app_name, 3, 0, 0, 3, 0, values}; CLAIMS all = {1, 0, 1, &c}; U32 add = 2; void *both[2] = {&all, &add};
  return NtSetInformationToken(token, CLAIMED, both, 16);
}
// Whether a token has that, with all three values.
static U32 named(H token) {
  static U64 buf[128]; CLAIMS *all = (CLAIMS *)buf; U32 n; NT r = NtQuerySecurityAttributesToken(token, &app_name, 1, buf, sizeof buf, &n);
  if (r) return r;
  if (!all->n) return NOT_THERE;
  IS(all->n, 1); IS(all->all->n, 3); IS(all->all->values[1].len, 6); IS(all->all->values[1].s[2], 'p');
  return 0;
}
// What whoever holds no privilege is refused, whatever he has got hold of.
static void plainly(H mine) {
  H t; U32 v = 1; U64 w = 1; struct { H token, thread; } p = {mine, 0};
  IS(make(&t, 1, system, 0x3E7), REFUSED); IS(make(&t, 2, user, 0x3E7), REFUSED);
  IS(NtSetInformationToken(mine, SESSION, &v, 4), REFUSED);
  IS(NtSetInformationToken(mine, ORIGIN, &w, 8), REFUSED);
  IS(NtSetInformationToken(mine, UI_ACCESS, &v, 4), REFUSED);
  IS(name_app(mine), REFUSED);
  IS(integrity(mine, high), REFUSED); IS(integrity(mine, medium), 0);
  IS(NtSetInformationProcess(ME, 24, &v, 4), REFUSED);
}

// As a plain user from the start, with the process of the system that has started this one.
static void as_user(void) {
  U64 basic[6], id[2] = {0, 0}; U32 n; H parent, its, mine, as, t; MADE m;
  OA none = {48}; QOS q = {12, 2, 0, 0};
  IS(NtQueryInformationProcess(ME, 0, basic, 48, &n), 0); id[0] = basic[5];
  // He gets nothing of it by himself, only what it has handed to him. Who has its handle may still not
  // open its token.
  IS(NtOpenProcess(&parent, 0x1FFFFF, &none, id), DENIED); IS(NtOpenProcess(&parent, 0x1000, &none, id), DENIED);
  parent = peb->params->in; its = peb->params->err;
  IS(NtOpenProcessToken(parent, 8, &t), DENIED); IS(NtOpenProcessToken(parent, ALL, &t), DENIED); IS(NtOpenProcessToken(ME, ALL, &mine), 0);
  plainly(mine);
  // The token of the system is only good to look at, and no process gets it.
  IS(NtDuplicateToken(its, ALL, &plain, 0, 2, &as), 0);
  IS(act(as), 0); IS(level(), 1); plainly(mine);
  IS(NtOpenThreadToken(HERE, ALL, 1, &t), 0);
  IS(NtDuplicateToken(t, ALL, &plain, 0, 2, &as), BAD_LEVEL); IS(NtDuplicateToken(t, ALL, &plain, 0, 1, &as), BAD_LEVEL);
  IS(act(0), 0);
  struct { H token, thread; } p = {its, 0};
  IS(NtSetInformationProcess(ME, 9, &p, 16), REFUSED); IS(child(its, &m), REFUSED);
  // It may act as itself, and give others its own with fewer rights, but not with more.
  IS(NtImpersonateThread(HERE, HERE, &q), 0); IS(level(), 2); IS(act(0), 0);
  IS(NtFilterToken(mine, 1, 0, 0, 0, &t), 0); IS(integrity(t, low), 0); IS(integrity(t, medium), REFUSED);
  IS(child(t, &m), 0); IS(NtTerminateProcess(m.process, 0), 0);
}

// A process for an app gets its token's attributes, and its PEB tells that it is packaged and
// whether it is in an app container.
static U32 kind(H token, U32 *has) {
  MADE m; H its; U64 basic[6]; U32 n; unsigned char b = 0;
  IS(child(token, &m), 0);
  IS(NtOpenProcessToken(m.process, 8, &its), 0); *has = named(its); NtClose(its);
  IS(NtQueryInformationProcess(m.process, 0, basic, 48, &n), 0); IS(NtReadVirtualMemory(m.process, basic[1] + 3, &b, 1, 0), 0);
  IS(NtTerminateProcess(m.process, 0), 0);
  return b & 0x30;
}
static void apps(H mine) {
  static U32 package[] = {0x801, 0x0F000000, 2, 1, 2, 3, 4, 5, 6, 7}; H t, box; U32 has;
  OA none = {48};
  IS(NtDuplicateToken(mine, ALL, &none, 0, 1, &t), 0);
  IS(named(t), NOT_THERE); IS(kind(t, &has), 0);
  IS(name_app(t), 0); IS(named(t), 0); IS(name_app(t), COLLISION);
  IS(kind(t, &has), 0x10); IS(has, 0);
  IS(NtCreateLowBoxToken(&box, t, ALL, &none, package, 0, 0, 0, 0), 0);
  IS(kind(box, &has), 0x30); IS(has, 0);
}

void start(void) {
  peb = RtlGetCurrentPeb();
  out = peb->params->out;
  if (peb->params->cmd.len == sizeof L"tokens.exe child" - 2) { as_user(); NtTerminateProcess(ME, bad); }
  H as, primary, mine, t; MADE m; U64 now[6] = {0}; U32 n; RIGHTS r = {1, {{35, 0, 4}}};
  // The system may make tokens, but has to enable that. To start processes with them it need not.
  char was; IS(make(&as, 2, user, 77), 0xC0000061);
  IS(RtlAdjustPrivilege(2, 1, 0, &was), 0); IS(was, 0);
  IS(make(&as, 3, user, 77), BAD_TYPE);
  distinct();
  IS(make(&as, 2, user, 77), 0); IS(make(&primary, 1, user, 77), 0);
  IS(act(primary), BAD_TYPE); IS(act(as), 0); IS(level(), 2);
  plainly(as);
  // The service manager makes processes that way; one that runs gets no token from him.
  IS(child(primary, &m), 0); IS(NtTerminateProcess(m.process, 0), 0);
  IS(NtSetInformationProcess(ME, 9, (H[]){primary, 0}, 16), REFUSED);
  IS(act(0), 0);
  IS(NtSetInformationProcess(ME, 9, (H[]){as, 0}, 16), BAD_TYPE); IS(child(as, &m), BAD_TYPE);
  // The system may do all that, and is told by the privilege alone.
  IS(NtOpenProcessToken(ME, ALL, &mine), 0);
  IS(NtSetInformationToken(primary, SESSION, &(U32){0}, 4), 0); IS(integrity(primary, high), 0); IS(integrity(primary, medium), 0);
  IS(NtSetInformationToken(primary, ORIGIN, &(U64){0x3E7}, 8), 0); IS(NtQueryInformationToken(primary, ORIGIN, now, 8, &n), 0); IS(now[0], 0x3E7);
  // Access to the windows of others goes with copies of the token.
  IS(NtSetInformationToken(primary, UI_ACCESS, now, 8), BAD_LENGTH); IS(NtSetInformationToken(primary, UI_ACCESS, &(U32){1}, 4), 0);
  IS(NtDuplicateToken(primary, ALL, 0, 0, 1, &t), 0); IS(NtQueryInformationToken(t, UI_ACCESS, now, 4, &n), 0); IS(now[0], 1); NtClose(t);
  IS(NtSetInformationToken(primary, UI_ACCESS, &(U32){0}, 4), 0);
  apps(mine);
  // A privilege that was removed does not come back.
  IS(NtAdjustPrivilegesToken(mine, 0, &r, 0, 0, 0), 0); r.p[0].attributes = 2;
  IS(NtAdjustPrivilegesToken(mine, 0, &r, 0, 0, 0), MISSING);
  IS(NtDuplicateObject(ME, ME, ME, &self, 0, 2, 2), 0); IS(NtDuplicateObject(ME, mine, ME, &lent, 0, 2, 2), 0);
  IS(child(primary, &m), 0); IS(NtSetInformationProcess(m.process, 9, (H[]){primary, 0}, 16), 0xC0000061);
  IS(NtResumeThread(m.thread, 0), 0); IS(NtWaitForSingleObject(m.process, 0, 0), 0);
  IS(NtQueryInformationProcess(m.process, 0, now, 48, &n), 0); IS(now[0], 0);
  say(bad ? "FAILED\n" : "all passed\n", 0, 0, 0);
  NtTerminateProcess(ME, bad);
}
