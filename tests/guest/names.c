// Who may open, make and pass through named objects, and open tokens; what descriptors new objects
// get. The answers are those of Windows 11 for lesser tokens of its system and of an administrator.
typedef void *H;
typedef unsigned int U32;
typedef unsigned short W;
typedef unsigned long long U64;
typedef int NT;
typedef struct { W len, max; const W *s; } USTR;
typedef struct { U64 a, b; } IOSB;
typedef struct { void *sid; U64 attributes; } WHO;
typedef struct { U32 len, level; char tracking, effective; } QOS;
typedef struct { U32 flags, mask; U32 *sid; } ENTRY;
typedef struct { unsigned char revision, zero; W control; void *owner, *group; U32 *sacl, *dacl; } SD;
typedef struct { U64 len; H root; USTR *name; U64 flags; SD *sd; QOS *qos; } OA;
typedef struct { U32 n; struct { U32 id, high, attributes; } p[1]; } RIGHTS;
typedef struct { char pad[0x20]; H in, out; } PARAMS;
typedef struct { char pad[0x20]; PARAMS *params; } PEB;
#define API __declspec(dllimport)
API NT NtWriteFile(H, H, void *, void *, IOSB *, const void *, U32, void *, void *);
API NT RtlAdjustPrivilege(U32, char, char, char *);
API NT NtCreateKey(H *, U32, OA *, U32, USTR *, U32, U32 *);
API NT NtOpenKeyEx(H *, U32, OA *, U32);
API NT NtLoadKeyEx(OA *, OA *, U32, H, H, U32, H *, IOSB *);
API NT NtUnloadKey(OA *);
API NT NtDeleteKey(H);
API NT NtNotifyChangeKey(H, H, void *, void *, IOSB *, U32, char, void *, U32, char);
API NT NtCreateToken(H *, U32, OA *, U32, U64 *, U64 *, WHO *, void *, void *, void *, void *, void *, void *);
API NT NtOpenProcessToken(H, U32, H *);
API NT NtOpenThreadToken(H, U32, U32, H *);
API NT NtSetInformationThread(H, U32, void *, U32);
API NT NtImpersonateThread(H, H, QOS *);
API NT NtOpenProcess(H *, U32, OA *, U64 *);
API NT NtQueryInformationThread(H, U32, void *, U32, U32 *);
API NT NtQueryObject(H, U32, void *, U32, U32 *);
API NT NtQuerySecurityObject(H, U32, void *, U32, U32 *);
API NT NtSetSecurityObject(H, U32, SD *);
API NT NtCreateDirectoryObject(H *, U32, OA *);
API NT NtCreateEvent(H *, U32, OA *, U32, U32);
API NT NtOpenEvent(H *, U32, OA *);
API NT NtCreateSection(H *, U32, OA *, U64 *, U32, U32, H);
API NT NtOpenSection(H *, U32, OA *);
API NT NtCreateSymbolicLinkObject(H *, U32, OA *, USTR *);
API NT NtOpenSymbolicLinkObject(H *, U32, OA *);
API NT NtAlpcCreatePort(H *, OA *, void *);
API NT NtAlpcConnectPort(H *, USTR *, OA *, void *, U32, void *, void *, void *, void *, void *, U64 *);
API NT NtTerminateProcess(H, NT);
API NT NtClose(H);
API PEB *RtlGetCurrentPeb(void);
API int _snprintf(char *, U64, const char *, ...);

#define ME ((H)-1)
#define HERE ((H)-2)
enum { DENIED = 0xC0000022, BAD_LEVEL = 0xC00000A5, ANONYMOUS = 0xC00000A6, THERE = 0xC0000035, MISSING = 0xC0000034, NOWHERE = 0xC000003A, OTHER = 0xC0000024, EXISTS = 0x40000000, TIMEOUT = 0x102, GENERIC_ALL = 1 << 28, READ = 0x80000000 };
static H out; static int bad;
static void say(const char *f, U64 a, U64 b, U64 c) {
  char s[200]; IOSB io; int n = _snprintf(s, sizeof s, f, a, b, c);
  NtWriteFile(out, 0, 0, 0, &io, s, n, 0, 0);
}
static void check(int line, U64 got, U64 want) { if (got != want) { bad++; say("line %llu: %llx, not %llx\n", line, got, want); } }
#define IS(a, b) check(__LINE__, (U32)(a), (U32)(b))

static U32 system[] = {0x101, 0x05000000, 18}, user[] = {0x501, 0x05000000, 21, 1, 2, 3, 1001}, everyone[] = {0x101, 0x01000000, 0};
static QOS full = {12, 2, 0, 0}; static OA plain = {48, 0, 0, 0, 0, &full};

// A descriptor with one entry.
static SD *only(U32 control, U32 flags, U32 mask, U32 *sid) {
  static U32 acl[16]; static SD sd; U32 n = 2 + (sid[0] >> 8 & 15);
  acl[0] = 2 | (16 + 4 * n) << 16; acl[1] = 1; acl[2] = flags << 8 | (8 + 4 * n) << 16; acl[3] = mask;
  for (U32 i = 0; i < n; i++) acl[4 + i] = sid[i];
  sd = (SD){1, 0, 4 | control, 0, 0, 0, acl};
  return &sd;
}
static OA *at(const W *name, SD *sd, U32 flags) {
  static USTR n; static OA a; W k = 0;
  while (name[k]) k++;
  n = (USTR){2 * k, 2 * k, name}; a = (OA){48, 0, &n, 0x40 | flags, sd, 0};
  return &a;
}
static NT done(NT e, H *h) { if (e >= 0) NtClose(*h); return e; }
static NT opens(const W *name, U32 want) { H h; return done(NtOpenEvent(&h, want, at(name, 0, 0)), &h); }
static NT makes(const W *name, U32 want, U32 flags) { H h; return done(NtCreateEvent(&h, want, at(name, 0, flags), 0, 0), &h); }
static NT joins(const W *name) { H h; U64 now = 0; USTR n = *at(name, 0, 0)->name; return done(NtAlpcConnectPort(&h, &n, 0, 0, 0x20000, 0, 0, 0, 0, 0, &now), &h); }
static H dir(const W *name, SD *sd) { H h = 0; IS(NtCreateDirectoryObject(&h, 0xF000F, at(name, sd, 0)), 0); return h; }
static void event(const W *name, SD *sd) { H h; IS(NtCreateEvent(&h, 0x1F0003, at(name, sd, 0), 0, 0), 0); }
static void act(H token) { IS(NtSetInformationThread(HERE, 5, &token, 8), 0); }
// A user with or without the privilege to pass through all directories.
static H made(U32 integrity, U32 passes) {
  static U32 level[] = {0x101, 0x10000000, 0}; static struct { U64 n; WHO who[2]; } groups = {2, {{everyone, 7}, {level, 0x60}}};
  RIGHTS rights = {passes, {{23, 0, 3}}}; static char source[16] = "test";
  WHO who = {user, 0}; void *owner = user, *acl = 0; U64 never = ~0ull >> 1, logon = 77; H t = 0;
  level[2] = integrity;
  IS(NtCreateToken(&t, 0xF01FF, &plain, 2, &logon, &never, &who, &groups, &rights, &owner, &owner, &acl, source), 0);
  return t;
}
// What an event in the directory \names\heir inherits: control bits, number of entries, flags and rights
// of the first.
static void inherits(const W *name, U32 control, U32 flags) {
  H h; U32 sd[64], n; IS(NtCreateEvent(&h, 0x1F0003, at(name, 0, 0), 0, 0), 0);
  IS(NtQuerySecurityObject(h, 4, sd, sizeof sd, &n), 0);
  U32 *acl = (U32 *)((char *)sd + sd[4]);
  IS(sd[0] >> 16, 0x8004 | control); IS(acl[1], 1); IS(acl[2], flags << 8 | 0x140000); IS(acl[3], 0x20003);
}
#define KEYS L"\\REGISTRY\\MACHINE\\SOFTWARE\\wkernel names"
static NT reads(const W *name, U32 want, U32 options) { H h; return done(NtOpenKeyEx(&h, want, at(name, 0, 0), options), &h); }
// Keys that are gone with the system; a link if `options` has 2.
static NT key(const W *name, SD *sd, U32 want, U32 options) { H h; U32 how; return done(NtCreateKey(&h, want, at(name, sd, 0), 0, 0, options | 1, &how), &h); }
// Nobody waits for changes of a key that is gone.
static void watches(void) {
  H h, e; IOSB io; U32 how;
  IS(NtCreateKey(&h, 0xF003F, at(KEYS L"\\gone", 0, 0), 0, 0, 1, &how), 0); IS(NtCreateEvent(&e, 0x1F0003, 0, 0, 0), 0);
  IS(NtNotifyChangeKey(h, e, 0, 0, &io, 4, 0, 0, 0, 1), 0x103); IS(NtDeleteKey(h), 0); IS(NtNotifyChangeKey(h, e, 0, 0, &io, 4, 0, 0, 0, 1), 0xC000017C);
  NtClose(h); NtClose(e);
}
// The root of a new hive is what its maker's token says, or for everybody if it is a program's own.
static void hives(void) {
  char was; IS(RtlAdjustPrivilege(18, 1, 0, &was), 0);
  H h; U32 sd[64], n; USTR name; OA key = *at(L"\\REGISTRY\\USER\\names", only(0, 0, 1, everyone), 0); name = *key.name; key.name = &name;
  IS(NtLoadKeyEx(&key, at(L"\\??\\C:\\names.dat", 0, 0), 0, 0, 0, 0, 0, 0), 0);
  IS(NtOpenKeyEx(&h, 0x20019, &key, 0), 0); IS(NtQuerySecurityObject(h, 4, sd, sizeof sd, &n), 0);
  U32 *acl = (U32 *)((char *)sd + sd[4]); IS(acl[1], 2); IS(acl[2], 0x140000); IS(acl[3], 0xF003F); IS(NtClose(h), 0); IS(NtUnloadKey(&key), 0);
  key = *at(L"\\REGISTRY\\A\\names", 0, 0); name = *key.name; key.name = &name;
  IS(NtLoadKeyEx(&key, at(L"\\??\\C:\\own.dat", 0, 0), 0x10, 0, 0, 0xF003F, &h, 0), 0); IS(NtQuerySecurityObject(h, 0x14, sd, sizeof sd, &n), 0);
  acl = (U32 *)((char *)sd + sd[4]); IS(acl[1], 3); IS(acl[2], 0x140200); IS(acl[3], 0xF003F); IS(acl[5], 0x01000000);
  acl = (U32 *)((char *)sd + sd[3]); IS(acl[1], 1); IS(acl[2], 0x140011); IS(acl[3], 1); IS(NtClose(h), 0);
}
static void keys(void) {
  enum { ALL = 0xF003F, READ_KEY = 0x20019, CREATE = 4, LINK = 2, BACKUP = 4 };
  H h; char was; U32 sd[64], n;
  IS(key(KEYS, only(0, 2, ALL, everyone), ALL, 0), 0);
  IS(key(KEYS L"\\all", 0, ALL, 0), 0); IS(key(KEYS L"\\read", only(0, 0, READ, everyone), ALL, 0), 0); IS(key(KEYS L"\\make", only(0, 0, CREATE, everyone), ALL, 0), 0);
  IS(key(KEYS L"\\closed", only(0, 0, ALL, system), ALL, 0), 0); IS(key(KEYS L"\\closed\\all", only(0, 0, ALL, everyone), ALL, 0), 0);
  act(made(0x2000, 0));
  IS(reads(KEYS L"\\all", ALL, 0), 0); IS(reads(KEYS L"\\read", 0x80000000, 0), 0); IS(reads(KEYS L"\\read", READ_KEY | 0x100, 0), 0);
  IS(reads(KEYS L"\\read", 2, 0), DENIED); IS(reads(KEYS L"\\closed", 1, 0), DENIED);
  IS(reads(KEYS L"\\all", 0, 0), DENIED); IS(reads(KEYS L"\\all", 0x1000000, 0), DENIED); IS(reads(KEYS L"\\all", 0x100000, 0), DENIED);
  // Those above do not matter, neither to open a key nor to learn that there is none.
  IS(reads(KEYS L"\\closed\\all", 1, 0), 0); IS(reads(KEYS L"\\closed\\none", 1, 0), MISSING);
  // To make one takes a right to that above, and a link one more. The maker gets all he wants.
  IS(key(KEYS L"\\make\\new", 0, ALL, 0), 0); IS(key(KEYS L"\\make\\link", 0, ALL, LINK), DENIED); IS(key(KEYS L"\\all\\link", 0, ALL, LINK), 0);
  IS(key(KEYS L"\\all\\poor", only(0, 0, 1, everyone), ALL, 0), 0); IS(key(KEYS L"\\all\\poor", 0, ALL, 0), DENIED);
  IS(key(KEYS L"\\read\\new", 0, 1, 0), DENIED); IS(key(KEYS L"\\closed\\new", 0, 1, 0), DENIED);
  IS(reads(KEYS L"\\closed", 1, BACKUP), DENIED);
  act(0);
  act(made(0x1000, 1)); IS(reads(KEYS L"\\all", READ_KEY, 0), 0); IS(reads(KEYS L"\\all", 2, 0), DENIED); IS(key(KEYS L"\\all\\low", 0, 1, 0), DENIED); act(0);
  // With the privilege to back up it is read, whatever was wanted.
  IS(RtlAdjustPrivilege(17, 1, 0, &was), 0);
  IS(NtOpenKeyEx(&h, ALL, at(KEYS L"\\closed", 0, 0), BACKUP), 0); IS(NtQueryObject(h, 0, sd, 56, &n), 0); IS(sd[1], 0x1020019); IS(NtClose(h), 0);
  IS(RtlAdjustPrivilege(17, 0, 0, &was), 0);
  // What is set stays with the key, not with the handle.
  IS(NtOpenKeyEx(&h, ALL, at(KEYS L"\\read", 0, 0), 0), DENIED); IS(NtOpenKeyEx(&h, 0x40000, at(KEYS L"\\read", 0, 0), 0), 0);
  IS(NtSetSecurityObject(h, 4, only(0, 0, GENERIC_ALL, everyone)), 0); IS(NtClose(h), 0);
  IS(NtOpenKeyEx(&h, ALL, at(KEYS L"\\read", 0, 0), 0), 0); IS(NtQuerySecurityObject(h, 4, sd, sizeof sd, &n), 0);
  IS(((U32 *)((char *)sd + sd[4]))[3], ALL); IS(NtClose(h), 0);
}
void start(void) {
  H h, heir, closed; U64 size = 4096;
  out = RtlGetCurrentPeb()->params->out;
  // The system has the right to make tokens, but off.
  char was; IS(RtlAdjustPrivilege(2, 1, 0, &was), 0); IS(was, 0);
  dir(L"\\names", only(0, 0, GENERIC_ALL, everyone)); closed = dir(L"\\names\\closed", 0); dir(L"\\names\\mine", only(0, 0, GENERIC_ALL, system));
  event(L"\\names\\all", only(0, 0, GENERIC_ALL, everyone)); event(L"\\names\\read", only(0, 0, READ, everyone)); event(L"\\names\\own", 0);
  event(L"\\names\\closed\\all", only(0, 0, GENERIC_ALL, everyone)); event(L"\\names\\mine\\all", only(0, 0, GENERIC_ALL, everyone));
  IS(NtSetSecurityObject(closed, 4, only(0, 0, 0x20001, everyone)), 0);
  USTR up = {12, 12, L"\\names"};
  IS(NtCreateSymbolicLinkObject(&h, 0xF0001, at(L"\\names\\hidden", only(0, 0, GENERIC_ALL, system), 0), &up), 0);
  IS(NtCreateSection(&h, 0xF001F, at(L"\\names\\shared", only(0, 0, 4, everyone), 0), &size, 4, 0x8000000, 0), 0);
  static U64 port[9]; port[2] = 0x148;
  IS(NtAlpcCreatePort(&h, at(L"\\names\\port", only(0, 0, 1, everyone), 0), port), 0);
  IS(NtAlpcCreatePort(&h, at(L"\\names\\closed-port", only(0, 0, 0x20000, everyone), 0), port), 0);

  for (U32 passes = 0; passes < 2; passes++) {
    act(made(0x2000, passes));
    IS(opens(L"\\names\\all", 3), 0); IS(opens(L"\\names\\none", 1), MISSING);
    IS(opens(L"\\names\\read", 1), 0); IS(opens(L"\\names\\read", 2), DENIED); IS(opens(L"\\names\\own", 1), DENIED);
    // Who may not pass through does not learn what is there either.
    IS(opens(L"\\names\\closed\\all", 1), passes ? 0 : DENIED); IS(opens(L"\\names\\mine\\all", 1), passes ? 0 : DENIED);
    IS(opens(L"\\names\\mine\\none", 1), passes ? MISSING : DENIED);
    // A link may be followed by who may not open it.
    IS(opens(L"\\names\\hidden\\all", 1), 0); IS(NtOpenSymbolicLinkObject(&h, 1, at(L"\\names\\hidden", 0, 0)), DENIED);
    IS(NtOpenSection(&h, 4, at(L"\\names\\shared", 0, 0)), 0); IS(NtOpenSection(&h, 2, at(L"\\names\\shared", 0, 0)), DENIED);
    IS(makes(L"\\names\\new", 3, 0), 0); IS(makes(L"\\names\\closed\\new", 3, 0), DENIED);
    IS(makes(L"\\names\\read", 1, 0x80), EXISTS); IS(makes(L"\\names\\read", 3, 0x80), DENIED); IS(makes(L"\\names\\read", 1, 0), THERE);
    IS(makes(L"\\names\\shared", 1, 0), OTHER); IS(makes(L"\\names\\shared", 1, 0x80), OTHER); IS(makes(L"\\names\\none\\new", 1, 0), NOWHERE);
    IS(makes(L"\\names\\closed\\all", 1, 0), passes ? THERE : DENIED);
    IS(joins(L"\\names\\port"), TIMEOUT); IS(joins(L"\\names\\closed-port"), DENIED);
    // The token of the process is the system's; that of the thread was made by the system, which may
    // look for the thread.
    IS(NtOpenProcessToken(ME, 8, &h), DENIED); IS(NtOpenThreadToken(HERE, 8, 0, &h), DENIED); IS(NtOpenThreadToken(HERE, 8, 1, &h), 0);
    act(0);
  }
  // What has no label is not to be written from below.
  act(made(0x1000, 1)); IS(opens(L"\\names\\all", 1), 0); IS(opens(L"\\names\\all", 2), DENIED); IS(makes(L"\\names\\low", 3, 0), DENIED); act(0);
  IS(NtOpenProcessToken(ME, 0xF01FF, &h), 0);
  // What the kernel lends a thread is whoever's who opens it first. A token that only tells who
  // somebody is opens nothing, and one that does not tell it is not to be had itself.
  for (U32 level = 0; level < 3; level++) {
    QOS q = {12, level, 0, 0}; U64 basic[6]; U32 n, none = level < 2 ? BAD_LEVEL : 0, first = level ? 0 : ANONYMOUS; OA a = {48};
    IS(NtQueryInformationThread(HERE, 0, basic, 48, &n), 0); IS(NtImpersonateThread(HERE, HERE, &q), 0);
    IS(NtOpenThreadToken(HERE, 0x20008, 0, &h), first); IS(NtOpenThreadToken(HERE, 0x20008, 0, &h), level ? none : ANONYMOUS); IS(NtOpenThreadToken(HERE, 0xF01FF, 1, &h), first);
    IS(NtOpenProcess(&h, 0x1000, &a, (U64[]){basic[2], 0}), none); IS(opens(L"\\names\\all", 1), none); IS(NtOpenProcessToken(ME, 8, &h), none);
    IS(opens(L"\\names\\none", 1), MISSING); IS(reads(L"\\REGISTRY\\MACHINE", 0x20019, 0), none ? DENIED : 0);
    act(0);
  }

  // That entries were inherited is only said where somebody has set the directory's so. To read is
  // what it is for a directory, and the right to make objects there is none of an event.
  heir = dir(L"\\names\\heir", only(0x500, 3, READ | 4, everyone));
  inherits(L"\\names\\heir\\a", 0, 0);
  IS(NtSetSecurityObject(heir, 4, only(0x500, 3, READ | 4, everyone)), 0);
  inherits(L"\\names\\heir\\b", 0x400, 0x10);
  keys();
  watches();
  hives();
  say(bad ? "FAILED\n" : "all passed\n", 0, 0, 0);
  NtTerminateProcess(ME, bad);
}
