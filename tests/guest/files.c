// Who may do what with files: by descriptor when they are opened, and by the rights of the handle
// after. Every answer here is what Windows 11 gave to the same.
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
API NT NtLockFile(H, H, void *, void *, IOSB *, U64 *, U64 *, U32, U8, U8);
API NT NtQueryAttributesFile(OA *, void *);
API NT NtQueryInformationFile(H, IOSB *, void *, U32, U32);
API NT NtSetInformationFile(H, IOSB *, void *, U32, U32);
API NT NtQueryDirectoryFile(H, H, void *, void *, IOSB *, void *, U32, U32, U8, USTR *, U8);
API NT NtCreateSection(H *, U32, OA *, U64 *, U32, U32, H);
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

enum { DENIED = 0xC0000022, MISSING = 0xC0000034, NO_PATH = 0xC000003A, PRIVILEGE = 0xC0000061, LEVEL = 0xC00000A5, INVALID = 0xC000000D, THERE = 0xC0000035, REQUEST = 0xC0000010 };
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
#define AT(s) L"\\??\\C:\\files" s
#define ALL 0x1F01FF
// A file, or a directory with a trailing rule, in which everybody has `rights` and administrators all.
static void make(const W *name, int dir, U32 rights, U32 attributes) {
  U32 list[] = {2 | 52 << 16, 2, 20 << 16, rights, 0x101, 0x01000000, 0, 24 << 16, ALL, 0x201, 0x05000000, 32, 544};
  SD sd = {1, 0, 0x1004, admins, admins, 0, list}; OA *a = at(name); H h; a->sd = &sd;
  NT e = NtCreateFile(&h, 0x120116, a, &io, 0, attributes, 7, 2, dir ? 0x21 : 0x60, 0, 0);
  if (e) say("no file: %llx\n", (U32)e, 0, 0); else { if (!dir) NtWriteFile(h, 0, 0, 0, &io, "0123456789", 10, 0, 0); NtClose(h); }
}
static NT act(H token) { return NtSetInformationThread((H)-2, 5, &token, 8); }
// The rights that come with a handle, or why there is none.
static U32 open(const W *name, U32 want, U32 how, U32 options) {
  H h; U32 b[14]; NT e = NtCreateFile(&h, want, at(name), &io, 0, 0x80, 7, how, options, 0, 0);
  if (e) return e; e = NtQueryObject(h, 0, b, 56, 0); NtClose(h); return e ? e : b[1];
}
#define OPEN(n, want) open(AT(n), want, 1, 0)
#define AS(t) IS(act(t), 0)

static H as(H own, GROUPS *only, void *level, int kind) {
  static GROUPS deny = {1, 0, {{admins, 0}}}; WHO label = {level, 0x20}; static U32 through[] = {1, 23, 0, 4};
  QOS q = {12, kind, 0, 0}; OA a = {48, 0, 0, 0, 0, &q}; H t, s;
  IS(NtFilterToken(own, 1, &deny, 0, only, &t), 0); IS(NtSetInformationToken(t, 25, &label, 16), 0);
  if (only) IS(NtAdjustPrivilegesToken(t, 0, through, 0, 0, 0), 0);
  IS(NtDuplicateToken(t, 0xF01FF, &a, 0, 2, &s), 0); NtClose(t); return s;
}

static void opening(void) {
  // Its directory can be listed and deleted from, and that is good for these two.
  IS(OPEN("\\none", 1), DENIED); IS(OPEN("\\none", 0x80), 0x80); IS(OPEN("\\none", 0x10000), 0x10000); IS(OPEN("\\none", 0x20000), DENIED); IS(OPEN("\\none", 0x2000000), 0x10080);
  IS(OPEN("\\read", 0x80000000), 0x120089); IS(OPEN("\\read", 2), DENIED); IS(OPEN("\\read", 0x2000000), 0x130089); IS(OPEN("\\read", 0x1000000), PRIVILEGE); IS(OPEN("\\read", 0), DENIED);
  IS(OPEN("\\full", 0x10000000), ALL); IS(OPEN("\\only", 0x2000000), 0x1F01B9); IS(OPEN("\\only", 2), DENIED);
  IS(OPEN("\\missing", 1), MISSING); IS(OPEN("\\missing", 0), DENIED); IS(OPEN("\\read\\a", 1), NO_PATH);
  IS(OPEN("\\closed\\none", 0x80), DENIED); IS(OPEN("\\closed\\none", 0x10000), DENIED); IS(OPEN("\\closed\\full", 0x2000000), ALL); IS(OPEN("\\closed\\missing", 1), MISSING);
  IS(OPEN("\\kids\\none", 0x10000), 0x10000); IS(OPEN("\\kids\\none", 0x80), DENIED); IS(OPEN("\\list\\none", 0x80), 0x80); IS(OPEN("\\list\\none", 0x10000), DENIED);
  // To replace what is there takes more than is asked for.
  IS(open(AT("\\write"), 0x100080, 5, 0x60), 0x100080); IS(open(AT("\\write"), 0x100080, 2, 0x60), THERE);
  IS(open(AT("\\read"), 0x100080, 4, 0x60), DENIED); IS(open(AT("\\read"), 0x100080, 3, 0x60), 0x100080);
  IS(open(AT("\\only"), 0x100080, 5, 0x60), DENIED); IS(open(AT("\\only"), 0x100080, 0, 0x60), 0x100080); IS(OPEN("\\only", 2), 2);
  IS(open(AT("\\write"), 0x100002, 1, 0x1060), INVALID);
  // Who makes a file gets what he wants, whatever its descriptor says then.
  IS(open(AT("\\list\\new"), 0x2100000, 2, 0x60), DENIED); IS(open(AT("\\add\\new"), 0x2100000, 2, 0x60), ALL); IS(open(AT("\\add\\sub"), 0x2100000, 2, 0x21), DENIED); IS(open(AT("\\add\\new2"), 0x1100000, 2, 0x60), PRIVILEGE);
  IS(NtQueryAttributesFile(at(AT("\\none")), (U64[5]){0}), 0); IS(NtQueryAttributesFile(at(AT("\\closed\\none")), (U64[5]){0}), DENIED);
}
static NT names(const W *from, U32 rights, const W *to, U32 class) {
  H h; struct { U64 over; H root; U32 len; W n[60]; } r = {0}; U32 i = 0;
  NT e = NtCreateFile(&h, rights, at(from), &io, 0, 0, 7, 1, 0x20, 0, 0); if (e) return e;
  for (; to[i]; i++) r.n[i] = to[i]; r.len = 2 * i;
  e = NtSetInformationFile(h, &io, &r, 20 + 2 * i + 2, class); NtClose(h); return e;
}
static void naming(void) {
  IS(names(AT("\\full"), 0x100080, AT("\\add\\full"), 10), DENIED); IS(names(AT("\\full"), 0x110000, AT("\\closed\\full2"), 10), DENIED); IS(names(AT("\\full"), 0x110000, AT("\\add\\full"), 10), 0);
  IS(names(AT("\\kids"), 0x110000, AT("\\add\\kids"), 10), DENIED);
  IS(names(AT("\\read"), 0x100000, AT("\\add\\link"), 11), 0); IS(names(AT("\\read"), 0x100080, AT("\\list\\link"), 11), DENIED);
}
// What a handle is good for with each right: reading, writing, flushing, locking; its attributes read
// and set; to cut the file and to delete it; sections to read, write and execute.
static void handling(void) {
  static const struct { U32 rights; char can[12]; } t[] = {
    {0x100000, "-----------"}, {0x100001, "r--l----r--"}, {0x100002, "-wfl--c----"}, {0x100004, "-wf--------"}, {0x100020, "-----------"}, {0x100080, "----q------"}, {0x100100, "-----s-----"}, {0x110000, "-------d---"}, {0x100003, "rwfl--c-rw-"}, {0x100021, "r--l----r-x"}, {ALL, "rwflqscdrwx"}};
  static const char all[] = "rwflqscdrwx"; static const U32 page[] = {2, 4, 0x20};
  for (int i = 0; i < 11; i++) {
    H h, s; U64 zero = 0, one = 1, times[5] = {0}, ten = 10; char b[64], no = 0; NT e[11];
    IS(NtCreateFile(&h, t[i].rights, at(AT("\\handle")), &io, 0, 0, 7, 1, 0x60, 0, 0), 0);
    e[0] = NtReadFile(h, 0, 0, 0, &io, b, 1, &zero, 0); e[1] = NtWriteFile(h, 0, 0, 0, &io, "0", 1, &zero, 0); e[2] = NtFlushBuffersFile(h, &io); e[3] = NtLockFile(h, 0, 0, 0, &io, &zero, &one, 0, 1, 0);
    e[4] = NtQueryInformationFile(h, &io, b, 40, 4); e[5] = NtSetInformationFile(h, &io, times, 40, 4); e[6] = NtSetInformationFile(h, &io, &ten, 8, 20); e[7] = NtSetInformationFile(h, &io, &no, 1, 13);
    for (int j = 0; j < 3; j++) { e[8 + j] = NtCreateSection(&s, 0xF001F, 0, 0, page[j], 0x8000000, h); if (!e[8 + j]) NtClose(s); }
    for (int j = 0; j < 11; j++) if ((U32)e[j] != (t[i].can[j] == all[j] ? 0 : DENIED)) { bad++; say("with %llx, %llu: %llx\n", t[i].rights, j, (U32)e[j]); }
    NtClose(h);
  }
  H d; U64 zero = 0; char b[512];
  IS(NtCreateFile(&d, 0x100003, at(AT("\\list")), &io, 0, 0, 7, 1, 0x21, 0, 0), DENIED);
  IS(NtCreateFile(&d, 0x100001, at(AT("\\list")), &io, 0, 0, 7, 1, 0x21, 0, 0), 0); IS(NtReadFile(d, 0, 0, 0, &io, b, 1, &zero, 0), REQUEST); IS(NtWriteFile(d, 0, 0, 0, &io, b, 1, &zero, 0), DENIED); IS(NtQueryDirectoryFile(d, 0, 0, 0, &io, b, 512, 1, 1, 0, 1), 0); NtClose(d);
  IS(NtCreateFile(&d, 0x100080, at(AT("\\list")), &io, 0, 0, 7, 1, 0x21, 0, 0), 0); IS(NtQueryDirectoryFile(d, 0, 0, 0, &io, b, 512, 1, 1, 0, 1), DENIED); NtClose(d);
}

void start(void) {
  out = RtlGetCurrentPeb()->params->out; H own; static GROUPS only = {1, 0, {{nobody, 0}}};
  IS(NtOpenProcessToken((H)-1, 0xF01FF, &own), 0);
  make(AT(""), 1, ALL, 0x80); make(AT("\\none"), 0, 0, 0x80); make(AT("\\read"), 0, 0x120089, 0x80); make(AT("\\write"), 0, 0x120116, 0x80); make(AT("\\full"), 0, ALL, 0x80); make(AT("\\only"), 0, ALL, 1); make(AT("\\handle"), 0, ALL, 0x80);
  make(AT("\\closed"), 1, 0, 0x80); make(AT("\\closed\\none"), 0, 0, 0x80); make(AT("\\closed\\full"), 0, ALL, 0x80);
  make(AT("\\kids"), 1, 0x1000E0, 0x80); make(AT("\\kids\\none"), 0, 0, 0x80); make(AT("\\list"), 1, 0x1000A1, 0x80); make(AT("\\list\\none"), 0, 0, 0x80); make(AT("\\add"), 1, 0x1000A2, 0x80);
  H plain = as(own, 0, medium, 2), less = as(own, 0, low, 2), told = as(own, 0, medium, 1), confined = as(own, &only, medium, 2);
  AS(less); IS(OPEN("\\full", 0x80000000), 0x120089); IS(OPEN("\\full", 0x40000000), DENIED); IS(OPEN("\\full", 0x1000000), DENIED); IS(open(AT("\\add\\low"), 0x100080, 2, 0x60), DENIED);
  AS(told); IS(OPEN("\\full", 0x80), LEVEL); IS(OPEN("\\missing", 0x80), MISSING); IS(OPEN("\\full", 0), DENIED);
  // Without the privilege to pass through directories it does not learn what is missing.
  AS(confined); IS(OPEN("\\full", 0x80), DENIED); IS(OPEN("\\missing", 0x80), DENIED); IS(OPEN("\\closed\\full", 0x80), DENIED);
  AS(plain); opening(); naming(); handling();
  AS(0); IS(OPEN("\\none", 0x10000000), ALL);
  say(bad ? "FAILED\n" : "all passed\n", 0, 0, 0);
  NtTerminateProcess((H)-1, bad);
}
