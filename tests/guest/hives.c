// Who may load and unload hives, and what becomes of one whose keys are open. Windows 11 gives the
// same answers to an administrator.
typedef void *H;
typedef unsigned int U32;
typedef unsigned short W;
typedef unsigned long long U64;
typedef int NT;
typedef struct { W len, max; const W *s; } USTR;
typedef struct { U64 a, b; } IOSB;
typedef struct { U64 len; H root; USTR *name; U64 flags; void *sd, *qos; } OA;
typedef struct { char pad[0x20]; H in, out; } PARAMS;
typedef struct { char pad[0x20]; PARAMS *params; } PEB;
#define API __declspec(dllimport)
API NT NtWriteFile(H, H, void *, void *, IOSB *, const void *, U32, void *, void *);
API NT RtlAdjustPrivilege(U32, char, char, char *);
API NT NtLoadKey(OA *, OA *);
API NT NtLoadKey2(OA *, OA *, U32);
API NT NtLoadKeyEx(OA *, OA *, U32, H, H, U32, H *, IOSB *);
API NT NtUnloadKey(OA *);
API NT NtUnloadKey2(OA *, U32);
API NT NtUnloadKeyEx(OA *, H);
API NT NtOpenKey(H *, U32, OA *);
API NT NtCreateKey(H *, U32, OA *, U32, USTR *, U32, U32 *);
API NT NtDeleteKey(H);
API NT NtQueryKey(H, U32, void *, U32, U32 *);
API NT NtSetValueKey(H, USTR *, U32, U32, const void *, U32);
API NT NtNotifyChangeKey(H, H, void *, void *, IOSB *, U32, char, void *, U32, char);
API NT NtCreateEvent(H *, U32, OA *, U32, U32);
API NT NtWaitForSingleObject(H, char, U64 *);
API NT NtTerminateProcess(H, NT);
API NT NtClose(H);
API PEB *RtlGetCurrentPeb(void);
API int _snprintf(char *, U64, const char *, ...);

enum { LACKS = 0xC0000061, DENIED = 0xC0000022, BAD = 0xC000000D, OPEN = 0xC0000121, LATE = 0xC0000189, UNLOADED = 0xC0000425, DELETED = 0xC000017C, MISSING = 0xC0000034, NO_HANDLE = 0xC0000008, PENDING = 0x103, TIMEOUT = 0x102, ALL = 0xF003F, RESTORE = 18 };
static H out; static int bad;
static void say(const char *f, U64 a, U64 b, U64 c) {
  char s[200]; IOSB io; int n = _snprintf(s, sizeof s, f, a, b, c);
  NtWriteFile(out, 0, 0, 0, &io, s, n, 0, 0);
}
static void check(int line, U64 got, U64 want) { if (got != want) { bad++; say("line %llu: %llx, not %llx\n", line, got, want); } }
#define IS(a, b) check(__LINE__, (U32)(a), (U32)(b))

static OA *at(const W *name) {
  static USTR n[4]; static OA a[4]; static U32 i; W k = 0;
  while (name[k]) k++;
  i = (i + 1) % 4; n[i] = (USTR){2 * k, 2 * k, name}; a[i] = (OA){48, 0, n + i, 0x40, 0, 0};
  return a + i;
}
static OA *of(H key) { OA *a = at(L""); a->root = key; return a; }
#define KEY L"\\REGISTRY\\USER\\hives test"
#define FILE L"\\??\\C:\\hives.dat"
#define OTHER L"\\??\\C:\\hives2.dat"
#define SYSTEMS L"\\REGISTRY\\MACHINE\\SOFTWARE"
static H open(const W *name) { H h = 0; IS(NtOpenKey(&h, ALL, at(name)), 0); return h; }
static H make(const W *name) { H h = 0; U32 how; IS(NtCreateKey(&h, ALL, at(name), 0, 0, 0, &how), 0); return h; }
static NT there(void) { H h; NT e = NtOpenKey(&h, 1, at(KEY)); if (e >= 0) NtClose(h); return e; }
static NT about(H h) { char b[512]; U32 n; return NtQueryKey(h, 0, b, sizeof b, &n); }
static NT set(H h) { U32 v = 7; return NtSetValueKey(h, at(L"v")->name, 0, 4, &v, 4); }
static NT told(H event) { U64 now = 0; return NtWaitForSingleObject(event, 0, &now); }
static H app(void) { H h = 0; IS(NtLoadKeyEx(at(L"\\REGISTRY\\A\\hives test"), at(OTHER), 0x10, 0, 0, ALL, &h, 0), 0); return h; }

static void without_privilege(void) {
  char was; IS(RtlAdjustPrivilege(RESTORE, 0, 0, &was), 0);
  IS(NtLoadKey(at(KEY), at(FILE)), LACKS); IS(NtLoadKey2(at(KEY), at(FILE), 0), LACKS); IS(NtLoadKeyEx(at(KEY), at(FILE), 0, 0, 0, 0, 0, 0), LACKS);
  IS(NtUnloadKey(at(KEY)), LACKS); IS(NtUnloadKey2(at(KEY), 1), LACKS); IS(NtUnloadKeyEx(at(KEY), 0), LACKS); IS(NtUnloadKey(at(SYSTEMS)), LACKS);
  // A hive of its own takes none.
  H h = app(); IS(NtUnloadKey(of(h)), LACKS); IS(NtUnloadKey2(of(h), 1), LACKS); IS(about(h), 0); IS(NtClose(h), 0);
  IS(RtlAdjustPrivilege(RESTORE, 1, 0, &was), 0); IS(was, 0);
}
static void unused(void) {
  IS(NtLoadKey(at(KEY), at(FILE)), 0); IS(NtLoadKey(at(KEY), at(FILE)), 0); IS(NtLoadKey(at(KEY), at(OTHER)), DENIED);
  H h = open(KEY), sub = make(KEY L"\\sub");
  IS(NtUnloadKey(at(KEY)), OPEN); IS(NtUnloadKey2(at(KEY), 0), OPEN); IS(NtUnloadKey(of(h)), OPEN); IS(NtUnloadKey2(at(KEY), 2), BAD); IS(NtUnloadKey(at(KEY L"\\sub")), BAD);
  IS(NtClose(h), 0); IS(NtUnloadKey(at(KEY)), OPEN); IS(NtDeleteKey(sub), 0); IS(NtUnloadKey(at(KEY)), OPEN);
  IS(NtClose(sub), 0); IS(NtUnloadKey(at(KEY)), 0); IS(there(), MISSING); IS(NtUnloadKey(at(KEY)), BAD);
  IS(NtUnloadKey(at(SYSTEMS)), DENIED);
}
static void forced(void) {
  IOSB io = {7}; H e; IS(NtCreateEvent(&e, 0x1F0003, 0, 0, 0), 0);
  IS(NtLoadKey(at(KEY), at(FILE)), 0); H h = open(KEY), sub = make(KEY L"\\sub"), none;
  IS(NtNotifyChangeKey(sub, e, 0, 0, &io, 4, 0, 0, 0, 1), PENDING); IS(NtUnloadKey2(at(KEY), 1), 0); IS(told(e), 0); IS(io.a, 0x10B);
  IS(about(h), UNLOADED); IS(set(h), UNLOADED); OA below = *at(L"sub"); below.root = h; IS(NtOpenKey(&none, 1, &below), UNLOADED);
  IS(NtUnloadKey(of(h)), UNLOADED); IS(NtNotifyChangeKey(h, e, 0, 0, &io, 4, 0, 0, 0, 1), DELETED); IS(NtDeleteKey(sub), 0); IS(there(), MISSING);
  // Loaded again it has nothing to do with the old keys.
  IS(NtLoadKey(at(KEY), at(FILE)), 0); IS(about(h), UNLOADED); IS(NtUnloadKey(at(KEY)), 0);
  IS(NtClose(h), 0); IS(NtClose(sub), 0); IS(NtClose(e), 0);
}
static void later(void) {
  H e; IS(NtCreateEvent(&e, 0x1F0003, 0, 0, 1), 0);
  IS(NtLoadKey(at(KEY), at(FILE)), 0); IS(NtUnloadKeyEx(at(KEY), (H)0x77770), NO_HANDLE); IS(there(), 0);
  // At once: the caller needs no event.
  IS(NtUnloadKeyEx(at(KEY), e), 0); IS(told(e), TIMEOUT); IS(there(), MISSING);
  IS(NtLoadKey(at(KEY), at(FILE)), 0); H h = open(KEY), sub = make(KEY L"\\sub");
  IS(NtUnloadKeyEx(at(KEY), e), PENDING); IS(told(e), TIMEOUT); IS(about(h), 0); IS(set(h), 0); IS(there(), 0);
  IS(NtUnloadKey(at(KEY)), LATE); IS(NtUnloadKey2(at(KEY), 1), LATE); IS(NtUnloadKeyEx(at(KEY), 0), LATE);
  // Loaded again it stays, until somebody asks anew.
  IS(NtLoadKey(at(KEY), at(FILE)), 0); IS(NtUnloadKeyEx(at(KEY), e), PENDING);
  IS(NtClose(h), 0); IS(told(e), TIMEOUT); IS(there(), 0); IS(NtClose(sub), 0); IS(told(e), 0); IS(there(), MISSING);
  // What was written meanwhile is kept.
  IS(NtLoadKey(at(KEY), at(FILE)), 0); h = open(KEY); char b[64]; U32 n; IS(NtQueryKey(h, 2, b, sizeof b, &n), 0); IS(*(U32 *)(b + 32), 1);
  IS(NtUnloadKeyEx(at(KEY), 0), PENDING); IS(NtClose(h), 0); IS(there(), MISSING); IS(NtClose(e), 0);
}
// These go by themselves, and earlier only by force.
static void of_programs(void) {
  H h = app(); IS(NtUnloadKey(of(h)), LATE); IS(NtUnloadKeyEx(of(h), 0), LATE); IS(NtUnloadKey2(of(h), 0), LATE); IS(about(h), 0);
  IS(NtUnloadKey2(of(h), 1), 0); IS(about(h), UNLOADED); IS(NtClose(h), 0);
  h = app(); IS(NtUnloadKey2(at(L"\\REGISTRY\\A\\hives test"), 1), DENIED); IS(NtClose(h), 0);
}
void start(void) {
  out = RtlGetCurrentPeb()->params->out;
  without_privilege(); unused(); forced(); later(); of_programs();
  say(bad ? "%llu FAILED\n" : "all passed\n", bad, 0, 0);
  NtTerminateProcess((H)-1, bad);
}
