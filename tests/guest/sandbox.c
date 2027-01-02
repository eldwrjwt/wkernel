// What a process like that of a browser's pages can reach: its token has no privilege, no group that
// gives it anything, and is good only for what nobody may have as well; it is trusted least, and
// alone in its job. Windows 11 refuses it all of this, though everybody may do it.
typedef void *H;
typedef unsigned int U32;
typedef unsigned short W;
typedef unsigned long long U64;
typedef int NT;
typedef struct { W len, max; const W *s; } USTR;
typedef struct { U64 a, b; } IOSB;
typedef struct { void *sid; U64 attributes; } WHO;
typedef struct { U32 n, pad; WHO who[2]; } GROUPS;
typedef struct { U32 len, level; char tracking, effective; } QOS;
typedef struct { unsigned char revision, zero; W control; void *owner, *group, *sacl, *dacl; } SD;
typedef struct { U64 len; H root; USTR *name; U64 flags; SD *sd; QOS *qos; } OA;
typedef struct { U32 n; struct { U32 id, high, attributes; } p[1]; } RIGHTS;
typedef struct { char pad[0x20]; H in, out; char p2[0x60 - 0x30]; USTR image, cmd; } PARAMS;
typedef struct { char pad[0x20]; PARAMS *params; } PEB;
typedef struct { U64 len; H process, thread; U64 cid[2]; char image[0x80]; } MADE;
#define API __declspec(dllimport)
API NT NtWriteFile(H, H, void *, void *, IOSB *, const void *, U32, void *, void *);
API NT RtlAdjustPrivilege(U32, char, char, char *);
API NT NtCreateToken(H *, U32, OA *, U32, U64 *, U64 *, WHO *, void *, void *, void *, void *, void *, void *);
API NT NtFilterToken(H, U32, void *, void *, void *, H *);
API NT NtDuplicateToken(H, U32, OA *, U32, U32, H *);
API NT NtSetInformationToken(H, U32, void *, U32);
API NT NtOpenProcessToken(H, U32, H *);
API NT NtSetInformationThread(H, U32, void *, U32);
API NT NtQueryInformationProcess(H, U32, void *, U32, U32 *);
API NT NtCreateJobObject(H *, U32, OA *);
API NT NtSetInformationJobObject(H, U32, void *, U32);
API NT NtAssignProcessToJobObject(H, H);
API NT NtOpenProcess(H *, U32, OA *, U64 *);
API NT NtGetNextProcess(H, U32, U32, U32, H *);
API NT NtCreateEvent(H *, U32, OA *, U32, U32);
API NT NtOpenEvent(H *, U32, OA *);
API NT NtOpenSection(H *, U32, OA *);
API NT NtCreateSection(H *, U32, OA *, U64 *, U32, U32, H);
API NT NtOpenDirectoryObject(H *, U32, OA *);
API NT NtOpenSymbolicLinkObject(H *, U32, OA *);
API NT NtAlpcCreatePort(H *, OA *, void *);
API NT NtAlpcConnectPort(H *, USTR *, OA *, void *, U32, void *, void *, void *, void *, void *, U64 *);
API NT NtCreateKey(H *, U32, OA *, U32, USTR *, U32, U32 *);
API NT NtOpenKeyEx(H *, U32, OA *, U32);
API NT NtCreateFile(H *, U32, OA *, IOSB *, U64 *, U32, U32, U32, U32, void *, U32);
API NT NtOpenFile(H *, U32, OA *, IOSB *, U32, U32);
API NT NtCreateNamedPipeFile(H *, U32, OA *, IOSB *, U32, U32, U32, U32, U32, U32, U32, U32, U32, long long *);
API NT NtQueryAttributesFile(OA *, void *);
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
enum { DENIED = 0xC0000022, MISSING = 0xC0000034, PORT = 0x102, DONE = 0x8000001A };
static H out; static PEB *peb; static int bad;
static void say(const char *f, U64 a, U64 b, U64 c) {
  char s[200]; IOSB io; int n = _snprintf(s, sizeof s, f, a, b, c);
  NtWriteFile(out, 0, 0, 0, &io, s, n, 0, 0);
}
static void check(int line, U64 got, U64 want) { if (got != want) { bad++; say("line %llu: %llx, not %llx\n", line, got, want); } }
#define IS(a, b) check(__LINE__, (U32)(a), (U32)(b))

static U32 user[] = {0x501, 0x05000000, 21, 1, 2, 3, 1001}, everyone[] = {0x101, 0x01000000, 0}, nobody[] = {0x101, 0, 0};
static U32 medium[] = {0x101, 0x10000000, 0x2000}, untrusted[] = {0x101, 0x10000000, 0};
static QOS full = {12, 2, 0, 0};
static NT act(H token) { return NtSetInformationThread(HERE, 5, &token, 8); }

// What everybody may do with what the system makes for this.
static U32 list[] = {2 | 28 << 16, 1, 20 << 16, 1 << 28, 0x101, 0x01000000, 0};
static U32 least[] = {2 | 28 << 16, 1, 0x11 | 20 << 16, 1, 0x101, 0x10000000, 0};
static SD open = {1, 0, 0x14, 0, 0, least, list};
static OA *at(const W *name) {
  static USTR n; static OA a; W k = 0; while (name[k]) k++;
  n = (USTR){2 * k, 2 * k, name}; a = (OA){48, 0, &n, 0x40, &open, &full}; return &a;
}
static NT joins(const W *port) {
  H h; long long soon = -1000000; USTR n = *at(port)->name;
  return NtAlpcConnectPort(&h, &n, 0, 0, 0x20000, 0, 0, 0, 0, 0, (U64 *)&soon);
}

// `want`: what opening anything comes to.
static void reach(U64 parent, U32 want) {
  H h; IOSB io; U64 about[5]; OA none = {48}; U32 d; U64 id[2] = {parent, 0};
  static const U32 rights[] = {0x1000, 0x400, 0x10, 0x20, 8, 2, 0x40, 1, 0x100000, 0x2000000};
  for (U32 i = 0; i < 10; i++) IS(NtOpenProcess(&h, rights[i], &none, id), DENIED);
  IS(NtOpenProcessToken(ME, 8, &h), want); IS(NtOpenProcessToken(ME, 2, &h), want);
  IS(NtOpenEvent(&h, 0x100000, at(L"\\sandbox-event")), want); IS(NtOpenEvent(&h, 2, at(L"\\sandbox-event")), want);
  IS(NtOpenSection(&h, 4, at(L"\\sandbox-section")), want); IS(NtOpenSection(&h, 2, at(L"\\sandbox-section")), want);
  IS(NtOpenDirectoryObject(&h, 1, at(L"\\")), want); IS(NtOpenSymbolicLinkObject(&h, 1, at(L"\\GLOBAL??\\C:")), want);
  IS(joins(L"\\sandbox-port"), want ? want : PORT);
  IS(NtOpenFile(&h, 0x120089, at(L"\\??\\C:\\sandbox\\file"), &io, 7, 0x20), want); IS(NtOpenFile(&h, 0x120116, at(L"\\??\\C:\\sandbox\\file"), &io, 7, 0x20), want); IS(NtOpenFile(&h, 0x10000, at(L"\\??\\C:\\sandbox\\file"), &io, 7, 0), want);
  IS(NtOpenFile(&h, 0x100001, at(L"\\??\\C:\\sandbox"), &io, 7, 0x21), want); IS(NtQueryAttributesFile(at(L"\\??\\C:\\sandbox\\file"), about), want);
  IS(NtCreateFile(&h, 0x100080, at(want ? L"\\??\\C:\\sandbox\\new" : L"\\??\\C:\\sandbox\\first"), &io, 0, 0x80, 7, 2, 0x60, 0, 0), want);
  IS(NtOpenFile(&h, 0x100001, at(L"\\Device\\Null"), &io, 7, 0x20), want); IS(NtOpenFile(&h, 0x100001, at(L"\\Device\\KsecDD"), &io, 7, 0x20), want); IS(NtOpenFile(&h, 0x100080, at(L"\\Device\\DeviceApi\\CMApi"), &io, 7, 0x20), want);
  IS(NtOpenFile(&h, 0x100080, at(L"\\??\\C:"), &io, 7, 0x20), want); IS(NtOpenFile(&h, 0x100080, at(L"\\??\\PhysicalDrive0"), &io, 7, 0x20), want);
  IS(NtOpenFile(&h, 0x100080, at(L"\\Device\\NamedPipe\\"), &io, 7, 0x20), want); IS(NtOpenFile(&h, 0x120089, at(L"\\Device\\NamedPipe\\sandbox"), &io, 7, 0x20), want);
  if (want) IS(NtOpenKeyEx(&h, 0x20019, at(L"\\Registry\\Machine\\Software"), 0), want);
  IS(NtOpenKeyEx(&h, 0x20019, at(L"\\Registry\\Machine\\Software\\sandbox"), 0), want); IS(NtOpenKeyEx(&h, 6, at(L"\\Registry\\Machine\\Software\\sandbox"), 0), want);
  IS(NtCreateKey(&h, 6, at(L"\\Registry\\Machine\\Software\\sandbox\\new"), 0, 0, 1, &d), want);
}
static void within(void) {
  U64 basic[6]; U32 n; H h = 0, next; IS(NtQueryInformationProcess(ME, 0, basic, 48, &n), 0);
  reach(basic[5], 0);
  IS(act(0), 0);
  reach(basic[5], DENIED);
  IS(NtCreateEvent(&h, 0x1F0003, at(L"\\sandbox-new"), 0, 0), DENIED); IOSB io; long long wait = -500000;
  IS(NtCreateNamedPipeFile(&h, 0xC0100000, at(L"\\Device\\NamedPipe\\sandbox-new"), &io, 3, 2, 0x20, 0, 0, 0, 1, 512, 512, &wait), DENIED);
  // It sees itself at most.
  for (h = 0; !NtGetNextProcess(h, 0x1000, 0, 0, &next); h = next) { IS(NtQueryInformationProcess(next, 0, basic, 48, &n), 0); U64 id = basic[4]; IS(NtQueryInformationProcess(ME, 0, basic, 48, &n), 0); IS(id, basic[4]); }
  NtTerminateProcess(ME, bad);
}

static NT child(H token, MADE *m) {
  static const W path[] = L"\\??\\C:\\sandbox.exe", line[] = L"sandbox.exe child"; void *params = 0;
  USTR image = {sizeof path - 2, sizeof path, path}, dos = {sizeof path - 10, sizeof path - 8, path + 4}, cmd = {sizeof line - 2, sizeof line, line};
  m->len = sizeof *m;
  IS(RtlCreateProcessParametersEx(&params, &dos, 0, 0, &cmd, 0, 0, 0, 0, 0, 1), 0);
  ((PARAMS *)params)->out = out;
  return RtlCreateUserProcess(&image, 0x40, params, 0, 0, 0, 1, 0, token, m);
}

void start(void) {
  peb = RtlGetCurrentPeb(); out = peb->params->out;
  if (peb->params->cmd.len == sizeof L"sandbox.exe child" - 2) within();
  static GROUPS in = {2, 0, {{everyone, 7}, {medium, 0x60}}}, deny = {2, 0, {{everyone, 0}, {user, 0}}}, only = {1, 0, {{nobody, 0}}}, both = {2, 0, {{everyone, 0}, {user, 0}}};
  static RIGHTS none = {1, {{23, 0, 3}}}; static char source[16] = "test"; static OA plain = {48, 0, 0, 0, 0, &full};
  IOSB io; H his, begin, first, last, h, job; MADE m; char was; U32 d, limit[36] = {0}; U64 now[6], logon = 77, never = ~0ull >> 1, size = 4096; WHO who = {user, 0}, label = {untrusted, 0x20}; void *owner = user, *acl = list;
  IS(RtlAdjustPrivilege(2, 1, 0, &was), 0);
  IS(NtCreateToken(&his, ALL, &plain, 1, &logon, &never, &who, &in, &none, &owner, &owner, &acl, source), 0);
  // What it acts as first has to be as little as its own in these.
  IS(NtFilterToken(his, 1, 0, 0, &both, &begin), 0); IS(NtSetInformationToken(begin, 25, &label, 16), 0); IS(NtDuplicateToken(begin, ALL, &plain, 0, 2, &first), 0);
  IS(NtFilterToken(his, 0, &deny, &none, &only, &last), 0); IS(NtSetInformationToken(last, 25, &label, 16), 0);
  IS(NtCreateEvent(&h, 0x1F0003, at(L"\\sandbox-event"), 0, 0), 0); IS(NtCreateSection(&h, 0xF001F, at(L"\\sandbox-section"), &size, 4, 0x8000000, 0), 0);
  IS(NtAlpcCreatePort(&h, at(L"\\sandbox-port"), 0), 0); IS(NtCreateKey(&h, 0xF003F, at(L"\\Registry\\Machine\\Software\\sandbox"), 0, 0, 1, &d), 0);
  IS(NtCreateFile(&h, 0x100080, at(L"\\??\\C:\\sandbox"), &io, 0, 0x80, 7, 2, 0x21, 0, 0), 0); IS(NtCreateFile(&h, 0x100080, at(L"\\??\\C:\\sandbox\\file"), &io, 0, 0x80, 7, 2, 0x60, 0, 0), 0);
  long long wait = -500000; IS(NtCreateNamedPipeFile(&h, 0xC0100000, at(L"\\Device\\NamedPipe\\sandbox"), &io, 3, 2, 0x20, 0, 0, 0, 1, 512, 512, &wait), 0);
  IS(NtDuplicateObject(ME, out, ME, &out, 0, 2, 2), 0);
  // It starts as somebody who can, until all is loaded.
  IS(child(last, &m), 0); IS(NtSetInformationThread(m.thread, 5, &first, 8), 0);
  limit[4] = 0x2008; limit[10] = 1;
  IS(NtCreateJobObject(&job, 0x1F001F, 0), 0); IS(NtSetInformationJobObject(job, 9, limit, 144), 0); IS(NtAssignProcessToJobObject(job, m.process), 0);
  IS(NtResumeThread(m.thread, 0), 0); IS(NtWaitForSingleObject(m.process, 0, 0), 0);
  IS(NtQueryInformationProcess(m.process, 0, now, 48, &d), 0); IS(now[0], 0);
  say(bad ? "FAILED\n" : "all passed\n", 0, 0, 0);
  NtTerminateProcess(ME, bad);
}
