// What system libraries ask of devices, in structures with pointers and handles whose size
// depends on the program: built for 64 and for 32 bits, and the same has to come out.
typedef void *H;
typedef unsigned char B;
typedef unsigned short W;
typedef unsigned int U32;
typedef unsigned long long U64;
typedef __UINTPTR_TYPE__ P;
typedef struct { B b[16]; } GUID;
typedef struct { GUID group; U32 number; } KEY;
typedef struct { W len, max; char *s; } NAME;
typedef struct { U32 cb; void *a[3]; U32 b[8]; W c, d; void *e; H std[3]; } START;
typedef struct { H process, thread; U32 pid, tid; } MADE;
#define API __declspec(dllimport)
// KernelBase
API H GetStdHandle(U32);
API int WriteFile(H, const void *, U32, U32 *, void *);
API int WriteConsoleW(H, const void *, U32, U32 *, void *);
API int SetConsoleTitleW(const W *);
API U32 GetConsoleTitleW(W *, U32);
API int GetConsoleMode(H, U32 *);
API P VirtualQuery(void *, void *, P);
API int CloseHandle(H);
API H CreateFileW(const W *, U32, U32, void *, U32, U32, H);
API int DeleteFileW(const W *);
API int CreateProcessW(const W *, W *, void *, void *, int, U32, void *, const W *, START *, MADE *);
API U32 WaitForSingleObject(H, U32);
API int GetExitCodeProcess(H, U32 *);
API long RegCloseKey(H);
API long RegGetValueW(H, const W *, const W *, U32, U32 *, void *, U32 *);
API U32 GetLastError(void);
API void ExitProcess(U32);
// bcrypt
API long BCryptOpenAlgorithmProvider(H *, const W *, const W *, U32);
API long BCryptCloseAlgorithmProvider(H, U32);
API long BCryptHash(H, B *, U32, B *, U32, B *, U32);
API long BCryptGenRandom(H, B *, U32, U32);
API long BCryptResolveProviders(const W *, U32, const W *, const W *, U32, U32, U32 *, void **);
API long BCryptEnumContextFunctions(U32, const W *, U32, U32 *, void **);
API long BCryptEnumContextFunctionProviders(U32, const W *, U32, const W *, U32 *, void **);
API long BCryptQueryProviderRegistration(const W *, U32, U32, U32 *, void **);
API void BCryptFreeBuffer(void *);
// IPHLPAPI
API U32 GetCurrentThreadCompartmentId(void);
API U32 GetDefaultCompartmentId(void);
API U32 GetAdaptersAddresses(U32, U32, void *, void *, U32 *);
// cfgmgr32
API U32 CM_Locate_DevNodeW(U32 *, const W *, U32);
API U32 CM_Get_Child(U32 *, U32, U32);
API U32 CM_Get_Parent(U32 *, U32, U32);
API U32 CM_Get_Device_IDW(U32, W *, U32, U32);
API U32 CM_Get_Device_ID_List_SizeW(U32 *, const W *, U32);
API U32 CM_Get_Device_ID_ListW(const W *, W *, U32, U32);
API U32 CM_Enumerate_EnumeratorsW(U32, W *, U32 *, U32);
API U32 CM_Get_Device_Interface_List_SizeW(U32 *, const GUID *, const W *, U32);
API U32 CM_Get_Device_Interface_ListW(const GUID *, const W *, W *, U32, U32);
API U32 CM_Get_Device_Interface_AliasW(const W *, const GUID *, W *, U32 *, U32);
API U32 CM_Get_DevNode_PropertyW(U32, const KEY *, U32 *, void *, U32 *, U32);
API U32 CM_Get_DevNode_Registry_PropertyW(U32, U32, U32 *, void *, U32 *, U32);
API U32 CM_Get_DevNode_Status(U32 *, U32 *, U32, U32);
API U32 CM_Open_DevNode_Key(U32, U32, U32, U32, H *, U32);
API long DevGetObjects(int, U32, U32, const void *, U32, const void *, U32 *, const void **);
API void DevFreeObjects(U32, const void *);
// SspiCli
API long LsaConnectUntrusted(H *);
API long LsaLookupAuthenticationPackage(H, NAME *, U32 *);
API long LsaEnumerateLogonSessions(U32 *, U64 **);
API long LsaFreeReturnBuffer(void *);
API long LsaDeregisterLogonProcess(H);

static int bad;
static void text(const char *s) { U32 n = 0, w; while (s[n]) n++; WriteFile(GetStdHandle(-11), s, n, &w, 0); }
static void number(U32 v) { char b[12]; int i = 11; b[i] = 0; do b[--i] = "0123456789abcdef"[v & 15]; while (v >>= 4); text(b + i); }
static void check(int line, U32 got, U32 want) {
  if (got == want) return;
  bad++; text("line "); number(line / 1000 << 12 | line / 100 % 10 << 8 | line / 10 % 10 << 4 | line % 10);
  text(": "); number(got); text(" instead of "); number(want); text("\n");
}
#define IS(a, b) check(__LINE__, (U32)(a), (U32)(b))
static U32 length(const W *s) { U32 n = 0; while (s[n]) n++; return n; }
static int same(const W *a, const W *b) { while (*a && *a == *b) a++, b++; return *a == *b; }

static void cryptography(void) {
  static const B abc[] = {0xBA, 0x78, 0x16, 0xBF}; B sum[32], any[16] = {0}; H a = 0; U32 size = 0, all = 0; void *refs = 0;
  IS(BCryptOpenAlgorithmProvider(&a, L"SHA256", 0, 0), 0);
  IS(BCryptHash(a, 0, 0, (B *)"abc", 3, sum, 32), 0);
  for (int i = 0; i < 4; i++) IS(sum[i], abc[i]);
  IS(BCryptCloseAlgorithmProvider(a, 0), 0);
  IS(BCryptGenRandom(0, any, 16, 2), 0); for (int i = 0; i < 16; i++) all |= any[i]; IS(all != 0, 1);
  // The first of those who can: its interface, what it does, and its name.
  IS(BCryptResolveProviders(0, 2, L"SHA256", 0, 1, 0, &size, &refs), 0);
  if (!refs) return;
  struct { U32 n; struct { U32 interface; const W *function, *provider; } **list; } *r = refs;
  IS(r->n >= 1, 1); IS(r->list[0]->interface, 2); IS(same(r->list[0]->function, L"SHA256"), 1); IS(length(r->list[0]->provider) > 8, 1);
  BCryptFreeBuffer(refs);
  // The cipher suites of TLS, in the order of preference.
  struct { U32 n; const W **list; } *s = 0; int suite = 0; size = 0;
  IS(BCryptEnumContextFunctions(1, L"SSL", 0x10002, &size, (void **)&s), 0); if (!s) return;
  IS(s->n > 4, 1); for (U32 i = 0; i < s->n; i++) suite += same(s->list[i], L"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384");
  IS(suite, 1); BCryptFreeBuffer(s); s = 0; size = 0;
  IS(BCryptEnumContextFunctionProviders(1, 0, 0x10002, L"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", &size, (void **)&s), 0); if (!s) return;
  IS(s->n, 1); IS(same(s->list[0], L"Microsoft SSL Protocol Provider"), 1); BCryptFreeBuffer(s); s = 0; size = 0;
  // What that provider offers to programs.
  struct { U32 aliases; const W **names; struct { const W *file; U32 n; struct { U32 interface, flags, n; const W **list; } **offers; } *user, *kernel; } *p = 0;
  IS(BCryptQueryProviderRegistration(L"Microsoft SSL Protocol Provider", 1, 0x10002, &size, (void **)&p), 0); if (!p) return;
  IS(same(p->user->file, L"ncryptsslp.dll"), 1); IS(p->kernel == 0, 1); IS(p->user->n, 1); IS(p->user->offers[0]->interface, 0x10002);
  IS(p->user->offers[0]->n > 4, 1); IS(p->user->offers[0]->list[0][0], 'T'); BCryptFreeBuffer(p); p = 0; size = 0;
  IS(BCryptQueryProviderRegistration(L"Microsoft SSL Protocol Provider", 1, 1, &size, (void **)&p), (long)0xC0000225);
  IS(BCryptEnumContextFunctions(1, L"None such", 0x10002, &size, (void **)&s), (long)0xC0000225);
}

static void network(void) {
  static unsigned long long all[1024]; U32 size = 0;
  IS(GetDefaultCompartmentId(), 1); IS(GetCurrentThreadCompartmentId(), 1);
  // There is only the loopback interface.
  IS(GetAdaptersAddresses(0, 0, 0, 0, &size), 111); size = sizeof all;
  IS(GetAdaptersAddresses(0, 0, 0, (void *)all, &size), 0); IS(((U32 *)all)[1], 1); IS(*(void **)(all + 1) == 0, 1);
}

static void devices(void) {
  static W all[4096], name[256], other[256]; static B data[512];
  static const KEY id = {{{0xC8, 0x4F, 0xC3, 0x78, 0x4A, 0x10, 0xCA, 0x4A, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57}}, 256};
  U32 root = 0, child = 0, up = 0, n = 0, type = 0, size, status = 0, problem = 1; H key = 0;
  IS(CM_Locate_DevNodeW(&root, 0, 0), 0); IS(CM_Get_Device_IDW(root, name, 256, 0), 0); IS(same(name, L"HTREE\\ROOT\\0"), 1);
  IS(CM_Get_Child(&child, root, 0), 0); IS(CM_Get_Device_IDW(child, name, 256, 0), 0);
  IS(CM_Get_Parent(&up, child, 0), 0); IS(up, root);
  IS(CM_Locate_DevNodeW(&up, L"ROOT\\NOTHING\\0000", 0), 0xD);
  IS(CM_Get_Device_ID_List_SizeW(&n, 0, 0), 0); IS(n > 2 && n < 4096, 1); IS(CM_Get_Device_ID_ListW(0, all, 4096, 0), 0);
  U32 count = 0, seen = 0; for (W *s = all; *s; s += length(s) + 1) count++, seen |= same(s, name);
  IS(count > 1, 1); IS(seen, 1);
  // Only those of the first one's kind.
  W *end = other; for (W *s = name; *s && *s != '\\'; s++) *end++ = *s;
  *end = 0;
  IS(CM_Get_Device_ID_ListW(other, all, 4096, 1), 0); n = 0; for (W *s = all; *s; s += length(s) + 1) n++; IS(n >= 1 && n <= count, 1);
  IS(CM_Get_DevNode_Status(&status, &problem, child, 0), 0); IS(problem, 0); IS(status & 8, 8);
  size = sizeof data; IS(CM_Get_DevNode_PropertyW(child, &id, &type, data, &size, 0), 0); IS(type, 0x12); IS(size, 2 * length(name) + 2);
  // Its maker is told if the setup of devices has written it down, which it has not in an image that is new.
  static W key_of[300] = L"SYSTEM\\CurrentControlSet\\Enum\\"; U32 made = 0; end = key_of + length(key_of); for (W *s = name; *s; s++) *end++ = *s;
  int known = !RegGetValueW((H)(long long)(int)0x80000002, key_of, L"Mfg", 0xFFFF, 0, 0, &made);
  size = sizeof data; IS(CM_Get_DevNode_Registry_PropertyW(child, 0xC, &type, data, &size, 0), known ? 0 : 0x25);
  IS(CM_Open_DevNode_Key(child, 0x20019, 0, 1, &key, 0), 0); IS(key != 0, 1); if (key) IS(RegCloseKey(key), 0);
  // Keyboards, mice, disks, volumes: what is there is the same by each way to ask.
  static const GUID kinds[] = {
    {{0xAD, 0x1D, 0x4D, 0x88, 0xA0, 0xD2, 0xD1, 0x11, 0xA5, 0xC5, 0x00, 0xC0, 0x4F, 0xB9, 0x51, 0xED}},
    {{0x0D, 0x63, 0xF5, 0x53, 0xBF, 0xB6, 0xD0, 0x11, 0x94, 0xF2, 0x00, 0xA0, 0xC9, 0x1E, 0xFB, 0x8B}},
  };
  for (int i = 0; i < 2; i++) {
    IS(CM_Get_Device_Interface_List_SizeW(&n, &kinds[i], 0, 0), 0); IS(n >= 1, 1);
    IS(CM_Get_Device_Interface_ListW(&kinds[i], 0, all, 4096, 0), 0);
    if (!*all) continue;
    size = 256; IS(CM_Get_Device_Interface_AliasW(all, &kinds[i], other, &size, 0), 0); IS(same(all, other), 1);
  }
  const void *found = 0; n = 0;
  IS(DevGetObjects(3, 0, 0, 0, 0, 0, &n, &found), 0); IS(n >= count, 1); if (found) DevFreeObjects(n, found);
}

static void security(void) {
  H h = 0; char word[] = "Negotiate"; NAME n = {9, 10, word}; U32 id = -1, count = 0; U64 *sessions = 0;
  struct { void *base, *from; U32 how; P size; U32 state, protect, type, more; } m = {0};
  IS(LsaConnectUntrusted(&h), 0); IS(LsaLookupAuthenticationPackage(h, &n, &id), 0); IS(id != -1, 1);
  IS(LsaEnumerateLogonSessions(&count, &sessions), 0); IS(count >= 1, 1);
  // The memory of an answer is given back.
  IS(VirtualQuery(sessions, &m, sizeof m) != 0, 1); IS(LsaFreeReturnBuffer(sessions), 0);
  IS(LsaDeregisterLogonProcess(h), 0);
}

static void console(void) {
  W title[32]; U32 n = 0, mode = 0; H out = GetStdHandle(-11);
  IS(GetConsoleMode(out, &mode), 1); IS(WriteConsoleW(out, L"  wide\n", 7, &n, 0), 1); IS(n, 7);
  IS(SetConsoleTitleW(L"libraries"), 1); IS(GetConsoleTitleW(title, 32), 9); IS(same(title, L"libraries"), 1);
}

// A command file is run by its interpreter.
static void commands(void) {
  static W file[] = L"C:\\bits.cmd", line[] = L"C:\\bits.cmd 7"; static START s = {sizeof s}; MADE m = {0}; U32 n = 0, code = 0;
  H h = CreateFileW(file, 0x40000000, 0, 0, 2, 0, 0); IS(h != (H)-1, 1); IS(WriteFile(h, "@exit %1", 8, &n, 0), 1); CloseHandle(h);
  IS(CreateProcessW(0, line, 0, 0, 0, 0, 0, 0, &s, &m), 1); IS(WaitForSingleObject(m.process, 10000), 0);
  IS(GetExitCodeProcess(m.process, &code), 1); IS(code, 7); IS(DeleteFileW(file), 1);
}

void start(void) {
#define RUN(f) text(#f "\n"), f()
  RUN(cryptography); RUN(network); RUN(devices); RUN(security); RUN(commands); RUN(console);
  if (bad) text("FAILED\n"); else text("all passed\n");
  ExitProcess(bad);
}
