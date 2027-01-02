// Software devices, through the system's own libraries, and a query that is told of them.
typedef void *H;
typedef unsigned int U32;
typedef unsigned long long U64;
typedef unsigned short W;
typedef struct { U32 a; W b, c; unsigned char d[8]; } GUID;
typedef struct { GUID group; U32 number, store; const W *language; U32 type, size; void *data; } PROPERTY;
typedef struct { U32 size, pad; const W *id, *hardware, *compatible; const GUID *container; U32 flags, pad2; const W *description, *location; void *security; } INFO;
typedef struct { U32 action, pad, kind, pad2; const W *name; U32 count, pad3; PROPERTY *all; } CHANGE;
#define API __declspec(dllimport)
API int SwDeviceCreate(const W *, const W *, const INFO *, U32, const PROPERTY *, void (*)(H, int, void *, const W *), void *, H *);
API void SwDeviceClose(H);
API int SwDevicePropertySet(H, U32, const PROPERTY *);
API int SwDeviceInterfaceRegister(H, const GUID *, const W *, U32, const PROPERTY *, int, W **);
API int SwDeviceInterfaceSetState(H, const W *, int);
API int SwDeviceSetLifetime(H, int);
API int SwDeviceGetLifetime(H, int *);
API int DevCreateObjectQuery(U32, U32, U32, void *, U32, void *, void (*)(H, void *, CHANGE *), void *, H *);
API void DevCloseObjectQuery(H);
API U32 CM_Locate_DevNodeW(U32 *, const W *, U32);
API U32 CM_Get_DevNode_Status(U32 *, U32 *, U32, U32);
API U32 CM_Get_DevNode_PropertyW(U32, const void *, U32 *, void *, U32 *, U32);
API U32 CM_Get_DevNode_Property_Keys(U32, void *, U32 *, U32);
API U32 CM_Get_First_Log_Conf(H *, U32, U32);
API void Sleep(U32);
API H CreateEventW(void *, int, int, const W *);
API int SetEvent(H);
API U32 WaitForSingleObject(H, U32);
API void ExitProcess(U32);
API H GetStdHandle(U32);
API int WriteFile(H, const void *, U32, U32 *, void *);

static int bad;
static void text(const char *s) { U32 n = 0, w; while (s[n]) n++; WriteFile(GetStdHandle(-11), s, n, &w, 0); }
static void hex(U64 v) { char b[19]; int i = 18; b[i] = 0; do b[--i] = "0123456789abcdef"[v & 15]; while (v >>= 4); text(b + i); }
static void check(int line, U64 got, U64 want) {
  if (got == want) return;
  bad++; text("line 0x"); hex(line); text(": "); hex(got); text(", not "); hex(want); text("\r\n");
}
#define IS(a, b) check(__LINE__, (U64)(a), (U64)(b))
static int same(const W *a, const W *b) { while (*a && *a == *b) a++, b++; return *a == *b; }

static H made, told;
static int result;
static W name[200];
static void done(H h, int r, void *context, const W *id) {
  result = r; int i = 0;
  if (id) for (; id[i]; i++) name[i] = id[i];
  name[i] = 0; IS(context, 5); SetEvent(made);
}
static volatile U32 actions[16], count;
static void change(H q, void *context, CHANGE *c) {
  const W *want = L"SWD\\TEST\\One"; int i = 0;
  // The state of the query is no object.
  if (c->action) { while (want[i] && c->name[i] == want[i]) i++; if (want[i]) return; }
  actions[count++] = c->action; SetEvent(told);
}
static const GUID class = {0x12345678, 0x9ABC, 0xDEF0, {1, 2, 3, 4, 5, 6, 7, 8}};
static const GUID own = {1, 2, 3, {4}}, general = {0xA45C254E, 0xDF1C, 0x4EFD, {0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0}};
#define ROOT L"HTREE\\ROOT\\0"
static int make(INFO *i, U32 n, PROPERTY *p, H *h) {
  result = 1;
  int r = SwDeviceCreate(L"TEST", ROOT, i, n, p, done, (void *)5, h);
  if (r >= 0) IS(WaitForSingleObject(made, 5000), 0);
  return r;
}
static void wait(int line, U32 n, U32 action) {
  while (count < n && !WaitForSingleObject(told, 5000)) ;
  check(line, count, n); check(line, actions[n - 1], action);
}
#define WAIT(n, a) wait(__LINE__, n, a)

void start(void) {
  INFO info = {sizeof info, 0, L"One", L"Test\\Hard\0B\0", 0, 0, 6, 0, L"A device", L"Here", 0};
  U32 value = 7, node, status, problem, type, size; H h, twin, q; W *link = 0, b[64]; int life = 9;
  PROPERTY p = {own, 2, 0, 0, 7, 4, &value};
  struct { GUID g; U32 n; } key = {own, 2}, about = {general, 2};
  made = CreateEventW(0, 0, 0, 0); told = CreateEventW(0, 0, 0, 0);
  // Devices, with changes and all properties.
  IS(DevCreateObjectQuery(3, 3, 0, 0, 0, 0, change, 0, &q), 0);
  WAIT(1, 0);
  IS(CM_Locate_DevNodeW(&node, L"SWD\\TEST\\One", 0), 0xD);
  IS(make(&info, 1, &p, &h), 0); IS(result, 0); IS(same(name, L"SWD\\TEST\\One"), 1);
  WAIT(2, 1);
  IS(CM_Locate_DevNodeW(&node, name, 0), 0);
  IS(CM_Get_DevNode_Status(&status, &problem, node, 0), 0); IS(status & 0x408, 8); IS(problem, 0);
  size = 4; IS(CM_Get_DevNode_PropertyW(node, &key, &type, &value, &size, 0), 0); IS(type, 7); IS(value, 7);
  // Setup may have made it the friendly name already.
  size = sizeof b; IS(CM_Get_DevNode_PropertyW(node, &about, &type, b, &size, 0), 0);
  about.n = 14; if (!same(b, L"A device")) { size = sizeof b; IS(CM_Get_DevNode_PropertyW(node, &about, &type, b, &size, 0), 0); IS(same(b, L"A device"), 1); }
  // No two with one name.
  IS((U32)make(&info, 0, 0, &twin), 0x800700B7);
  value = 8; IS(SwDevicePropertySet(h, 1, &p), 0); value = 0;
  size = 4; IS(CM_Get_DevNode_PropertyW(node, &key, &type, &value, &size, 0), 0); IS(value, 8);
  WAIT(3, 2);
  IS(SwDeviceInterfaceRegister(h, &class, L"ref", 1, &p, 1, &link), 0);
  IS(link && same(link, L"\\\\?\\SWD#TEST#One#{12345678-9abc-def0-0102-030405060708}\\ref"), 1);
  IS(SwDeviceInterfaceSetState(h, link, 0), 0);
  IS(SwDeviceInterfaceSetState(h, L"none", 0) < 0, 1);
  IS(SwDeviceGetLifetime(h, &life), 0); IS(life, 0);
  // It stays, gets a maker again, and goes with that.
  IS(SwDeviceSetLifetime(h, 1), 0); SwDeviceClose(h);
  IS(CM_Get_DevNode_Status(&status, &problem, node, 0), 0);
  IS(make(&info, 0, 0, &h), 0); IS(result, 0);
  IS(SwDeviceGetLifetime(h, &life), 0); IS(life, 1); IS(SwDeviceSetLifetime(h, 0), 0);
  SwDeviceClose(h);
  WAIT(4, 3);
  IS(CM_Locate_DevNodeW(&node, name, 0), 0xD);
  // One that needs a driver says that it has none.
  info.id = L"Two"; info.flags = 8;
  IS(make(&info, 0, 0, &h), 0); IS(result, 0);
  IS(CM_Locate_DevNodeW(&node, name, 0), 0);
  IS(CM_Get_DevNode_Status(&status, &problem, node, 0), 0); IS(status & 0x408, 0x400); IS(problem, 28);
  SwDeviceClose(h); DevCloseObjectQuery(q);
  // One of a kind that the driver store knows is described by that, and its own text is its name.
  // Setup may come later. Small systems have no such entry.
  info.id = L"Three"; info.flags = 6; info.compatible = L"SWD\\GenericRaw\0";
  IS(make(&info, 1, &p, &h), 0); IS(result, 0); IS(CM_Locate_DevNodeW(&node, name, 0), 0);
  #define GET(which) (about.n = which, size = sizeof b, b[0] = 0, CM_Get_DevNode_PropertyW(node, &about, &type, b, &size, 0))
  for (int i = 0; i < 20 && GET(9); i++) Sleep(100);
  if (!GET(9)) {
    IS(same(b, L"SoftwareDevice"), 1); IS(GET(2), 0); IS(same(b, L"A device"), 0); IS(GET(14), 0); IS(same(b, L"A device"), 1);
    IS(GET(13), 0); IS(same(b, L"Microsoft"), 1); IS(GET(11), 0); IS(size, 0x58); IS(GET(10), 0); IS(size, 16);
    struct { GUID g; U32 n; } driver = {{0xA8B865DD, 0x2E3D, 0x4094, {0xAD, 0x97, 0xE5, 0x93, 0xA7, 0x0C, 0x75, 0xD6}}, 5};
    size = sizeof b; IS(CM_Get_DevNode_PropertyW(node, &driver, &type, b, &size, 0), 0); IS(same(b, L"c_swdevice.inf"), 1);
    driver.n = 2; size = sizeof b; IS(CM_Get_DevNode_PropertyW(node, &driver, &type, b, &size, 0), 0); IS(type, 0x10); IS(size, 8);
  } else { text("no driver store\r\n"); IS(GET(2), 0); IS(same(b, L"A device"), 1); }
  // The keys of all properties, its own among them.
  static struct { GUID g; U32 n; } keys[200]; count = 0;
  IS(CM_Get_DevNode_Property_Keys(node, 0, (U32 *)&count, 0), 0x1A); IS(count > 5, 1);
  U32 all = 200, found = 0; IS(CM_Get_DevNode_Property_Keys(node, keys, &all, 0), 0); IS(all, count);
  for (U32 i = 0; i < all; i++) found += keys[i].n == 2 && keys[i].g.a == own.a;
  IS(found, 1);
  // It has been given no memory or interrupts.
  H conf; IS(CM_Get_First_Log_Conf(&conf, node, 2), 0xE);
  SwDeviceClose(h);
  text(bad ? "devmake: FAILED\r\n" : "devmake: all passed\r\n");
  ExitProcess(bad);
}
