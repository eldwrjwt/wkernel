// Searches for devices, through the system's own libraries, and what the driver for compatibility says.
typedef void *H;
typedef unsigned int U32;
typedef unsigned long long U64;
typedef unsigned short W;
typedef struct { unsigned char group[16]; U32 number, store; const W *language; } KEY;
typedef struct { KEY key; U32 type, size; void *data; } PROPERTY;
typedef struct { U32 operator; PROPERTY p; } FILTER;
typedef struct { U32 type; const W *id; U32 count; PROPERTY *p; } OBJECT;
typedef struct { U32 action; union { U32 state; OBJECT o; } u; } RESULT;
#define API __declspec(dllimport)
API U32 DevGetObjects(U32, U32, U32, const KEY *, U32, const FILTER *, U32 *, const OBJECT **);
API void DevFreeObjects(U32, const OBJECT *);
API U32 DevGetObjectProperties(U32, const W *, U32, U32, const KEY *, U32 *, const PROPERTY **);
API U32 DevCreateObjectQuery(U32, U32, U32, const KEY *, U32, const FILTER *, void (*)(H, void *, const RESULT *), void *, H *);
API void DevCloseObjectQuery(H);
API U32 CM_Locate_DevNodeW(U32 *, const W *, U32);
API U32 CM_Get_Parent(U32 *, U32, U32);
API U32 CM_Get_Child(U32 *, U32, U32);
API U32 CM_Get_Sibling(U32 *, U32, U32);
API U32 NtApphelpCacheControl(U32, void *);
API void Sleep(U32);
API void ExitProcess(U32);
API H GetStdHandle(U32);
API int WriteFile(H, const void *, U32, U32 *, void *);

static int bad;
static void text(const char *s) { U32 n = 0, w; while (s[n]) n++; WriteFile(GetStdHandle(-11), s, n, &w, 0); }
static void number(U64 v) { char b[24]; int i = 23; b[i] = 0; do b[--i] = '0' + v % 10; while (v /= 10); text(b + i); }
static void check(int line, U64 got, U64 want) {
  if (got == want) return;
  bad++; text("line "); number(line); text(": "); number(got); text(", not "); number(want); text("\r\n");
}
#define IS(a, b) check(__LINE__, (U64)(a), (U64)(b))
static int same(const void *a, const void *b, U32 n) { const char *x = a, *y = b; while (n && *x == *y) x++, y++, n--; return !n; }

#define INSTANCE {{0xC8, 0x4F, 0xC3, 0x78, 0x4A, 0x10, 0xCA, 0x4A, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57}, 256}
#define CLASS {{0x6E, 0x51, 0x6E, 2, 0x14, 0xB8, 0x4B, 0x41, 0x83, 0xCD, 0x85, 0x6D, 0x6F, 0xEF, 0x48, 0x22}, 4}
#define UNKNOWN {{1, 2, 3}, 9}
static unsigned char keyboards[16] = {0xC3, 0x96, 0x4B, 0x88, 0xEF, 0x56, 0xD1, 0x11, 0xBC, 0x8C, 0, 0xA0, 0xC9, 0x14, 5, 0xDD};
static W name[] = L"ROOT\\KBDCLASS\\0000";
static W lower[] = L"root\\kbdclass\\0000";

static volatile U32 found, complete, other;
static void came(H q, void *context, const RESULT *r) {
  if (r->action == 1 && r->u.o.type == 3) found++;
  else if (r->action == 0 && r->u.state == 1) complete++;
  else other++;
}

#define DRIVERS ((void *)0x401000000000)
static U64 version;
static struct { U64 others[47]; void *to; U64 size; } ask = {{0}, &version, 8};

void start(void) {
  KEY keys[] = {INSTANCE, UNKNOWN};
  FILTER class = {2, {CLASS, 0xD, 16, keyboards}}, instance = {2 | 0x20000, {INSTANCE, 0x12, sizeof lower, lower}};
  U32 n, all; const OBJECT *o; const PROPERTY *p; H q = 0;

  // The interface of the keyboard, with what was asked for and then with everything.
  IS(DevGetObjects(1, 0, 2, keys, 1, &class, &n, &o), 0); IS(n, 1);
  if (n == 1) {
    IS(o->type, 1); IS(same(o->id, L"\\\\?\\ROOT#KBDCLASS#0000#{884b96c3-", 66), 1); IS(o->count, 2);
    IS(o->p[0].type, 0x12); IS(o->p[0].size, sizeof name); IS(same(o->p[0].data, name, sizeof name), 1);
    IS(o->p[1].type, 0); IS(o->p[1].size, 0); IS(o->p[1].key.number, 9);
  }
  DevFreeObjects(n, o);
  IS(DevGetObjects(1, 2, 0, 0, 1, &class, &n, &o), 0); IS(n, 1); if (n) IS(o->count, 3);
  DevFreeObjects(n, o);

  // Devices: all, by a name in small letters, and none.
  IS(DevGetObjects(3, 2, 0, 0, 0, 0, &all, &o), 0); IS(all >= 2, 1); DevFreeObjects(all, o);
  IS(DevGetObjects(3, 0, 1, keys, 1, &instance, &n, &o), 0); IS(n, 1); DevFreeObjects(n, o);
  instance.operator = 2;
  IS(DevGetObjects(3, 0, 1, keys, 1, &instance, &n, &o), 0); IS(n, 0); DevFreeObjects(n, o);
  IS(DevGetObjectProperties(3, name, 0, 1, keys, &n, &p), 0); IS(n, 1); if (n) IS(p->size, sizeof name);

  // A query that goes on, until it is closed.
  IS(DevCreateObjectQuery(3, 1, 1, keys, 0, 0, came, 0, &q), 0);
  for (int i = 0; i < 100 && !complete; i++) Sleep(50);
  IS(found, all); IS(complete, 1); DevCloseObjectQuery(q); IS(other, 0);

  IS(CM_Locate_DevNodeW(&n, L"ROOT\\NOTHING\\0000", 0), 13); IS(CM_Locate_DevNodeW(&n, name, 0), 0);

  // All devices are below the root.
  U32 root, parent, i = 0; IS(CM_Locate_DevNodeW(&root, 0, 0), 0);
  IS(CM_Get_Parent(&parent, n, 0), 0); IS(parent, root); IS(CM_Get_Parent(&parent, root, 0), 13);
  for (U32 r = CM_Get_Child(&n, root, 0); !r; r = CM_Get_Sibling(&n, n, 0)) i++;
  IS(i, all);

  // By this libraries decide whether to behave as they did for older programs.
  IS(NtApphelpCacheControl(8, &ask), 0); IS(version != 0, 1);
  // None takes an address of a driver, neither for what is asked nor in there. 3 empties the cache and 7 writes it down:
  // they use none. 5 copies the cache, so it comes before 3. 9 is not for the driver.
  ask.to = DRIVERS; IS(NtApphelpCacheControl(8, &ask), 0xC0000005);
  for (int i = 0; i < 47; i++) ask.others[i] = (U64)DRIVERS;
  ask.size = 1 << 20; IS(NtApphelpCacheControl(5, &ask), 0xC0000005);
  for (U32 c = 12; c-- > 0;) {
    IS(NtApphelpCacheControl(c, DRIVERS), c == 9 ? 0xC0000225 : 0xC0000005);
    IS(NtApphelpCacheControl(c, &ask) != 0, c != 3 && c != 7);
  }
  text(bad ? "devices: FAILED\r\n" : "devices: all passed\r\n");
  ExitProcess(bad);
}
