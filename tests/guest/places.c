// Placeholders: a place is reserved first, divided, and filled with memory and with views.
typedef void *H;
typedef unsigned int U32;
typedef unsigned long long U64;
typedef unsigned short W;
typedef unsigned char B;
typedef struct { B *base, *all; U32 first, part; U64 size; U32 state, protect, kind, pad; } INFO;
#define API __declspec(dllimport)
API B *VirtualAlloc2(H, void *, U64, U32, U32, void *, U32);
API int VirtualFree(void *, U64, U32);
API U64 VirtualQuery(const void *, INFO *, U64);
API H CreateFileMappingW(H, void *, U32, U32, U32, const W *);
API B *MapViewOfFile3(H, H, void *, U64, U64, U32, U32, void *, U32);
API int UnmapViewOfFile2(H, void *, U32);
API U32 GetLastError(void);
API H GetStdHandle(U32);
API int WriteFile(H, const void *, U32, U32 *, void *);
API void ExitProcess(U32);

static int bad;
static void text(const char *s) { U32 n = 0, w; while (s[n]) n++; WriteFile(GetStdHandle(-11), s, n, &w, 0); }
static void hex(U64 v) { char b[20]; int i = 19; b[i] = 0; do b[--i] = "0123456789abcdef"[v & 15]; while (v >>= 4); text(b + i); }
static void check(int line, U64 got, U64 want) {
  if (got == want) return;
  bad++; text("line 0x"); hex(line); text(": "); hex(got); text(", not "); hex(want); text(", error "); hex(GetLastError()); text("\r\n");
}
#define IS(a, b) check(__LINE__, (U64)(a), (U64)(b))
#define KB 1024ull
#define PLACE 0x42000
#define FILL 0x4000
#define RELEASE 0x8000
#define JOIN 0x8001
#define KEEP 0x8002
// What is at an address: how much of what state and kind.
static void there(int line, B *at, U64 size, U32 state, U32 kind, B *all) {
  INFO i; VirtualQuery(at, &i, sizeof i); check(line, i.size, size); check(line, i.state, state); check(line, i.kind, kind); check(line, (U64)i.all, (U64)all);
}
#define THERE(...) there(__LINE__, __VA_ARGS__)
#define FAILS(a, e) do { IS(a, 0); IS(GetLastError(), e); } while (0)

void start(void) {
  B *p = VirtualAlloc2(0, 0, 1024 * KB, PLACE, 1, 0, 0); IS(p != 0, 1); IS((U64)p % (64 * KB), 0);
  THERE(p, 1024 * KB, 0x2000, 0x20000, p);
  // Divided, which is needed before a part is filled; parts are in pages.
  FAILS(VirtualAlloc2(0, p, 64 * KB, 0x3000 | FILL, 4, 0, 0), 487);
  IS(VirtualFree(p + 128 * KB, 68 * KB, KEEP), 1);
  THERE(p, 128 * KB, 0x2000, 0x20000, p); THERE(p + 128 * KB, 68 * KB, 0x2000, 0x20000, p + 128 * KB); THERE(p + 196 * KB, 828 * KB, 0x2000, 0x20000, p + 196 * KB);
  FAILS(VirtualAlloc2(0, p + 128 * KB, 64 * KB, 0x3000 | FILL, 4, 0, 0), 487);
  B *m = VirtualAlloc2(0, p + 128 * KB, 68 * KB, 0x3000 | FILL, 4, 0, 0); IS(m, p + 128 * KB); m[67 * KB] = 9;
  THERE(m, 68 * KB, 0x1000, 0x20000, m);
  // A view in the next, from an offset that only fits here.
  H s = CreateFileMappingW((H)-1, 0, 4, 0, 256 * KB, 0); IS(VirtualFree(p + 196 * KB, 8 * KB, KEEP), 1);
  B *v = MapViewOfFile3(s, 0, p + 196 * KB, 4 * KB, 8 * KB, FILL, 4, 0, 0), *w = MapViewOfFile3(s, 0, 0, 0, 0, 0, 4, 0, 0);
  IS(v, p + 196 * KB); IS(w != 0, 1); v[0] = 5; IS(w[4 * KB], 5); THERE(v, 8 * KB, 0x1000, 0x40000, v);
  FAILS(VirtualFree(p, 1024 * KB, JOIN), 487);
  IS(UnmapViewOfFile2((H)-1, v, 2), 1); THERE(v, 8 * KB, 0x2000, 0x20000, v);
  // Half of the memory goes, the other half stays what it was.
  IS(VirtualFree(m, 64 * KB, KEEP), 1); THERE(m, 64 * KB, 0x2000, 0x20000, m); IS(m[67 * KB], 9);
  IS(VirtualFree(m + 64 * KB, 4 * KB, KEEP), 1);
  IS(VirtualFree(p, 1024 * KB, JOIN), 1); THERE(p, 1024 * KB, 0x2000, 0x20000, p);
  FAILS(VirtualFree(p, 1024 * KB, JOIN), 487);
  m = VirtualAlloc2(0, p, 1024 * KB, 0x3000 | FILL, 4, 0, 0); IS(m, p); IS(m[195 * KB], 0);
  IS(VirtualFree(p, 0, RELEASE), 1); INFO i; VirtualQuery(p, &i, sizeof i); IS(i.state, 0x10000);
  // What never was a placeholder does not become one.
  m = VirtualAlloc2(0, 0, 64 * KB, 0x3000, 4, 0, 0); FAILS(VirtualFree(m, 64 * KB, KEEP), 487);
  text(bad ? "places: FAILED\r\n" : "places: all passed\r\n");
  ExitProcess(bad);
}
