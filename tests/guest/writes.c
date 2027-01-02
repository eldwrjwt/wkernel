// Memory whose writes are watched: by the program, by the kernel, and while it is asked.
typedef void *H;
typedef unsigned int U32;
typedef unsigned long long U64;
typedef unsigned short W;
#define API __declspec(dllimport)
API void *VirtualAlloc(void *, U64, U32, U32);
API int VirtualFree(void *, U64, U32);
API int VirtualProtect(void *, U64, U32, U32 *);
API U32 GetWriteWatch(U32, void *, U64, void **, U64 *, U32 *);
API U32 ResetWriteWatch(void *, U64);
API H CreateFileW(const W *, U32, U32, void *, U32, U32, H);
API int ReadFile(H, void *, U32, U32 *, void *);
API int WriteProcessMemory(H, void *, const void *, U64, U64 *);
API int ReadProcessMemory(H, const void *, void *, U64, U64 *);
API H OpenProcess(U32, int, U32);
API int CompareObjectHandles(H, H);
API U32 GetCurrentProcessId(void);
API H CreateThread(void *, U64, U32 (*)(void *), void *, U32, U32 *);
API U32 WaitForSingleObject(H, U32);
API int GetExitCodeThread(H, U32 *);
API U64 VirtualQuery(const void *, void *, U64);
API int DeviceIoControl(H, U32, const void *, U32, void *, U32, U32 *, void *);
API int NtOpenFile(H *, U32, void *, void *, U32, U32);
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
#define PAGES 64
#define P(i) (m + 4096 * (i))
static volatile char *m;
static void *at[PAGES];
// The pages written to, as bits.
static U64 asked(U32 flags) {
  U64 n = PAGES, all = 0; U32 size = 0;
  IS(GetWriteWatch(flags, (void *)m, 4096 * PAGES, at, &n, &size), 0); IS(size, 4096);
  for (U64 i = 0; i < n; i++) all |= 1ull << (((char *)at[i] - (char *)m) >> 12);
  return all;
}
#define WRITERS 4
static volatile int over;
// Each has a number of its own in every page.
#define OWN(p, i) ((volatile U32 *)P(p))[i]
static U32 writer(void *x) {
  for (U32 v = 1; v <= 300000; v++) OWN(v * 7 % PAGES, (U64)x) = v;
  __atomic_add_fetch(&over, 1, 5); return 0;
}

#ifndef __aarch64__
// Code that is written to and then run without a word to anybody, which x64 lets a program do. Who
// translates the code has to notice.
static volatile unsigned char *code;
static void put(int f, U32 v) { *(volatile U32 *)(code + 16 * f + 1) = v; }
static void across(void) {
  U32 wrong = 0;
  for (int at = 1; at < 64; at++) {
    volatile U64 *v = (volatile U64 *)(code + 512 + at); U64 was = 5, other = 0x100000000; *v = 0xFFFFFFFF;
    __asm__ volatile("lock xaddq %1, %0" : "+m"(*v), "+r"(was) :: "cc"); wrong += was != 0xFFFFFFFF || *v != 0x100000004;
    __asm__ volatile("lock cmpxchgq %2, %0" : "+m"(*v), "+a"(other) : "r"((U64)7) : "cc"); wrong += other != 0x100000004 || *v != 0x100000004;
    __asm__ volatile("lock cmpxchgq %2, %0" : "+m"(*v), "+a"(other) : "r"((U64)7) : "cc"); wrong += *v != 7;
    __asm__ volatile("lock orq $0x70, %0\nlock andl $0x71, %0\nlock xorq $3, %0\nlock notq %0\nlock negq %0" : "+m"(*v) :: "cc"); wrong += *v != 0x73;
    __asm__ volatile("lock btsq $63, %0\nlock decw %0\nxchgq %1, %0" : "+m"(*v), "+r"(was) :: "cc"); wrong += was != 0x8000000000000072 || *v != 0xFFFFFFFF;
  }
  IS(wrong, 0);
}
// Ordinary reads and writes across such a boundary, in code that has others next to it changed.
static void often(void) {
  // mov ecx, [r8]; mov [r8 + 32], ecx; add eax, ecx; ret
  static const unsigned char f[] = { 0x41, 0x8B, 0x08, 0x41, 0x89, 0x48, 0x20, 1, 0xC8, 0xC3 }; U32 wrong = 0;
  volatile unsigned char *at = VirtualAlloc(0, 8192, 0x3000, 0x40), *v = code + 1024;
  for (int k = 0; k < 128; k++) for (U32 i = 0; i < sizeof f; i++) at[64 * k + i] = f[i];
  for (U32 i = 0; i < 40000; i++) {
    U32 n = i % 600, k = i / 600 % 64 + (n < 240 ? 0 : 64), sum = 1; volatile U32 *from = (volatile U32 *)(v + 13 + i % 3); *from = i;
    __asm__ volatile("movq %1, %%r8\n\tcall *%2" : "+a"(sum) : "r"(from), "r"(at + 64 * k) : "rcx", "r8", "cc", "memory");
    wrong += sum != i + 1 || from[8] != i; if (n < 240 && n % 80 == 79) at[64 * k + 40] = i;
  }
  IS(wrong, 0);
}
static U32 runs(int f) { return ((U32 (*)(void))(code + 16 * f))(); }
static U32 runner(void *x) { U32 wrong = 0; while (!over) wrong += runs(7) != 7; return wrong; }
static void changes(void) {
  U32 wrong = 0, old; code = VirtualAlloc(0, 8192, 0x3000, 0x40);
  for (int f = 0; f < 8; f++) code[16 * f] = 0xB8, code[16 * f + 5] = 0xC3, put(f, f);
  for (U32 i = 0; i < 3000; i++) { put(0, i); wrong += runs(0) != i; put(i & 3, i + 1); wrong += runs(i & 3) != i + 1; }
  IS(wrong, 0); across(); often();
  // Somebody runs other code of that page meanwhile.
  over = 0; H t = CreateThread(0, 0, runner, 0, 0, 0);
  for (U32 i = 0; i < 3000; i++) { put(1, i); wrong += runs(1) != i; }
  over = 1; IS(wrong, 0); IS(WaitForSingleObject(t, 5000), 0); U32 ended = 1; IS(GetExitCodeThread(t, &ended), 1); IS(ended, 0);
  // The kernel writes, and the protection comes and goes.
  U32 v = 77; IS(WriteProcessMemory((H)-1, (void *)(code + 1), &v, 4, 0), 1); IS(runs(0), 77);
  IS(VirtualProtect((void *)code, 4096, 0x20, &old), 1); IS(old, 0x40); IS(runs(0), 77); IS(VirtualProtect((void *)code, 4096, 0x40, &old), 1); put(0, 78); IS(runs(0), 78);
}
#else
static void changes(void) {}
#endif

void start(void) {
  U32 old, n; U64 k = 1, done; static char b[9000]; static U32 seen[PAGES][WRITERS];
  m = VirtualAlloc(0, 4096 * PAGES, 0x203000, 4);
  IS(asked(0), 0);
  P(1)[5] = 1; P(3)[0] = 1; IS(P(2)[0], 0);
  IS(asked(0), 0xA); IS(asked(1), 0xA); IS(asked(0), 0);
  P(3)[1] = 2; IS(P(3)[0], 1); IS(asked(0), 8);
  // Only as many as fit are reset.
  P(4)[0] = 1; IS(GetWriteWatch(1, (void *)m, 4096 * PAGES, at, &k, &n), 0); IS(k, 1); IS(asked(0), 0x10);
  IS(ResetWriteWatch((void *)m, 4096 * PAGES), 0); IS(asked(0), 0);
  // A protection that is taken and given back changes nothing.
  P(5)[0] = 1; IS(VirtualProtect((void *)P(4), 8192, 2, &old), 1); IS(VirtualProtect((void *)P(4), 8192, 4, &old), 1); IS(old, 2);
  P(4)[0] = 1; IS(asked(1), 0x30);
  // The kernel writes, here and as another process does.
  H f = CreateFileW(L"C:\\Windows\\System32\\ntdll.dll", 0x80000000, 1, 0, 3, 0, 0);
  IS(ReadFile(f, (void *)(P(7) + 4000), 5000, &n, 0), 1); IS(n, 5000); IS(P(7)[4000], 'M'); IS(asked(1), 0x380);
  // So do its answers about this very memory, and its random numbers.
  IS(VirtualQuery((void *)m, (void *)P(12), 48), 48); IS(*(void *volatile *)P(12) == m, 1); IS(asked(1), 0x1000);
  struct { U64 n; const W *s; } name = { 22 | 24 << 16, L"\\Device\\CNG" };
  struct { U64 n; H root; void *name; U64 flags; void *sd, *qos; } o = { sizeof o, 0, &name, 0x40, 0, 0 };
  H cng = 0; U64 iosb[2]; IS(NtOpenFile(&cng, 0x100001, &o, iosb, 7, 0x20), 0);
  IS(DeviceIoControl(cng, 0x390008, 0, 0, (void *)P(14), 8192, &n, 0), 1); IS(n, 8192);
  U32 some = 0; for (int i = 0; i < 64; i++) some |= P(15)[4000 + i];
  IS(some != 0, 1); IS(asked(1), 0xC000);
  H me = OpenProcess(0x1F0FFF, 0, GetCurrentProcessId());
  IS(CompareObjectHandles((H)-1, me), 1); IS(CompareObjectHandles((H)-2, me), 0);
  for (int i = 0; i < 9000; i++) b[i] = i * 7;
  IS(WriteProcessMemory(me, (void *)(P(10) + 100), b, 9000, &done), 1); IS(done, 9000);
  int same = 0; for (int i = 0; i < 9000; i++) same += P(10)[100 + i] == b[i];
  IS(same, 9000); IS(asked(1), 0x1C00);
  IS(ReadProcessMemory(me, b, (void *)P(20), 5000, &done), 1); IS(P(20)[3], 21); IS(asked(1), 0x300000);
  // Nothing is lost that is written while it is asked, be it reset by the question or after it.
  for (int apart = 0; apart < 2; apart++) {
    H t[WRITERS]; over = 0;
    for (U64 i = 0; i < WRITERS; i++) t[i] = CreateThread(0, 0, writer, (void *)i, 0, 0);
    for (int last = 0;;) {
      U64 all = asked(!apart);
      if (apart) for (int p = 0; p < PAGES; p++) if (all >> p & 1) ResetWriteWatch((void *)P(p), 4096);
      for (int p = 0; p < PAGES; p++) if (all >> p & 1) for (int i = 0; i < WRITERS; i++) seen[p][i] = OWN(p, i);
      if (last) break;
      last = over == WRITERS;
    }
    same = 0; for (int p = 0; p < PAGES; p++) for (int i = 0; i < WRITERS; i++) same += seen[p][i] == OWN(p, i);
    IS(same, PAGES * WRITERS); IS(asked(0), 0);
    for (int i = 0; i < WRITERS; i++) IS(WaitForSingleObject(t[i], 5000), 0);
  }
  // It starts anew where memory was given back, and other memory is not watched.
  VirtualFree((void *)m, 4096 * 2, 0x4000); VirtualAlloc((void *)m, 4096 * 2, 0x1000, 4); IS(asked(0) & 3, 0);
  void *other = VirtualAlloc(0, 4096, 0x3000, 4); k = 1; IS(GetWriteWatch(0, other, 4096, at, &k, &n) != 0, 1);
  changes();
  text(bad ? "writes: FAILED\r\n" : "writes: all passed\r\n");
  ExitProcess(bad);
}
