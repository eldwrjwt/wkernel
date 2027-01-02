// What programs ask about files by their names, processes, threads and ports, identifiers made of
// the time, what a process has used, and positions in pipes. All of it is as Windows 11 answers.
typedef void *H;
typedef unsigned int U32;
typedef unsigned long long U64;
typedef long long I64;
typedef unsigned short W;
typedef unsigned char B;
typedef struct { W len, max; U32 pad; const W *text; } STR;
typedef struct { U32 len, pad; H root; STR *name; U32 flags, pad2; void *security, *quality; } OA;
typedef struct { U64 status, info; } IOSB;
typedef struct { U32 flags, quality[3]; U64 max, rest[6]; } PORT;
typedef struct { W data, total, kind, view; U64 from[2]; U32 id, pad; U64 size; char text[88]; } MESSAGE;
typedef struct { U64 id, times[4], allocated, size; U32 attributes, tag, links, type, traits, zero; U64 volume, id2[2]; } STAT;
#define API __declspec(dllimport)
API U32 NtQueryInformationByName(OA *, IOSB *, void *, U32, U32);
API U32 NtQueryInformationFile(H, IOSB *, void *, U32, U32);
API U32 NtSetInformationFile(H, IOSB *, void *, U32, U32);
API U32 NtCreateFile(H *, U32, OA *, IOSB *, void *, U32, U32, U32, U32, void *, U32);
API U32 NtCreateNamedPipeFile(H *, U32, OA *, IOSB *, U32, U32, U32, U32, U32, U32, U32, U32, U32, I64 *);
API U32 NtWriteFile(H, H, void *, void *, IOSB *, const void *, U32, void *, void *);
API U32 NtReadFile(H, H, void *, void *, IOSB *, void *, U32, I64 *, void *);
API U32 NtFreeVirtualMemory(H, void **, U64 *, U32);
API U32 NtAllocateUuids(U64 *, U32 *, U32 *, B *);
API U32 NtQueryInformationThread(H, U32, void *, U32, U32 *);
API U32 NtQueryInformationProcess(H, U32, void *, U32, U32 *);
API U32 NtQuerySystemInformation(U32, void *, U32, U32 *);
API U32 NtQuerySystemTime(U64 *);
API U32 NtPowerInformation(U32, const void *, U32, void *, U32);
API U32 NtAlpcCreatePort(H *, OA *, PORT *);
API U32 NtAlpcConnectPort(H *, STR *, OA *, PORT *, U32, void *, MESSAGE *, U64 *, void *, void *, void *);
API U32 NtAlpcAcceptConnectPort(H *, H, U32, OA *, PORT *, void *, MESSAGE *, void *, U32);
API U32 NtAlpcSendWaitReceivePort(H, U32, MESSAGE *, void *, MESSAGE *, U64 *, void *, I64 *);
API U32 NtAlpcQueryInformation(H, U32, void *, U32, U32 *);
API U32 NtAllocateVirtualMemory(H, void **, U64, U64 *, U32, U32);
API U32 NtAllocateVirtualMemoryEx(H, void **, U64 *, U32, U32, U64 *, U32);
API U32 NtCreateSection(H *, U32, void *, U64 *, U32, U32, H);
API U32 NtMapViewOfSectionEx(H, H, void **, I64 *, U64 *, U32, U32, U64 *, U32);
API U32 NtUnmapViewOfSection(H, void *);
API U32 NtClose(H);
API void RtlInitUnicodeString(STR *, const W *);
API int InitializeProcThreadAttributeList(void *, U32, U32, U64 *);
API int UpdateProcThreadAttribute(void *, U32, U64, const void *, U64, void *, void *);
API int CreateProcessW(const W *, W *, void *, void *, int, U32, void *, const W *, void *, H *);
API U32 GetFileAttributesW(const W *);
API U32 WaitForSingleObject(H, U32);
API int GetExitCodeProcess(H, U32 *);
API void ExitProcess(U32);
API H GetStdHandle(U32);
API int WriteFile(H, const void *, U32, U32 *, void *);
API U32 GetTempPathW(U32, W *);
API U32 GetCurrentProcessId(void);
API U32 GetCurrentThreadId(void);

void *memset(void *p, int v, U64 n) { char *c = p; while (n--) *c++ = v; return p; }
void *memcpy(void *p, const void *q, U64 n) { char *c = p; const char *d = q; while (n--) *c++ = *d++; return p; }

static int bad;
static void text(const char *s) { U32 n = 0, w; while (s[n]) n++; WriteFile(GetStdHandle(-11), s, n, &w, 0); }
static void hex(U64 v) { char b[19]; int i = 18; b[i] = 0; do b[--i] = "0123456789abcdef"[v & 15]; while (v >>= 4); text(b + i); }
static void check(int line, U64 got, U64 want) {
  if (got == want) return;
  bad++; text("line 0x"); hex(line); text(": "); hex(got); text(", not "); hex(want); text("\r\n");
}
#define IS(a, b) check(__LINE__, (U64)(a), (U64)(b))

static W path[300] = L"\\??\\";
static STR name;
static OA oa = {sizeof oa, 0, 0, &name, 0x40};
static B buf[0x400];
static void named(const W *tail, U32 at) { do path[at++] = *tail; while (*tail++); RtlInitUnicodeString(&name, path); }
// With the status and length that are written besides.
static void by_name(int line, U32 class, U32 len, U32 want, U32 info) {
  IOSB io = {0x77777777, 0x55};
  check(line, NtQueryInformationByName(&oa, &io, buf, len, class), want);
  check(line, (U32)io.status, info == 0x55 ? 0x77777777 : want); check(line, io.info, info);
}
#define NAMED(...) by_name(__LINE__, __VA_ARGS__)
static void of(H h, U32 class, void *p, U32 len) { IOSB io; IS(NtQueryInformationFile(h, &io, p, len, class), 0); IS(io.info, len); }

enum { STATS = 68, SENSITIVE = 71, BASIC = 77 };
static void files(void) {
  IOSB io; H h; W temp[260]; STAT s, t; U64 basic[5], standard[3], id[3]; U32 n = GetTempPathW(260, temp);
  temp[n] = 0; named(temp, 4); named(L"queries test.txt", n + 4);
  NAMED(BASIC, 104, 0xC0000034, 0);
  IS(NtCreateFile(&h, 0x110083, &oa, &io, 0, 0x80, 7, 2, 0x1020, 0, 0), 0);
  IS(NtWriteFile(h, 0, 0, 0, &io, "hello", 5, 0, 0), 0);
  NAMED(BASIC, sizeof buf, 0, 104); s = *(STAT *)buf; of(h, BASIC, &t, 104);
  of(h, 4, basic, 40); of(h, 5, standard, 24); of(h, 59, id, 24);
  for (int i = 0; i < 4; i++) IS(s.times[i], basic[i]), IS(t.times[i], basic[i]);
  IS(s.attributes, (U32)basic[4]); IS(s.allocated, standard[0]); IS(s.size, 5); IS(s.links, 1); IS(s.tag, 0);
  IS(s.type, 7); IS(s.traits, 0x100); IS(s.zero, 0); IS(s.volume, id[0]); IS(s.id, id[1]); IS(s.id2[0], id[1]); IS(s.id2[1], id[2]); IS(t.id, s.id);
  NAMED(STATS, 72, 0, 72); IS(((STAT *)buf)->size, 5); IS(((U32 *)buf)[17] & 7, 7);
  NAMED(STATS, 71, 0xC0000004, 0x55); NAMED(BASIC, 103, 0xC0000004, 0x55);
  // What only an open file has, and what there is not.
  NAMED(4, 40, 0xC000000D, 0x55); NAMED(0, 40, 0xC0000003, 0x55); NAMED(200, 40, 0xC0000003, 0x55);
  NtClose(h);
  NAMED(BASIC, 104, 0xC0000034, 0);
  named(L"no\\such", n + 4); NAMED(BASIC, 104, 0xC000003A, 0);
  named(temp, 4); NAMED(BASIC, 104, 0, 104); IS(((STAT *)buf)->attributes & 0x10, 0x10);
  named(L"C:\\Windows\\System32\\ntdll.dll\\", 4); NAMED(BASIC, 104, 0xC0000103, 0);
  named(L"C:", 4); NAMED(BASIC, 104, 0xC000000D, 0); named(L"NUL", 4); NAMED(BASIC, 104, 0xC0000003, 0);
  named(L"C:\\Windows\\System32\\ntdll.dll", 4); NAMED(SENSITIVE, 4, 0xC0000022, 0);
  // The identity of a file for another one: no file has any.
  struct { H to; U64 rest[5]; } track = {0}; H same, other;
  named(temp, 4); named(L"queries one.txt", n + 4); IS(NtCreateFile(&h, 0x110183, &oa, &io, 0, 0x80, 7, 2, 0x1020, 0, 0), 0);
  named(L"queries two.txt", n + 4); IS(NtCreateFile(&other, 0x110183, &oa, &io, 0, 0x80, 7, 2, 0x1020, 0, 0), 0); IS(NtCreateFile(&same, 0x100080, &oa, &io, 0, 0, 7, 1, 0x20, 0, 0), 0);
  IS(NtSetInformationFile(h, &io, &track, 48, 36), 0xC000000D); track.to = other; IS(NtSetInformationFile(h, &io, &track, 48, 36), 0xC00002F0); IS(NtSetInformationFile(h, &io, &track, 12, 36), 0xC0000004);
  IS(NtSetInformationFile(same, &io, &track, 16, 36), 0xC0000022); track.to = same; IS(NtSetInformationFile(h, &io, &track, 16, 36), 0xC0000022); track.to = (H)0x1234; IS(NtSetInformationFile(h, &io, &track, 16, 36), 0xC0000008);
  NtClose(h); NtClose(same); NtClose(other); named(L"C:\\Windows\\System32\\ntdll.dll", 4);
  // Who may not read attributes does not get them.
  IS(NtCreateFile(&h, 0x100000, &oa, &io, 0, 0, 7, 1, 0x20, 0, 0), 0); IS(NtQueryInformationFile(h, &io, buf, 104, BASIC), 0xC0000022); NtClose(h);
}

static void pipes(void) {
  for (int i = 0; i < 2; i++) {
    I64 soon = -500000, at[] = {5, -1, 7}; H p; U64 v; IOSB io;
    named(i ? L"pipe\\queries 2" : L"pipe\\queries 1", 4);
    IS(NtCreateNamedPipeFile(&p, 0xC0100000, &oa, &io, 3, 2, i ? 0 : 0x20, 0, 0, 0, 1, 4096, 4096, &soon), 0);
    // A handle whose calls wait has a position, which means nothing.
    for (int k = 0; k < 3; k++) {
      IS(NtSetInformationFile(p, &io, at + k, 8, 14), i || at[k] < 0 ? 0xC000000D : 0);
      of(p, 14, &v, 8); IS(v, i ? 0 : k == 2 ? 7 : 5);
    }
    IS(NtSetInformationFile(p, &io, at, 4, 14), 0xC0000004); NtClose(p);
  }
}

static void identifiers(void) {
  U64 at, next, now; U32 n, sequence, again; B node[6], same[6];
  NtQuerySystemTime(&now); IS(NtAllocateUuids(&at, &n, &sequence, node) >> 30 & 2, 0); IS(n, 10000); IS(at < now && now - at < 20000000, 1);
  for (int i = 0; i < 5; i++, at = next) {
    IS(NtAllocateUuids(&next, &n, &again, same) >> 30 & 2, 0); IS(next >= at + 10000, 1); IS(again, sequence);
    for (int k = 0; k < 6; k++) IS(same[k], node[k]);
  }
}

static U64 used(void) { U64 t[4]; IS(NtQueryInformationThread((H)-2, 1, t, sizeof t, 0), 0); return t[2] + t[3]; }
// What the list of processes says of this thread.
static U64 listed(B *p, U32 class) {
  U32 n, size = class == 5 ? 0x50 : 0x88; IS(NtQuerySystemInformation(class, p, 1 << 22, &n), 0);
  for (;; p += *(U32 *)p) {
    if (*(U64 *)(p + 0x50) == GetCurrentProcessId()) for (U32 i = 0; i < *(U32 *)(p + 4); i++) {
      U64 *t = (void *)(p + 0x100 + i * size); if (t[6] == GetCurrentThreadId()) return t[0] + t[1];
    }
    if (!*(U32 *)p) return 0;
  }
}
static void list(void) {
  void *p = 0; U64 size = 1 << 22;
  IS(NtAllocateVirtualMemory((H)-1, &p, 0, &size, 0x3000, 4), 0);
  for (int i = 0; i < 4; i++) {
    U64 from = used(), now; while ((now = used()) < from + 400000) {}
    IS(listed(p, i & 1 ? 57 : 5) >= now, 1);
  }
}
static void processes(void) {
  U64 v[2]; U32 n;
  IS(NtQueryInformationProcess((H)-1, 47, 0, 0, &n), 0xC0000023); IS(n, 2); IS(NtQueryInformationProcess((H)-1, 47, buf, 3, &n), 0xC000000D); IS(NtQueryInformationProcess((H)-1, 47, buf, 2, 0), 0xC000000D); IS(NtQueryInformationProcess((H)-1, 47, buf, 2, &n), 0); IS(*(W *)buf, 0);
  // What it has to give back of the memory that it may use: nothing. The version comes with the question.
  U64 debt[4] = {3}; IS(NtQueryInformationProcess((H)-1, 65, debt, 32, 0), 0); IS(debt[0], 3); IS(debt[1] | debt[2] | debt[3], 0); IS(NtQueryInformationProcess((H)-1, 65, debt, 31, 0), 0xC0000004);
  debt[0] = 2; IS(NtQueryInformationProcess((H)-1, 65, debt, 32, 0), 0xC0000059); debt[0] = 3; debt[1] = 1; IS(NtQueryInformationProcess((H)-1, 65, debt, 32, 0), 0xC000000D);
#ifndef __aarch64__
  IS(NtQuerySystemInformation(0xEC, buf, 4, &n), 0xC00000BB);
  // No file that memory is paged to: one entry, of size 0 and without a name.
  for (U32 i = 0; i < 0x28; i++) buf[i] = 0xFF;
  IS(NtQuerySystemInformation(0x12, buf, 0x200, 0), 0);
  for (U32 i = 0; i < 0x20; i += 4) IS(*(U32 *)(buf + i), 0);
#endif
  IS(NtQueryInformationThread((H)-2, 30, v, 16, &n), 0); IS(n, 16); IS(v[0] & 1, 1); IS(v[1], 0); IS(NtQueryInformationThread((H)-2, 30, buf, 32, 0), 0xC0000004);
  IS(NtQueryInformationProcess((H)-1, 50, buf, 0, &n), 0xC0000004); IS(n > 8, 1); IS(NtQueryInformationProcess((H)-1, 50, buf, n, 0), 0); IS(*(W *)(buf + 4) + 6, n);
  IS(NtQueryInformationProcess((H)-1, 19, buf, 4, 0), 0); IS(*(U32 *)buf, 0); IS(NtQueryInformationProcess((H)-1, 19, buf, 8, 0), 0xC0000004);
}

// Memory and transfers of the process, as they are counted.
enum { SPACE = 1, RESIDENT = 4, MOST = 10, COMMITTED = 9, PRIVATE = 12 };
static U64 memory[14], before[14];
static void measure(void) { memcpy(before, memory, sizeof memory); IS(NtQueryInformationProcess((H)-1, 3, memory, sizeof memory, 0), 0); IS(memory[11], memory[COMMITTED]); }
// By how many megabytes a number went up, give or take one for what belongs to it.
static void more(int line, int i, I64 mb) { I64 d = memory[i] - before[i] - (mb << 20); if (d < -(1 << 20) || d > 3 << 20) check(line, memory[i] - before[i], mb << 20); }
#define MORE(i, mb) more(__LINE__, i, mb)
static void spending(void) {
  U64 was[6], now[6]; IOSB io; H h; I64 end = 1ll << 40, zero = 0; U32 n;
  named(L"C:\\Windows\\System32\\ntdll.dll", 4); IS(NtCreateFile(&h, 0x100001, &oa, &io, 0, 0, 7, 1, 0x20, 0, 0), 0);
  IS(NtQueryInformationProcess((H)-1, 2, was, 48, &n), 0); IS(n, 48); IS(NtQueryInformationProcess((H)-1, 2, was, 56, 0), 0xC0000004);
  for (int i = 0; i < 10; i++) IS(NtReadFile(h, 0, 0, 0, &io, buf, 100, &zero, 0), 0);
  // It counts too, with no bytes.
  IS(NtReadFile(h, 0, 0, 0, &io, buf, 100, &end, 0), 0xC0000011); NtClose(h);
  named(L"pipe\\queries 3", 4); I64 soon = -500000; H p, q; IS(NtCreateNamedPipeFile(&p, 0xC0100000, &oa, &io, 3, 2, 0x20, 0, 0, 0, 1, 4096, 4096, &soon), 0);
  IS(NtCreateFile(&q, 0xC0100000, &oa, &io, 0, 0, 3, 1, 0x20, 0, 0), 0);
  for (int i = 0; i < 5; i++) IS(NtWriteFile(p, 0, 0, 0, &io, buf, 200, 0, 0), 0);
  IS(NtReadFile(q, 0, 0, 0, &io, buf, sizeof buf, 0, 0), 0); IS(io.info, 1000);
  IS(NtQueryInformationProcess((H)-1, 2, now, 48, 0), 0); NtClose(p); NtClose(q);
  IS(now[0] - was[0], 12); IS(now[3] - was[3], 2000); IS(now[1] - was[1], 5); IS(now[4] - was[4], 1000);

  void *at = 0; U64 size = 64 << 20; measure();
  IS(NtAllocateVirtualMemory((H)-1, &at, 0, &size, 0x2000, 4), 0); measure(); MORE(SPACE, 64); MORE(COMMITTED, 0);
  size = 32 << 20; IS(NtAllocateVirtualMemory((H)-1, &at, 0, &size, 0x1000, 4), 0); measure(); MORE(SPACE, 0); MORE(COMMITTED, 32); MORE(PRIVATE, 0);
  for (U32 i = 0; i < 16 << 20; i += 4096) ((volatile B *)at)[i] = 1; measure(); MORE(COMMITTED, 0); MORE(PRIVATE, 16); MORE(RESIDENT, 16);
  void *part = (B *)at + (8 << 20); size = 8 << 20; IS(NtFreeVirtualMemory((H)-1, &part, &size, 0x4000), 0); measure(); MORE(COMMITTED, -8); MORE(PRIVATE, -8);
  size = 0; IS(NtFreeVirtualMemory((H)-1, &at, &size, 0x8000), 0); measure(); MORE(SPACE, -64); MORE(COMMITTED, -24); MORE(PRIVATE, -8); IS(memory[MOST] >= memory[COMMITTED] + (31 << 20), 1);
  for (U32 i = 80; i < 128; i += 8) IS(NtQueryInformationProcess((H)-1, 3, buf, i, &n), i == 88 || i == 96 || i == 112 ? 0 : 0xC0000004);
}

static void server(H h) { U32 v[2], n; IS(NtAlpcQueryInformation(h, 12, v, 8, &n), 0); IS(n, 8); IS(v[1], GetCurrentProcessId()); }
static void ports(void) {
  STR n; OA o = {sizeof o, 0, 0, &n}; PORT a = {0x10000, {12, 2, 1}, 0x100}; H s, c, mine; MESSAGE m = {0}; U64 size = sizeof m; I64 soon = -50000000; U32 v[2], got = 0;
  RtlInitUnicodeString(&n, L"\\RPC Control\\queries test"); IS(NtAlpcCreatePort(&s, &o, &a), 0);
  IS(NtAlpcConnectPort(&c, &n, 0, &a, 0, 0, 0, 0, 0, 0, 0), 0); IS(NtAlpcSendWaitReceivePort(s, 0, 0, 0, &m, &size, 0, &soon), 0);
  server(s); IS(NtAlpcQueryInformation(c, 12, v, 8, 0), 0xC000000D);
  IS(NtAlpcAcceptConnectPort(&mine, s, 0, 0, 0, 0, &m, 0, 1), 0); server(s); server(c); server(mine);
  IS(NtAlpcQueryInformation(c, 12, v, 4, &got), 0xC0000004); IS(got, 8); IS(NtAlpcQueryInformation(c, 1, v, 8, 0), 0xC000000D);
}

// A program for two kinds of processors is started for that which is asked for.
static U32 started(W machine) {
  static W line[] = L"cmd.exe /d /c \"if %PROCESSOR_ARCHITECTURE%==AMD64 (exit 5) else (exit 6)\"";
  U64 list[16], size = sizeof list, si[14] = {sizeof si}; H pi[3]; U32 code = 0;
  IS(InitializeProcThreadAttributeList(list, 1, 0, &size), 1); IS(UpdateProcThreadAttribute(list, 0, 0x20019, &machine, 2, 0, 0), 1); si[13] = (U64)list;
  IS(CreateProcessW(L"C:\\Windows\\System32\\cmd.exe", line, 0, 0, 0, 0x80000, 0, 0, si, pi), 1); IS(WaitForSingleObject(pi[0], 20000), 0); IS(GetExitCodeProcess(pi[0], &code), 1);
  return code;
}

// Memory for a kind of processor, which only images are for.
static void machines(void) {
#ifdef __aarch64__
  U64 own = 0xAA64;
#else
  U64 own = 0x8664;
#endif
  U64 p[] = {6, 0}, size = 0x1000; void *at = 0; H f, image, plain; IOSB io; I64 from = 0;
  IS(NtAllocateVirtualMemoryEx((H)-1, &at, &size, 0x3000, 4, p, 1), 0xC000000D);
  named(L"C:\\Windows\\System32\\ntdll.dll", 4); IS(NtCreateFile(&f, 0x100021, &oa, &io, 0, 0, 7, 1, 0x20, 0, 0), 0); IS(NtCreateSection(&image, 0xF001F, 0, 0, 2, 0x1000000, f), 0);
  size = 0x1000; IS(NtCreateSection(&plain, 0xF001F, 0, &size, 4, 0x8000000, 0), 0);
  for (int i = 0; i < 4; i++) {
    p[1] = i == 0 ? 0 : i == 1 ? own : i == 2 ? 0x14C : 0x1234;
    at = 0; size = 0; U32 st = NtMapViewOfSectionEx(image, (H)-1, &at, &from, &size, 0, 2, p, 1); IS(i < 2 ? (int)st < 0 : st, i < 2 ? 0 : 0xC00000BB); if (at) NtUnmapViewOfSection((H)-1, at);
    at = 0; size = 0; IS(NtMapViewOfSectionEx(plain, (H)-1, &at, &from, &size, 0, 4, p, 1), i ? 0xC000000D : 0);
  }
  IS(started(own), own == 0x8664 ? 5 : 6);
  // If there is a translator.
  if (GetFileAttributesW(L"C:\\Windows\\System32\\xtajit64.dll") != ~0u) IS(started(0x8664), 5);
}
// The speed of each processor: its number, the most it can, what it does, its limit.
static void speeds(void) {
  static struct { U32 number, most, now, limit, idle[2]; } p[64];
  U32 v[16], n; IS(NtQuerySystemInformation(0, v, 64, &n), 0);
  U32 count = ((B *)v)[56], size = count * sizeof *p;
  IS(NtPowerInformation(11, 0, 0, p, size - 1), 0xC0000023);
  IS(NtPowerInformation(11, 0, 0, p, size), 0);
  for (U32 i = 0; i < count; i++) { IS(p[i].number, i); IS(p[i].most > 100 && p[i].limit > 100 && p[i].now > 0, 1); }
}
void start(void) {
  files(); pipes(); identifiers(); list(); processes(); spending(); ports(); machines(); speeds();
  text(bad ? "FAILED\r\n" : "all passed\r\n");
  ExitProcess(bad);
}
