// A driver that tries what real ones rely on: calls with many arguments, calls back from the
// Windows kernel's own functions, and exceptions. Takes the place of win32k.sys. Its entry
// returns 0, or 0xE0000000 and the number of the step that went wrong; so does its one
// service, which is system call 0x1000.
typedef unsigned long long u64;
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned char u8;
typedef struct { u16 len, max; u32 pad; const u16 *at; } Str;
typedef struct { u32 len, pad; void *dir; Str *name; u32 attributes, pad2; void *sd, *qos; } Attributes;
typedef struct { u32 code, flags; void *next, *at; u32 count, pad; u64 info[15]; } Record;
typedef struct { Record *record; void *context; } Pointers;

#define IMPORT __declspec(dllimport)
IMPORT u32 ZwCreateFile(void **, u32, Attributes *, void *, void *, u32, u32, u32, u32, void *, u32);
IMPORT u32 ZwReadFile(void *, void *, void *, void *, void *, void *, u32, void *, void *);
IMPORT u32 ZwClose(void *);
IMPORT void *PsGetCurrentThread(void);
IMPORT void *ExAllocatePool2(u64, u64, u32);
IMPORT void ExFreePoolWithTag(void *, u32);
IMPORT void ExRaiseStatus(u32);
IMPORT void ProbeForRead(const void *, u64, u32);
IMPORT void KeInitializeEvent(void *, u32, u8);
IMPORT int KeSetEvent(void *, int, u8);
IMPORT u32 KeWaitForSingleObject(void *, u32, u8, u8, void *);
IMPORT u32 KeExpandKernelStackAndCallout(void (*)(void *), void *, u64);
IMPORT void RtlInitializeGenericTable(void *, void *, void *, void *, void *);
IMPORT void *RtlInsertElementGenericTable(void *, void *, u32, u8 *);
IMPORT void *RtlLookupElementGenericTable(void *, void *);
IMPORT u32 RtlRunOnceExecuteOnce(void *, void *, void *, void **);
IMPORT void *PsGetCurrentProcess(void);
IMPORT extern void *PsInitialSystemProcess;
IMPORT void KeStackAttachProcess(void *, u64 *);
IMPORT void KeUnstackDetachProcess(u64 *);
IMPORT u8 KeAddSystemServiceTable(void *, void *, u32, void *, u32);
IMPORT void PsEstablishWin32Callouts(void *);
IMPORT void KeInitializeApc(void *, void *, u32, void *, void *, void *, u8, void *);
IMPORT u32 KeUserModeCallback(u32, void *, u32, void **, u32 *);

#define CHECK(c) do { step++; if (!(c)) return 0xE0000000 + step; } while (0)
#define NOINLINE __declspec(noinline)

#if defined(_M_ARM64)
u64 __getReg(int);
#pragma intrinsic(__getReg)
#else
u64 __readgsqword(unsigned long);
#pragma intrinsic(__readgsqword)
#endif
// Where the current thread is, as drivers read it without a call.
static void *own_thread(void) {
#if defined(_M_ARM64)
  return *(void *volatile *)(__getReg(18) + 0x988);
#else
  return (void *)__readgsqword(0x188);
#endif
}

NOINLINE static u32 touch(volatile u32 *p) { return *p; }
NOINLINE static void raise(u32 code) { ExRaiseStatus(code); }

NOINLINE static int filter(Pointers *p, u32 want, u64 info) {
  if (p->record->code != want) return 0;
  return want != 0xC0000005 || p->record->info[1] == info;
}
NOINLINE static u32 violation(u64 at) {
  volatile u32 before = 5;
  __try { touch((u32 *)at); before = 6; }
  __except (filter(_exception_info(), 0xC0000005, at)) { return before + _exception_code(); }
  return 0;
}
// The handler two functions up gets it; on the way the ones between clean up, in order.
NOINLINE static void inner(u32 *trace, u32 code) {
  __try { __try { raise(code); } __finally { *trace = *trace * 10 + 1; } }
  __finally { *trace = *trace * 10 + 2; }
}
NOINLINE static void middle(u32 *trace, u32 code) {
  __try { inner(trace, code); }
  __except (_exception_code() == 0xC0000001) { *trace = 999; }
}
NOINLINE static u32 outer(u32 code, u32 a, u32 b, u32 c) {
  u32 trace = 0;
  // These stay in registers that the functions below keep for us.
  u32 x = a * 3, y = b * 5, z = c * 7;
  __try { middle(&trace, code); }
  __except (_exception_code() == code) { return trace * 1000 + x + y + z; }
  return 0;
}
NOINLINE static u32 in_handler(void) {
  u32 n = 0;
  __try { raise(0xC0000011); }
  __except (1) { __try { raise(0xC0000022); } __except (1) { n = _exception_code(); } }
  return n;
}
NOINLINE static u32 probe(u64 at) {
  __try { ProbeForRead((void *)at, 4, 4); } __except (1) { return _exception_code(); }
  return 0;
}

// What the kernel cannot access for us raises here, as if the call were the access.
NOINLINE static u32 refused(u64 at) {
  __try { KeInitializeApc((void *)at, 0, 0, 0, 0, 0, 0, 0); }
  __except (filter(_exception_info(), 0xC0000005, at)) { return 1; }
  return 0;
}
// The registers that functions keep are as they were, those for floating point as well.
int _fltused;
NOINLINE static u32 keeps(u64 at, u32 a, double b) {
  u32 c = a * 3, d = a * 5, e = a * 7, f = a * 11;
  double g = b * 3, h = b * 5, i = b * 7;
  if (!refused(at) || !refused(at + 8)) return 0;
  return a + c + d + e + f + (u32)(b + g + h + i);
}

static u32 compare(void *t, u32 *a, u32 *b) { return *a < *b ? 0 : *a > *b ? 1 : 2; }
static void *get(void *t, u32 n) { return ExAllocatePool2(0x100, n, 'tset'); }
static void put(void *t, void *p) { ExFreePoolWithTag(p, 0); }
static void on_stack(void *p) { *(void **)p = own_thread(); }
static u32 once(void *o, void *a, void **c) { *c = (void *)((u64)a + 16); return 1; }

// Ten arguments come from the guest. It is called back in the middle, and calls again then.
static u32 service(u64 a, u64 b, u64 c, u64 d, u64 e, u64 f, u64 g, u64 h, u64 i, u64 j) {
  u32 step = 100, len = 0;
  void *me = PsGetCurrentThread(), *out = 0, *mine = PsGetCurrentProcess();
  CHECK(a + 2 * b + 3 * c + 4 * d + 5 * e + 6 * f + 7 * g + 8 * h + 9 * i == 285 && own_thread() == me);
  if (j == 0) return 0;
  u64 in[2] = {j, 0x1234};
  CHECK(KeUserModeCallback(j, in, sizeof in, &out, &len) == 0x123 && own_thread() == me);
  CHECK(len == 8 && *(u64 *)out == 0x1234 + j);
  CHECK(violation(0x20) == 5 + 0xC0000005);                               // 104
  u64 saved[2];
  KeStackAttachProcess(PsInitialSystemProcess, saved);
  CHECK(PsGetCurrentProcess() == PsInitialSystemProcess && own_thread() == me && PsGetCurrentThread() == me);
  u32 there = violation(0x28);
  KeUnstackDetachProcess(saved);
  CHECK(there == 5 + 0xC0000005 && PsGetCurrentProcess() == mine && own_thread() == me);
  return j == 1 ? 0 : 0xE0000000 + 200;
}
static u32 callout(void *a, u32 kind, void *what, void *b) { return 0; }
static u32 services[1];
extern char __ImageBase[];

u32 entry(void *driver, void *key) {
  u32 step = 0;
  void *me = PsGetCurrentThread();
  CHECK(me && own_thread() == me);                                        // 1

  static const u16 path[] = u"\\??\\C:\\Windows\\System32\\ntdll.dll";
  Str name = {sizeof path - 2, sizeof path, 0, path};
  Attributes at = {sizeof at, 0, 0, &name, 0x240};
  u64 io[2], where = 0;
  void *file = 0;
  CHECK(ZwCreateFile(&file, 0x80100000, &at, io, 0, 0, 7, 1, 0x60, 0, 0) == 0);
  u16 mz = 0;
  CHECK(ZwReadFile(file, 0, 0, 0, io, &mz, 2, &where, 0) == 0 && mz == 0x5A4D);
  CHECK(ZwClose(file) == 0 && own_thread() == me);                        // 4

  u64 event[4];
  KeInitializeEvent(event, 1, 0);
  CHECK(KeSetEvent(event, 0, 0) == 0);
  CHECK(KeWaitForSingleObject(event, 0, 0, 0, 0) == 0);                   // 6

  u64 table[16];
  RtlInitializeGenericTable(table, compare, get, put, 0);
  for (u32 i = 0; i < 50; i++) { u32 v = i * 37 % 50; RtlInsertElementGenericTable(table, &v, 4, 0); }
  u32 v = 33, none = 50;
  u32 *found = RtlLookupElementGenericTable(table, &v);
  CHECK(found && *found == 33 && !RtlLookupElementGenericTable(table, &none));
  void *seen = 0;
  CHECK(KeExpandKernelStackAndCallout(on_stack, &seen, 0x4000) == 0 && seen == me);
  void *state = 0, *context = 0;
  CHECK(RtlRunOnceExecuteOnce(&state, once, (void *)0x100, &context) == 0 && context == (void *)0x110); // 9

  CHECK(violation(0x18) == 5 + 0xC0000005);                               // 10
  CHECK(outer(0xC0000123, 1, 2, 3) == 12000 + 3 + 10 + 21);
  CHECK(in_handler() == 0xC0000022);
  CHECK(probe(0xFFFF800000000000) == 0xC0000005 && probe(0x7FFE0001) == 0x80000002);
  CHECK(own_thread() == me && PsGetCurrentThread() == me);                // 14
  CHECK(keeps(0x30, 2, 0.5) == 54 + 8);
  services[0] = (u32)((char *)service - __ImageBase);
  PsEstablishWin32Callouts(callout);
  CHECK(KeAddSystemServiceTable(services, 0, 1, 0, 1));
  return 0;
}
