// A 32-bit program: what it finds, its exceptions, memory, threads and their registers, APCs, and a
// process of its own kind that it starts suspended.
typedef void *H;
typedef unsigned U32;
typedef unsigned long long U64;
typedef unsigned short W;
typedef unsigned char B;
typedef struct { U32 status, info; } IOSB;
typedef struct { W len, max; W *buf; } USTR;
typedef struct { U32 len; H root; USTR *name; U32 flags; void *sd, *qos; } OA;
typedef struct { U32 code, flags; void *next; U32 at, count, info[15]; } RECORD;
typedef struct {
  U32 flags, dr[6], old[28], gs, fs, es, ds, edi, esi, ebx, edx, ecx, eax, ebp, eip, cs, efl, esp, ss;
  B ext[512];
} CONTEXT;
typedef struct { RECORD *rec; CONTEXT *ctx; } POINTERS;
typedef struct { U32 size; H process, thread; U32 pid, tid, image[12]; } CREATED;
#define NT __declspec(dllimport) long __stdcall
NT NtWriteFile(H, H, void *, void *, IOSB *, const void *, U32, void *, void *);
NT NtReadFile(H, H, void *, void *, IOSB *, void *, U32, void *, void *);
NT NtCancelIoFileEx(H, IOSB *, IOSB *);
NT NtCreateNamedPipeFile(H *, U32, OA *, IOSB *, U32, U32, U32, U32, U32, U32, U32, U32, U32, long long *);
NT NtOpenFile(H *, U32, OA *, IOSB *, U32, U32);
NT NtCreateEvent(H *, U32, OA *, U32, U32);
NT NtAllocateVirtualMemory(H, void **, U32, U32 *, U32, U32);
typedef struct { U32 a, b; B rest[8]; } GUID;
typedef struct { U64 at; U32 size, kind; } PART;
NT EtwEventRegister(const GUID *, void *, void *, U64 *);
NT EtwEventUnregister(U64);
NT EtwEventWriteNoRegistration(const GUID *, const void *, U32, PART *);
NT NtProtectVirtualMemory(H, void **, U32 *, U32, U32 *);
NT NtFreeVirtualMemory(H, void **, U32 *, U32);
NT NtCreateKey(H *, U32, OA *, U32, void *, U32, U32 *);
NT NtSetValueKey(H, USTR *, U32, U32, const void *, U32);
NT NtDeleteKey(H);
NT NtNotifyChangeKey(H, H, void *, void *, IOSB *, U32, B, void *, U32, B);
NT NtNotifyChangeMultipleKeys(H, U32, OA *, H, void *, void *, IOSB *, U32, B, void *, U32, B);
NT NtClose(H);
NT NtReadVirtualMemory(H, void *, void *, U32, U32 *);
NT NtQueryInformationProcess(H, U32, void *, U32, U32 *);
NT NtQueryInformationThread(H, U32, void *, U32, U32 *);
NT NtSetInformationThread(H, U32, void *, U32);
NT NtCreateThreadEx(H *, U32, void *, H, void *, void *, U32, U32, U32, U32, void *);
NT NtGetContextThread(H, CONTEXT *);
NT NtSetContextThread(H, CONTEXT *);
NT NtSuspendThread(H, U32 *);
NT NtResumeThread(H, U32 *);
NT NtQueueApcThread(H, void *, void *, void *, void *);
NT NtDelayExecution(U32, long long *);
NT NtWaitForSingleObject(H, U32, long long *);
NT NtTerminateProcess(H, long);
NT RtlCreateProcessParametersEx(void **, USTR *, USTR *, USTR *, USTR *, void *, USTR *, USTR *, USTR *, USTR *, U32);
NT RtlCreateUserProcess(USTR *, U32, void *, void *, void *, H, U32, H, H, CREATED *);
__declspec(dllimport) void *__stdcall RtlAddVectoredExceptionHandler(U32, int(__stdcall *)(POINTERS *));
__declspec(dllimport) void __stdcall RtlExitUserThread(U32);
__declspec(dllimport) int _snprintf(char *, U32, const char *, ...);
typedef struct { B pad[0x18]; H in, out, err; B more[0x14]; USTR image, command; } PARAMS;
int _fltused;

#define ME ((H)-1)
#define FULL 0x1003F
static B *peb;
static PARAMS *params;
static int bad, done;
static void say(const char *f, U32 a, U32 b, U32 c) {
  char s[200];
  IOSB io;
  int n = _snprintf(s, sizeof s, f, a, b, c);
  NtWriteFile(params->out, 0, 0, 0, &io, s, n, 0, 0);
}
static void equal(const char *what, U32 got, U32 want) {
  done++;
  if (got != want) {
    bad++;
    say("FAIL %s: %#x, not %#x\n", (U32)what, got, want);
  }
}
// On ARM64 (12) a translator runs this, which has a few things of its own.
#define TRANSLATED (*(volatile W *)0x7FFE026A == 12)
// The segments are those of a 32-bit system there.
#define CS (TRANSLATED ? 0x1B : 0x23)
#define FS (TRANSLATED ? 0x3B : 0x53)
#define SS (TRANSLATED ? 0x23 : 0x2B)
#define SELECTOR(r) ({ U32 v_; __asm__("mov %%" r ", %0" : "=r"(v_)); v_ & 0xFFFF; })
static U32 teb(U32 at) {
  U32 v;
  __asm__("movl %%fs:(%1), %0" : "=r"(v) : "r"(at));
  return v;
}

// Handlers go on at the address in EBX.
static volatile U32 caught, behind, count, info[2], narrow;
static int __stdcall handler(POINTERS *p) {
  caught = p->rec->code;
  behind = p->ctx->eip - p->rec->at;
  count = p->rec->count;
  info[0] = p->rec->info[0], info[1] = p->rec->info[1];
  narrow = p->ctx->cs == CS && p->ctx->fs == FS && p->ctx->ss == SS && (p->ctx->flags & FULL) == FULL;
  p->ctx->eip = p->ctx->ebx;
  return -1;
}
#define FAULT(code) do { \
    caught = narrow = 0; \
    __asm__ volatile("movl $1f, %%ebx\n" code "\n1:" ::: "eax", "ebx", "ecx", "edx", "memory", "cc"); \
  } while (0)
static void fault(const char *what, U32 status, U32 apart, U32 n, U32 a, U32 b) {
  equal(what, caught, status);
  equal("its registers are those of 32-bit code", narrow, 1);
  equal("the address", behind, apart);
  equal("the number of parameters", count, n);
  if (n) equal("the first parameter", info[0], a);
  if (n == 2) equal("the second parameter", info[1], b);
}

static volatile U32 turns, moved, called;
static void spin(void) {
  __asm__ volatile("movl $0x1234567, %esi\nfld1\n1: incl _turns\njmp 1b");
}
static void elsewhere(void) {
  moved = SELECTOR("cs") << 16 | (teb(0x18) != 0);
  RtlExitUserThread(0x77);
}
static void __stdcall apc(void *a, void *b, void *c) {
  called = (U32)a + (U32)b + (U32)c;
}
static U32 __stdcall worker(void *arg) {
  // Stacks begin in the lower part, and grow.
  volatile B deep[0x8000];
  for (int i = sizeof deep - 1; i >= 0; i -= 0x800) deep[i] = 1;
  return (U32)arg + deep[0x7FFF];
}
static U32 code(H thread) {
  U32 b[7] = {0};
  long long second = -10000000;
  equal("a thread ends", NtWaitForSingleObject(thread, 0, &second), 0);
  NtQueryInformationThread(thread, 0, b, sizeof b, 0);
  return b[0];
}
static CONTEXT c;

static void memory(void) {
  void *p = 0, *top = 0, *above = (void *)0x80000000;
  U32 size = 0x10000;
  equal("memory", NtAllocateVirtualMemory(ME, &p, 0, &size, 0x3000, 4), 0);
  equal("memory from the top", NtAllocateVirtualMemory(ME, &top, 0, &size, 0x103000, 4), 0);
  equal("the one is below the other", p < top && (U32)top < 0x7FFF0000, 1);
  equal("none above 2 GB", NtAllocateVirtualMemory(ME, &above, 0, &size, 0x3000, 4) != 0, 1);
}

static void faults(void) {
  RtlAddVectoredExceptionHandler(1, handler);
  FAULT("movl 0x40, %%eax");
  fault("a read", 0xC0000005, 0, 2, 0, 0x40);
  FAULT("movl %%eax, 0x44");
  fault("a write", 0xC0000005, 0, 2, 1, 0x44);
  FAULT("movl 0xFFFFFFF0, %%eax");
  fault("a read at the end", 0xC0000005, 0, 2, 0, 0xFFFFFFF0);
  FAULT("int3");
  fault("int3", 0x80000003, 0, TRANSLATED ? 3 : 1, 0, 0);
  if (!TRANSLATED) {
    FAULT("xorl %%eax, %%eax\nint $0x2D\nnop");
    fault("int 0x2D without a service", 0x80000003, -1, 1, 0, 0);
  }
  FAULT("pushfl\norl $0x100, (%%esp)\npopfl\nnop\nnop");
  fault("a single step", 0x80000004, 0, 0, 0, 0);
  FAULT("xorl %%ecx, %%ecx\nxorl %%edx, %%edx\ndivl %%ecx");
  fault("a division by zero", 0xC0000094, 0, 0, 0, 0);
  FAULT("ud2");
  fault("ud2", 0xC000001D, 0, 0, 0, 0);
  FAULT("hlt");
  fault("hlt", 0xC0000096, 0, 0, 0, 0);
  // Calls to other systems, and to this one's past wow64cpu.dll. A translator takes them for calls.
  if (TRANSLATED) return;
  FAULT("movl $20, %%eax\nint $0x80");
  fault("int 0x80", 0xC0000005, 0, 2, 0, -1);
  FAULT("movl $0x9999, %%eax\nint $0x2E");
  fault("int 0x2E", 0xC0000005, 0, 2, 0, -1);
}

// Atomic changes that no boundary stops, and code that is written while it runs.
static U32 __stdcall adder(void *at) {
  for (int i = 0; i < 20000; i++) __asm__ volatile("lock incl %0" : "+m"(*(U32 *)at));
  return 0;
}
static void across(void) {
  void *p = 0, *second;
  U32 size = 0x2000, rest = 0x1000, old, wrong = 0;
  long long tick = -100000;
  equal("memory for code", NtAllocateVirtualMemory(ME, &p, 0, &size, 0x3000, 0x40), 0);
  for (int at = 1; at < 64; at++) {
    volatile U32 *v = (U32 *)((B *)p + at);
    U32 was = 5, other = 0x10000;
    *v = 0xFFFF;
    __asm__ volatile("lock xaddl %1, %0" : "+m"(*v), "+r"(was) :: "cc");
    wrong += was != 0xFFFF || *v != 0x10004;
    __asm__ volatile("lock cmpxchgl %2, %0" : "+m"(*v), "+a"(other) : "r"(7) : "cc");
    wrong += other != 0x10004 || *v != 0x10004;
    __asm__ volatile("lock cmpxchgl %2, %0" : "+m"(*v), "+a"(other) : "r"(7) : "cc");
    wrong += *v != 7;
    __asm__ volatile("lock orl $0x70, %0\nlock andl $0x71, %0\nlock xorl $3, %0\nlock notl %0\nlock negl %0" : "+m"(*v)::"cc");
    wrong += *v != 0x73;
    __asm__ volatile("lock btsl $31, %0\nlock decw %0\nxchgl %1, %0" : "+m"(*v), "+r"(was)::"cc");
    wrong += was != 0x80000072 || *v != 0xFFFF;
  }
  equal("changes at any address", wrong, 0);
  H t[3];
  U32 *shared = (U32 *)((B *)p + 62);
  *shared = 0;
  for (int i = 0; i < 3; i++) NtCreateThreadEx(&t[i], 0x1FFFFF, 0, ME, adder, shared, 0, 0, 0, 0, 0);
  for (int i = 0; i < 3; i++) code(t[i]);
  equal("none is lost", *shared, 60000);
  second = (B *)p + 0x1000;
  equal("the second page is for reading", NtProtectVirtualMemory(ME, &second, &rest, 2, &old), 0);
  *(volatile W *)((B *)p + 0xFFE) = 0x1234;
  __asm__ volatile("movl %0, %%edx" :: "r"((B *)p + 0xFFE) : "edx");
  FAULT("lock incl (%%edx)");
  fault("a change of half a place", 0xC0000005, 0, 2, 1, (U32)p + 0x1000);
  equal("it changes nothing", *(volatile W *)((B *)p + 0xFFE), 0x1234);
  for (U32 i = wrong = 0; i < 3000; i++) {
    volatile B *f = (B *)p + 0x100 + 16 * (i & 3);
    f[0] = 0xB8, f[5] = 0xC3, *(volatile U32 *)(f + 1) = i;
    wrong += ((U32 (*)(void))f)() != i;
  }
  equal("code runs as it was written last", wrong, 0);
}

static void threads(void) {
  H t;
  U32 was = 0, before, state[2] = {FULL, 0};
  long long tick = -100000;
  equal("a thread", NtCreateThreadEx(&t, 0x1FFFFF, 0, ME, worker, (H)0x100, 0, 0, 0x2000, 0x100000, 0), 0);
  equal("its result", code(t), 0x101);

  NtCreateThreadEx(&t, 0x1FFFFF, 0, ME, spin, 0, 0, 0, 0, 0, 0);
  while (turns < 1000) NtDelayExecution(0, &tick);
  equal("it is suspended", NtSuspendThread(t, &was) | was, 0);
  c.flags = FULL;
  equal("its registers", NtGetContextThread(t, &c), 0);
  before = turns;
  NtDelayExecution(0, &tick);
  equal("it stands still", turns, before);
  equal("where it is", c.eip - (U32)spin < 40, 1);
  equal("a register", c.esi, 0x1234567);
  equal("the segments", c.cs << 16 | c.fs, CS << 16 | FS);
  equal("the top of the x87 unit", c.old[1] >> 11 & 7, 7);
  equal("what is in it, in the old form", c.old[7 + 1], 0x80000000);
  equal("and in the new one", *(U32 *)(c.ext + 36), 0x80000000);
  c.flags = state[0];
  c.eip = (U32)elsewhere;
  equal("other registers", NtSetContextThread(t, &c), 0);
  NtResumeThread(t, &was);
  equal("it was suspended once", was, 1);
  equal("it ends elsewhere", code(t), 0x77);
  equal("in 32-bit code with its TEB", moved, CS << 16 | 1);

  // A slot of thread-local storage is for its next user: of this code, not of wow64.dll.
  for (U32 slot = 0; slot < 64; slot++) {
    U32 *at = (U32 *)(teb(0x18) + 0xE10) + slot, old = *at;
    *at = 5;
    if (NtSetInformationThread((H)-2, 10, &slot, 4) || *at) equal("a slot is cleared", slot, 64);
    *at = old;
  }
  equal("a slot too far", NtSetInformationThread((H)-2, 10, &(U32){64 + 1024}, 4), 0xC000000D);

  equal("an APC", NtQueueApcThread((H)-2, apc, (H)1, (H)2, (H)4), 0);
  equal("ends a wait", NtDelayExecution(1, &tick), 0xC0);
  equal("it was called", called, 7);
}

static IOSB *told;
static void __stdcall ended(void *context, IOSB *io, U32 zero) {
  told = io;
  called = (U32)context;
}
// The system learns of two I/O status blocks: that of the program, and one from wow64.dll, which is
// gone when such a call ends.
static void late(void) {
  H server, client, event;
  IOSB io, one = {1, 1}, two = {1, 1};
  W name[] = L"\\Device\\NamedPipe\\narrow";
  USTR n = {sizeof name - 2, sizeof name, name};
  OA oa = {sizeof oa, 0, &n, 0x40};
  long long tick = -100000, time = -500000;
  char a[4] = "", b[4] = "";
  equal("a pipe", NtCreateNamedPipeFile(&server, 0xC0100000, &oa, &io, 3, 3, 0, 0, 0, 0, 1, 4096, 4096, &time), 0);
  equal("its other end", NtOpenFile(&client, 0xC0100000, &oa, &io, 3, 0x20), 0);
  NtCreateEvent(&event, 0x1F0003, 0, 1, 0);
  equal("a read that waits", NtReadFile(server, event, 0, 0, &one, a, 4, 0, 0), 0x103);
  equal("another, for an APC", NtReadFile(server, 0, ended, (void *)0x55, &two, b, 4, 0, 0), 0x103);
  NtDelayExecution(0, &tick);
  NtWriteFile(client, 0, 0, 0, &io, "one", 4, 0, 0);
  NtWriteFile(client, 0, 0, 0, &io, "two", 4, 0, 0);
  equal("the event", NtWaitForSingleObject(event, 0, &time), 0);
  equal("the status", one.status, 0);
  equal("the size", one.info, 4);
  equal("the data", *(U32 *)a, *(U32 *)"one");
  equal("the APC", NtDelayExecution(1, &tick), 0xC0);
  equal("is given its context", called, 0x55);
  equal("and the program's block", (U32)told, (U32)&two);
  equal("with the size", two.info, 4);
  // One that waits is cancelled by the address of its block.
  equal("a third read", NtReadFile(server, event, 0, 0, &one, a, 4, 0, 0), 0x103);
  equal("no such read", NtCancelIoFileEx(server, &two, &io), 0xC0000225);
  equal("the read is cancelled", NtCancelIoFileEx(server, &one, &io), 0);
  equal("its event", NtWaitForSingleObject(event, 0, &time), 0);
  equal("its status", one.status, 0xC0000120);
}

// For changes of a key wow64.dll hands through the program's block, which has the last result in it.
static void key(void) {
  H key, again, event;
  IOSB io[2] = {{0x10C, 0}, {5, 6}}, *own = 0;
  W path[] = L"\\Registry\\Machine\\narrow";
  USTR n = {sizeof path - 2, sizeof path, path}, value = {0, 0, path};
  OA oa = {sizeof oa, 0, &n, 0x40};
  // The other key has to be in another hive.
  W users[] = L"\\Registry\\User";
  USTR u = {sizeof users - 2, sizeof users, users};
  OA other = {sizeof other, 0, &u, 0x40};
  U32 size = 4096;
  long long now = 0;
  equal("a key", NtCreateKey(&key, 0xF003F, &oa, 0, 0, 1, 0), 0);
  NtCreateEvent(&event, 0x1F0003, 0, 1, 0);
  for (U32 i = 0; i < 4; i++) {
    if (i < 2) equal("it is watched", NtNotifyChangeKey(key, event, 0, 0, io, 4, 0, 0, 0, 1), 0x103);
    else equal("two are watched", NtNotifyChangeMultipleKeys(key, 1, &other, event, 0, 0, io, 4, 0, 0, 0, 1), 0x103);
    equal("nothing has happened", NtWaitForSingleObject(event, 0, &now), 0x102);
    equal("a change", NtSetValueKey(key, &value, 0, 4, &i, 4), 0);
    equal("is told of", NtWaitForSingleObject(event, 0, &now), 0);
    equal("with a status", io[0].status, 0x10C);
    equal("and no size", io[0].info, 0);
    equal("nothing else is written", io[1].status << 4 | io[1].info, 0x56);
  }
  equal("memory for a block", NtAllocateVirtualMemory(ME, (void **)&own, 0, &size, 0x3000, 4), 0);
  equal("the key again", NtCreateKey(&again, 0xF003F, &oa, 0, 0, 1, 0), 0);
  equal("is watched with that", NtNotifyChangeKey(again, event, 0, 0, own, 4, 0, 0, 0, 1), 0x103);
  size = 0;
  equal("which is freed", NtFreeVirtualMemory(ME, (void **)&own, &size, 0x8000), 0);
  equal("the watched key is closed", NtClose(again), 0);
  equal("and the event tells", NtWaitForSingleObject(event, 0, &now), 0);
  NtDeleteKey(key);
  NtClose(key);
  NtClose(event);
}

// Events, which wow64.dll hands through as they are.
static void events(void) {
  static const GUID id = {0x12345678, 0x9ABCDEF0, {1, 2, 3, 4, 5, 6, 7, 8}};
  static const U64 event[2] = {4 << 24, 1};
  U32 data = 0x11223344;
  PART part = {(U32)&data, 4, 0};
  U64 h = 0;
  equal("a provider of events", EtwEventRegister(&id, 0, 0, &h), 0);
  equal("has a handle", h != 0, 1);
  equal("an event", EtwEventWriteNoRegistration(&id, event, 1, &part), 0);
  equal("the provider goes", EtwEventUnregister(h), 0);
}

// The other process is this program with an argument, which another thread start gives it.
static void child(void) {
  static W name[300];
  USTR image = params->image, line = {2, 2, L"x"};
  CREATED made = {sizeof made};
  void *p;
  U32 wow = 0, exit[6] = {0}, got = 0;
  W magic = 0;
  long long long_time = -100000000;
  const W *prefix = L"\\??\\";
  int i = 0;
  // The path may or may not be one of the kernel's.
  if (image.buf[0] != '\\') for (; i < 4; i++) name[i] = prefix[i];
  for (int j = 0; j < image.len / 2; j++) name[i++] = image.buf[j];
  image = (USTR){i * 2, i * 2 + 2, name};
  equal("parameters", RtlCreateProcessParametersEx(&p, &params->image, 0, 0, &line, 0, 0, 0, 0, 0, 1), 0);
  equal("a process", RtlCreateUserProcess(&image, 64, p, 0, 0, 0, 1, 0, 0, &made), 0);
  equal("is one for 32 bits", NtQueryInformationProcess(made.process, 26, &wow, 4, 0) | !wow, 0);
  c.flags = FULL;
  equal("its first registers", NtGetContextThread(made.thread, &c), 0);
  equal("their segments", c.cs << 16 | c.fs, CS << 16 | FS);
  // EAX is where the program begins, and EBX its PEB.
  NtReadVirtualMemory(made.process, (void *)(c.ebx + 8), &wow, 4, &got);
  NtReadVirtualMemory(made.process, (void *)wow, &magic, 2, &got);
  equal("its PEB names its image", magic, 0x5A4D);
  c.ecx = c.ebx = 0;
  equal("they can be set", NtSetContextThread(made.thread, &c), 0);
  c.ecx = 1;
  NtGetContextThread(made.thread, &c);
  equal("and are", c.ecx, 0);
  NtResumeThread(made.thread, 0);
  equal("it ends", NtWaitForSingleObject(made.process, 0, &long_time), 0);
  NtQueryInformationProcess(made.process, 0, exit, sizeof exit, 0);
  equal("its result", exit[0], 0x55);
}

void __stdcall start(void) {
  peb = (B *)teb(0x30);
  params = *(PARAMS **)(peb + 0x10);
  if (params->command.len == 2) NtTerminateProcess(ME, 0x55);
  equal("the code segment", SELECTOR("cs"), CS);
  equal("the TEB tells where it is", *(U32 *)(teb(0x18) + 0x30), (U32)peb);
  equal("and where the other is", teb(0xFDC), -0x2000);
  memory();
  faults();
  across();
  threads();
  late();
  key();
  events();
  child();
  say("32-bit code: %u checks, %u failed\n", done, bad, 0);
  if (!bad) say("all passed\n", 0, 0, 0);
  NtTerminateProcess(ME, bad);
}
