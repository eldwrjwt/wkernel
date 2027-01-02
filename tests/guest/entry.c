// Checks what a guest may expect of a system call, whichever way it gets into the kernel:
// registers, contexts, APCs, exceptions, single steps, and threads that are suspended at
// any moment. Single steps are for x86-64 only. Exits with 0, or the number of the check that failed.
typedef void *H;
typedef unsigned long long U64;
typedef unsigned U32;
typedef struct { U64 status, info; } IOSB;
#define NT __declspec(dllimport) long
NT NtWriteFile(H, H, H, H, IOSB *, const void *, U32, void *, void *);
NT NtTerminateProcess(H, long);
NT NtTestAlert(void);
NT NtYieldExecution(void);
NT NtClearEvent(H);
NT NtQueueApcThread(H, void *, void *, void *, void *);
NT NtGetContextThread(H, void *);
NT NtSetContextThread(H, void *);
NT NtContinue(void *, int);
NT NtCreateThreadEx(H *, U32, void *, H, void *, void *, U32, U64, U64, U64, void *);
NT NtSuspendThread(H, U32 *);
NT NtCreateThreadStateChange(H *, U32, void *, H, U64);
NT NtChangeThreadState(H, H, U32, void *, U64, U64);
NT NtDelayExecution(unsigned char, long long *);
NT NtClose(H);
NT NtResumeThread(H, U32 *);
NT NtTerminateThread(H, long);
NT NtWaitForSingleObject(H, int, long long *);
NT NtQueryPerformanceCounter(U64 *, U64 *);
__declspec(dllimport) void *RtlAddVectoredExceptionHandler(U32, void *);
__declspec(dllimport) int _snprintf(char *, U64, const char *, ...);
typedef struct { char pad[0x20]; H in, out, err; } PARAMS;
typedef struct { char pad[0x20]; PARAMS *params; } PEB;

#ifdef __aarch64__
typedef struct {
  U32 flags, cpsr;
  U64 x[31], sp, pc, v[32][2];
  U32 fpcr, fpsr;
  U64 rest[15];
} __attribute__((aligned(16))) CONTEXT;
_Static_assert(sizeof(CONTEXT) == 0x390, "CONTEXT");
enum { FULL = 0x400007, SKIP = 4 };
#define PC(c) (c).pc
#define RESULT(c) (c).x[0]
#else
typedef struct {
  U64 home[6];
  U32 flags, mxcsr;
  unsigned short seg[6];
  U32 eflags;
  U64 dr[6];
  U64 rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8, r9, r10, r11, r12, r13, r14, r15, rip;
  unsigned char fx[512];
  U64 rest[58];
} __attribute__((aligned(16))) CONTEXT;
_Static_assert(sizeof(CONTEXT) == 0x4D0, "CONTEXT");
enum { FULL = 0x10000B, SKIP = 2 };
#define PC(c) (c).rip
#define RESULT(c) (c).rax
#endif
typedef struct { U32 code, flags; void *next, *at; } RECORD;
typedef struct { RECORD *rec; CONTEXT *ctx; } POINTERS;

static PEB *peb;
static int step;
// Whether this is for another processor: then there is a bitmap of the pages that are not.
#define translated (*(U64 *)((char *)peb + 0x368) != 0)

static void say(const char *f, U64 a, U64 b) {
  char s[160];
  IOSB io;
  int n = _snprintf(s, sizeof s, f, a, b);
  NtWriteFile(peb->params->out, 0, 0, 0, &io, s, n, 0, 0);
}
static void check(int ok, const char *what) {
  step++;
  if (ok) return;
  say("check %llu failed: ", step, 0);
  say("%s\n", (U64)what, 0);
  NtTerminateProcess((H)-1, step);
}

// call_checked(f, a, b, &status): fills every register that a call preserves with a pattern,
// calls f(a, b), and returns 0 if they all came back.
int call_checked(void *f, void *a, void *b, long *status);
#ifdef __aarch64__
__asm__(
  "        .globl call_checked\n"
  "call_checked:\n"
  "        sub  sp, sp, #192\n"
  "        stp  x19, x20, [sp]\n"
  "        stp  x21, x22, [sp, #16]\n"
  "        stp  x23, x24, [sp, #32]\n"
  "        stp  x25, x26, [sp, #48]\n"
  "        stp  x27, x28, [sp, #64]\n"
  "        stp  x29, x30, [sp, #80]\n"
  "        stp  d8, d9, [sp, #96]\n"
  "        stp  d10, d11, [sp, #112]\n"
  "        stp  d12, d13, [sp, #128]\n"
  "        stp  d14, d15, [sp, #144]\n"
  "        mrs  x9, fpcr\n"
  "        stp  x3, x9, [sp, #160]\n"
  "        str  x18, [sp, #176]\n"
  "        mov  x29, sp\n"
  "        mov  w9, #0x1C00000                     // flush to zero, round to zero\n"
  "        msr  fpcr, x9\n"
  "        mov  x9, #0x1111111111111111\n"
  "        mov  x10, #0x0101010101010101\n"
  "        .irp r, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28\n"
  "        add  x9, x9, x10\n"
  "        mov  x\\r, x9\n"
  "        .endr\n"
  "        .irp r, 8, 9, 10, 11, 12, 13, 14, 15\n"
  "        add  x9, x9, x10\n"
  "        fmov d\\r, x9\n"
  "        .endr\n"
  "        mov  x9, x0\n"
  "        mov  x0, x1\n"
  "        mov  x1, x2\n"
  "        blr  x9\n"
  "        mov  x11, sp\n"
  "        eor  x11, x11, x29                      // what differs\n"
  "        mov  sp, x29\n"
  "        ldp  x3, x12, [sp, #160]\n"
  "        str  w0, [x3]\n"
  "        ldr  x9, [sp, #176]\n"
  "        eor  x9, x9, x18\n"
  "        orr  x11, x11, x9\n"
  "        mrs  x9, fpcr\n"
  "        mov  w10, #0x1C00000\n"
  "        eor  x9, x9, x10\n"
  "        orr  x11, x11, x9\n"
  "        msr  fpcr, x12\n"
  "        mov  x9, #0x1111111111111111\n"
  "        mov  x10, #0x0101010101010101\n"
  "        .irp r, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28\n"
  "        add  x9, x9, x10\n"
  "        eor  x12, x\\r, x9\n"
  "        orr  x11, x11, x12\n"
  "        .endr\n"
  "        .irp r, 8, 9, 10, 11, 12, 13, 14, 15\n"
  "        add  x9, x9, x10\n"
  "        fmov x12, d\\r\n"
  "        eor  x12, x12, x9\n"
  "        orr  x11, x11, x12\n"
  "        .endr\n"
  "        cmp  x11, #0\n"
  "        cset w0, ne\n"
  "        ldp  x19, x20, [sp]\n"
  "        ldp  x21, x22, [sp, #16]\n"
  "        ldp  x23, x24, [sp, #32]\n"
  "        ldp  x25, x26, [sp, #48]\n"
  "        ldp  x27, x28, [sp, #64]\n"
  "        ldp  x29, x30, [sp, #80]\n"
  "        ldp  d8, d9, [sp, #96]\n"
  "        ldp  d10, d11, [sp, #112]\n"
  "        ldp  d12, d13, [sp, #128]\n"
  "        ldp  d14, d15, [sp, #144]\n"
  "        add  sp, sp, #192\n"
  "        ret\n"

        // The same calls without the stub: jump to its svc instruction, which is the first or,
        // after a jump to the kernel, the third.
  "        .globl past_stub\n"
  "past_stub:\n"
  "        ldr  w9, [x1]\n"
  "        lsr  w9, w9, #21\n"
  "        cmp  w9, #0x6A0\n"
  "        add  x10, x1, #8\n"
  "        csel x9, x1, x10, eq\n"
  "        br   x9\n"

        // Faults with every register that matters in use; the handler skips an instruction.
  "        .globl fault\n"
  "fault:\n"
  "        mov  x0, xzr\n"
  "        str  w0, [x0]\n"
  "        ret\n"
);
#else
__asm__(
  "        .intel_syntax noprefix\n"
  "        .globl call_checked\n"
  "call_checked:\n"
  "        push rbx\n"
  "        push rbp\n"
  "        push rsi\n"
  "        push rdi\n"
  "        push r12\n"
  "        push r13\n"
  "        push r14\n"
  "        push r15\n"
  "        sub  rsp, 0xE8\n"
  "        movaps [rsp + 0x40], xmm6\n"
  "        movaps [rsp + 0x50], xmm7\n"
  "        movaps [rsp + 0x60], xmm8\n"
  "        movaps [rsp + 0x70], xmm9\n"
  "        movaps [rsp + 0x80], xmm10\n"
  "        movaps [rsp + 0x90], xmm11\n"
  "        movaps [rsp + 0xA0], xmm12\n"
  "        movaps [rsp + 0xB0], xmm13\n"
  "        movaps [rsp + 0xC0], xmm14\n"
  "        movaps [rsp + 0xD0], xmm15\n"
  "        mov  [rsp + 0x20], r9\n"
  "        stmxcsr [rsp + 0x28]\n"
  "        fnstcw  [rsp + 0x2C]\n"
  "        mov  dword ptr [rsp + 0x30], 0xFF80     // flush to zero, round to zero\n"
  "        mov  dword ptr [rsp + 0x34], 0x0F7F\n"
  "        ldmxcsr [rsp + 0x30]\n"
  "        fldcw   [rsp + 0x34]\n"
  "        mov  rax, 0x1111111111111111\n"
  "        mov  r10, 0x0101010101010101\n"
  "        .irp r, rbx, rbp, rsi, rdi, r12, r13, r14, r15\n"
  "        add  rax, r10\n"
  "        mov  \\r, rax\n"
  "        .endr\n"
  "        .irp x, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15\n"
  "        add  rax, r10\n"
  "        movq xmm\\x, rax\n"
  "        punpcklqdq xmm\\x, xmm\\x\n"
  "        .endr\n"
  "        mov  rax, rcx\n"
  "        mov  rcx, rdx\n"
  "        mov  rdx, r8\n"
  "        call rax\n"
  "        mov  r9, [rsp + 0x20]\n"
  "        mov  [r9], eax\n"
  "        xor  ecx, ecx\n"
  "        pushfq\n"
  "        pop  rdx\n"
  "        and  edx, 0x400                         // direction\n"
  "        or   ecx, edx\n"
  "        mov  rax, 0x1111111111111111\n"
  "        mov  r10, 0x0101010101010101\n"
  "        .irp r, rbx, rbp, rsi, rdi, r12, r13, r14, r15\n"
  "        add  rax, r10\n"
  "        xor  \\r, rax\n"
  "        or   rcx, \\r\n"
  "        .endr\n"
  "        .irp x, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15\n"
  "        add  rax, r10\n"
  "        movq rdx, xmm\\x\n"
  "        xor  rdx, rax\n"
  "        or   rcx, rdx\n"
  "        movhlps xmm0, xmm\\x\n"
  "        movq rdx, xmm0\n"
  "        xor  rdx, rax\n"
  "        or   rcx, rdx\n"
  "        .endr\n"
  "        stmxcsr [rsp + 0x38]\n"
  "        mov  edx, [rsp + 0x38]\n"
  "        and  edx, 0xFFC0\n"
  "        xor  edx, 0xFF80\n"
  "        or   rcx, rdx\n"
  "        fnstcw [rsp + 0x38]\n"
  "        movzx edx, word ptr [rsp + 0x38]\n"
  "        xor  edx, 0x0F7F\n"
  "        or   rcx, rdx\n"
  "        ldmxcsr [rsp + 0x28]\n"
  "        fldcw   [rsp + 0x2C]\n"
  "        xor  eax, eax\n"
  "        test rcx, rcx\n"
  "        setne al\n"
  "        movaps xmm6, [rsp + 0x40]\n"
  "        movaps xmm7, [rsp + 0x50]\n"
  "        movaps xmm8, [rsp + 0x60]\n"
  "        movaps xmm9, [rsp + 0x70]\n"
  "        movaps xmm10, [rsp + 0x80]\n"
  "        movaps xmm11, [rsp + 0x90]\n"
  "        movaps xmm12, [rsp + 0xA0]\n"
  "        movaps xmm13, [rsp + 0xB0]\n"
  "        movaps xmm14, [rsp + 0xC0]\n"
  "        movaps xmm15, [rsp + 0xD0]\n"
  "        add  rsp, 0xE8\n"
  "        pop  r15\n"
  "        pop  r14\n"
  "        pop  r13\n"
  "        pop  r12\n"
  "        pop  rdi\n"
  "        pop  rsi\n"
  "        pop  rbp\n"
  "        pop  rbx\n"
  "        ret\n"

        // The same calls without the stub: jump to its syscall instruction.
  "        .globl past_stub\n"
  "past_stub:\n"
  "        mov  r10, rcx\n"
  "        mov  eax, [rdx + 4]\n"
  "        add  rdx, 18\n"
  "        jmp  rdx\n"

        // Calls rcx() while single-stepping.
  "        .globl stepped\n"
  "stepped:\n"
  "        sub  rsp, 0x28\n"
  "        pushfq\n"
  "        or   dword ptr [rsp], 0x100\n"
  "        popfq\n"
  "        call rcx\n"
  "        nop\n"
  "        pushfq\n"
  "        and  dword ptr [rsp], 0xFFFFFEFF\n"
  "        popfq\n"
  "        add  rsp, 0x28\n"
  "        ret\n"

        // Faults with every register that matters in use; the handler skips 2 bytes.
  "        .globl fault\n"
  "fault:\n"
  "        xor  eax, eax\n"
  "        mov  [rax], eax\n"
  "        ret\n"
  "        .att_syntax\n"
);
#endif
long past_stub(void *arg, void *stub);
long stepped(void *f);
void fault(void);

static volatile int faults, steps, apcs;

static long handler(POINTERS *p) {
  if (p->rec->code == 0xC0000005) {
    faults++;
    PC(*p->ctx) += SKIP;
    return -1;
  }
  if (p->rec->code == 0x80000004) {
    steps++;
    return -1;
  }
  return 0;
}

static void apc(void *a, void *b, void *c) { apcs += (U64)a + (U64)b + (U64)c; }

static long get_context(CONTEXT *c) { return NtGetContextThread((H)-2, c); }

static volatile int again;
static CONTEXT saved;

typedef struct { volatile U64 count, bad, go; char pad[104]; } SLOT;
static SLOT slots[4];

static long worker(SLOT *s) {
  long st;
  for (;;) {
    if (call_checked(NtTestAlert, 0, 0, &st) || st) s->bad = 1;
    if (call_checked(NtClearEvent, (H)0x7777, 0, &st) || st != (long)0xC0000008) s->bad = 2;
    s->count++;
  }
}

// One call at a random moment for each `go`, and no other until the next one: a thread that
// misses on its way out of the kernel that it is suspended never stops.
static long rare(SLOT *s) {
  U32 r = 1;
  for (U64 seen = 0;; seen++) {
    while (s->go == seen) {}
    r = r * 1103515245 + 12345;
    for (volatile U32 w = (r >> 16) & 127; w; w--) {}
    NtTestAlert();
    s->count++;
  }
}

static long quick(void *p) { return (long)(U64)p; }

static long sleeper(SLOT *s) {
  long long d = -100000;
  for (;;) {
    NtDelayExecution(0, &d);
    s->count++;
  }
}

static H thread(void *f, void *arg) {
  H h;
  check(NtCreateThreadEx(&h, 0x1FFFFF, 0, (H)-1, f, arg, 0, 0, 0, 0, 0) == 0, "thread creation");
  return h;
}

void start(PEB *p) {
  long st = 1, wait;
  long long soon = -20000000;
  CONTEXT c;
  peb = p;

  check(!call_checked(NtTestAlert, 0, 0, &st) && !st, "registers across a call");
  st = 1;
  check(!call_checked(past_stub, 0, NtTestAlert, &st) && !st, "registers across a bare syscall");
  check(past_stub((H)0x7777, NtClearEvent) == (long)0xC0000008, "a bare syscall's status");

  // APCs return into the stub with the status of the call.
  for (int i = 0; i < 100; i++) NtQueueApcThread((H)-2, apc, (void *)1, (void *)2, (void *)3);
  st = 1;
  check(!call_checked(NtTestAlert, 0, 0, &st) && !st, "registers across APCs");
  check(apcs == 600, "APCs");

  c.flags = FULL;
  check(!call_checked(get_context, &c, 0, &st) && !st, "registers across NtGetContextThread");
#ifdef __aarch64__
  // Behind the svc.
  check(c.pc == (U64)NtGetContextThread + (*(U32 *)NtGetContextThread >> 21 == 0x6A0 ? 4 : 12), "pc of the context");
  check(c.x[19] == 0x1212121212121212 && c.x[28] == 0x1B1B1B1B1B1B1B1B, "registers in the context");
  check(c.v[8][0] == 0x1C1C1C1C1C1C1C1C && c.v[15][0] == 0x2323232323232323, "v registers in the context");
  check(c.fpcr == 0x1C00000, "the control word in the context");
#else
  // A translated program's call is made by ntdll's own code for the processor, whose registers
  // these are.
  if (!translated) check(c.rip == (U64)NtGetContextThread + 20, "pc of the context");
  check(c.rbx == 0x1212121212121212 && c.rdi == 0x1515151515151515, "registers in the context");
  check(*(U64 *)(c.fx + 256) == 0x1A1A1A1A1A1A1A1A && *(U64 *)(c.fx + 408) == 0x2323232323232323,
        "xmm registers in the context");
  if (!translated) check((c.mxcsr & 0xFFC0) == 0xFF80 && *(unsigned short *)c.fx == 0x0F7F, "control words in the context");
#endif

  // Going back to where a call returned to. The stub's own return address is gone by then.
  saved.flags = FULL;
  st = NtGetContextThread((H)-2, &saved);
  if (translated) again = 2, st = 0x55;
  if (!again) {
    again = 1;
    RESULT(saved) = 0x55;
#ifdef __aarch64__
    saved.pc = saved.x[30];
#else
    saved.rip = *(U64 *)saved.rsp;
    saved.rsp += 8;
#endif
    check(st == 0, "NtGetContextThread");
    NtContinue(&saved, 0);
  } else if (again == 1) {
    again = 2;
    check(st == 0x55, "NtContinue");
    NtSetContextThread((H)-2, &saved);
  }
  check(again == 2 && st == 0x55, "NtSetContextThread");

  RtlAddVectoredExceptionHandler(1, handler);
  for (int i = 0; i < 100; i++) check(!call_checked(fault, 0, 0, &st), "registers across an exception");
  check(faults == 100, "exceptions");

#ifndef __aarch64__
  check(stepped(NtTestAlert) == 0, "a call in single steps");
  if (!translated) check(steps > 5, "single steps");
#endif

  // A suspended thread stops, wherever it is, and goes on as if nothing had happened.
  H h[4];
  for (int i = 0; i < 4; i++) {
    h[i] = thread(worker, &slots[i]);
    // A thread that has not started yet has no context.
    while (!slots[i].count) NtYieldExecution();
  }
  U32 r = 1;
  for (int n = 0; n < 20000; n++) {
    int i = n & 3;
    r = r * 1103515245 + 12345;
    for (volatile U32 w = (r >> 16) & 1023; w; w--) {}
    check(NtSuspendThread(h[i], 0) == 0, "suspending");
    U64 t0, t, f;
    NtQueryPerformanceCounter(&t0, &f);
    while (c.flags = FULL, NtGetContextThread(h[i], &c)) {
      NtYieldExecution();
      NtQueryPerformanceCounter(&t, &f);
      check(t - t0 < 5 * f, "a suspended thread runs on");
    }
    if (n % 7 == 0) check(NtSetContextThread(h[i], &c) == 0, "setting a context");
    U64 seen = slots[i].count;
    for (volatile int w = 200; w; w--) {}
    check(slots[i].count == seen, "a suspended thread is running");
    check(NtResumeThread(h[i], 0) == 0, "resuming");
  }
  for (int i = 0; i < 4; i++) {
    U64 seen = slots[i].count, t0, t, f;
    NtQueryPerformanceCounter(&t0, &f);
    while (slots[i].count == seen) {
      NtYieldExecution();
      NtQueryPerformanceCounter(&t, &f);
      check(t - t0 < 5 * f, "a resumed thread stands still");
    }
    check(!slots[i].bad, "registers of a suspended thread");
    NtTerminateThread(h[i], 0);
    wait = NtWaitForSingleObject(h[i], 0, &soon);
    check(wait == 0, "ending a thread");
  }
  slots[1].count = 0;
  h[0] = thread(rare, &slots[1]);
  for (int n = 0; n < 50000; n++) {
    U64 t0, t, f;
    slots[1].go++;
    NtSuspendThread(h[0], 0);
    NtQueryPerformanceCounter(&t0, &f);
    while (c.flags = FULL, slots[1].count && NtGetContextThread(h[0], &c)) {
      NtQueryPerformanceCounter(&t, &f);
      check(t - t0 < 2 * f, "a thread missed that it is suspended");
    }
    NtResumeThread(h[0], 0);
    while (slots[1].count != slots[1].go) {}
  }
  NtTerminateThread(h[0], 0);
  check(NtWaitForSingleObject(h[0], 0, &soon) == 0, "ending the thread");
  // A thread that waits in the kernel has a context too: the one of its call. What holds a thread
  // lets it go with the last handle.
  H hold, waiter = thread(sleeper, &slots[2]);
  int inside = 0;
  slots[2].count = 0;
  while (!slots[2].count) NtYieldExecution();
  for (int n = 0; n < 50; n++) {
    check(NtCreateThreadStateChange(&hold, 0x1F0001, 0, waiter, 0) == 0, "a thread state change");
    check(NtChangeThreadState(hold, h[1], 0, 0, 0, 0) < 0, "a state change for another thread");
    check(NtChangeThreadState(hold, waiter, 0, 0, 0, 0) == 0, "holding a thread");
    c.flags = FULL;
    check(NtGetContextThread(waiter, &c) == 0, "the context of a waiting thread");
#ifdef __aarch64__
    inside |= c.pc - (U64)NtDelayExecution < 32;
#else
    inside |= c.rip - (U64)NtDelayExecution < 32;
#endif
    U64 seen = slots[2].count;
    long long d = -300000;
    NtDelayExecution(0, &d);
    check(slots[2].count == seen, "a held thread is running");
    if (n & 1) check(NtChangeThreadState(hold, waiter, 1, 0, 0, 0) == 0, "letting a thread go");
    NtClose(hold);
    while (slots[2].count == seen) NtYieldExecution();
  }
  check(inside || translated, "pc of a waiting thread");
  NtTerminateThread(waiter, 0);
  check(NtWaitForSingleObject(waiter, 0, &soon) == 0, "ending the waiting thread");
  // Threads that are killed at all stages of their life.
  for (int i = 0; i < 200; i++) {
    H t = thread(i & 1 ? (void *)quick : (void *)worker, &slots[0]);
    for (volatile int w = i * 100; w; w--) {}
    NtTerminateThread(t, 0);
    check(NtWaitForSingleObject(t, 0, &soon) == 0, "ending a new thread");
  }
  say("all is well after %llu checks, %llu steps\n", step, steps);
  NtTerminateProcess((H)-1, 0);
}
