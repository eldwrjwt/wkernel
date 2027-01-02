// The smallest guest: needs nothing of Windows, not even ntdll, and makes its system calls itself. It tries
// what a host may refuse. Each thing has a line, which begins before it is tried.
typedef void *H;
typedef unsigned int U32;
typedef unsigned short W;
typedef unsigned long long U64;
typedef struct { U64 len; H root; void *name; U64 flags; void *sd, *qos; } OA;
typedef struct { W len, max; U32 pad; W *s; } USTR;
// RTL_USER_PROCESS_PARAMETERS: the standard handles, the program, and a place for a window that we need for ourselves.
typedef struct { char pad[0x20]; H in, out, err; char pad2[0x28]; USTR image, command; U64 env; U32 child; } PARAMS;
typedef struct { char pad[0x20]; PARAMS *params; } PEB;
typedef struct { U64 attribute, size; void *value; U64 *back; } ATTRIBUTE;
#define SELF ((H)-1)

#ifdef __x86_64__
#define CALL(name, n) asm(".globl " #name "\n" #name ": mov %rcx, %r10\n mov $" #n ", %eax\n syscall\n ret\n");
#else
#define CALL(name, n) asm(".globl " #name "\n" #name ": svc #" #n "\n ret\n");
#endif
asm(".text\n.p2align 4\n");
#include "bare.h"
// A function that returns 7, in a page of its own, and how it returns 8.
#ifdef __x86_64__
asm(".p2align 12\n.globl seven\nseven: mov $7, %eax\n ret\n.p2align 12\n");
enum { EIGHT = 0x8B8 };
#else
asm(".p2align 12\n.globl seven\nseven: mov w0, #7\n ret\n.p2align 12\n");
enum { EIGHT = 0x52800100 };
#endif
U32 seven(void);

U32 NtWaitForSingleObject(H, U64, long long *);
U32 NtWriteFile(H, H, void *, void *, void *, const void *, U32, void *, void *);
U32 NtSetEvent(H, void *);
U32 NtAllocateVirtualMemory(H, void *, U64, U64 *, U32, U32);
U32 NtMapViewOfSection(H, H, void *, U64, U64, void *, U64 *, U32, U32, U32);
U32 NtTerminateProcess(H, U32);
U32 NtCreateEvent(H *, U32, OA *, U32, U32);
U32 NtCreateSection(H *, U32, OA *, U64 *, U32, U32, H);
U32 NtProtectVirtualMemory(H, void *, U64 *, U32, U32 *);
U32 NtCreateUserProcess(H *, H *, U32, U32, void *, void *, U32, U32, PARAMS *, void *, void *);
U32 NtFlushInstructionCache(H, void *, U64);

static H out; static int bad;
static void say(const char *s) { U64 io[2]; U32 n = 0; while (s[n]) n++; NtWriteFile(out, 0, 0, 0, io, s, n, 0, 0); }
static void result(U32 status, int right) {
  if (!status && right) { say("yes\n"); return; }
  bad++;
  if (!status) { say("NO, but nothing was refused\n"); return; }
  char s[] = "NO: 0x00000000\n";
  for (int i = 13; i > 5; i--, status >>= 4) s[i] = "0123456789abcdef"[status & 15];
  say(s);
}
static U32 map(H section, volatile U32 **at) { U64 size = 0; *at = 0; return NtMapViewOfSection(section, SELF, at, 0, 0, 0, &size, 1, 0, 4); }

// Writes code to a page and makes it run.
static U32 change(void *code, U32 *got) {
  void *at = code; U64 size = 4096; U32 old, s;
  if ((s = NtProtectVirtualMemory(SELF, &at, &size, 4, &old))) return s;
  *(volatile U32 *)code = EIGHT;
  if ((s = NtProtectVirtualMemory(SELF, &at, &size, 0x20, &old))) return s;
  if ((s = NtFlushInstructionCache(SELF, code, 4096))) return s;
  *got = ((U32 (*)(void))code)();
  return 0;
}

void start(PEB *peb) {
  PARAMS *p = peb->params; volatile U32 *one, *two; U32 s, got = 0; out = p->out;
  if (p->child == 42) {
    if ((s = map(p->in, &one))) NtTerminateProcess(SELF, s);
    one[1] = one[0] + 1; NtSetEvent(p->err, 0);
    NtTerminateProcess(SELF, 0);
  }
  say("hello from a bare PE\n");

  say("memory: "); void *page = 0; U64 size = 4096;
  s = NtAllocateVirtualMemory(SELF, &page, 0, &size, 0x3000, 4);
  if (!s) for (U32 i = 0; i < 1024; i++) ((volatile U32 *)page)[i] = ((U32 *)seven)[i];
  result(s, 1);
  say("new code runs: "); if (!s) s = change(page, &got); result(s, got == 8);
  say("code of the program runs after a change: "); got = seven(); s = got == 7 ? change((void *)seven, &got) : 0; result(s, got == 8);

  say("shared memory: "); OA inherited = {sizeof inherited, 0, 0, 2}; H section = 0, event = 0; size = 4096;
  s = NtCreateSection(&section, 0xF001F, &inherited, &size, 4, 0x8000000, 0);
  if (!s && !(s = map(section, &one)) && !(s = map(section, &two))) one[0] = 1234;
  result(s, !s && one != two && two[0] == 1234);
  int shared = !s;
  s = NtCreateEvent(&event, 0x1F0003, &inherited, 1, 0);

  say("a second process: "); H process = 0, thread; U32 n = 4;
  static W name[300] = L"\\??\\"; static U64 info[11] = {sizeof info};
  for (U32 i = 0; i < p->image.len / 2 && n < 299; i++) name[n++] = p->image.s[i];
  struct { U64 size; ATTRIBUTE a; } list = {sizeof list, {0x20005, n * 2, name, 0}};
  H in = p->in, err = p->err; p->in = section; p->err = event; p->child = 42;
  if (!s) s = NtCreateUserProcess(&process, &thread, 0x2000000, 0x2000000, 0, 0, 4, 0, p, info, &list);
  p->in = in; p->err = err; p->child = 0;
  result(s, 1);
  long long limit = -100000000;
  say("waiting for it: "); if (!s) s = NtWaitForSingleObject(event, 0, &limit); result(s, 1);
  say("it writes to shared memory: "); result(s, !s && shared && one[1] == 1235);
  say("its end: "); if (!s) s = NtWaitForSingleObject(process, 0, &limit); result(s, 1);

  say(bad ? "bare: FAILED\n" : "bare: all passed\n");
  NtTerminateProcess(SELF, bad ? 1 : 42);
}
