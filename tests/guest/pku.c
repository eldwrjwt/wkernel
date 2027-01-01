// For `wkernel --pku`: reads and writes the kernel's heap, and exits with 0 if neither works.
typedef void *H;
typedef struct { unsigned code, flags; void *next, *at; unsigned n; unsigned long long info[15]; } RECORD;
typedef struct { RECORD *rec; char *ctx; } POINTERS;
__declspec(dllimport) long NtTerminateProcess(H, long);
__declspec(dllimport) long NtTestAlert(void);
__declspec(dllimport) void *RtlAddVectoredExceptionHandler(unsigned, void *);

static volatile int denied;
static volatile char *const heap = (char *)0x6000010000;

static long handler(POINTERS *p) {
  if (p->rec->code != 0xC0000005 || p->rec->info[1] != (unsigned long long)heap) return 0;
  denied++;
  *(unsigned long long *)(p->ctx + 0xF8) += 2;  // Rip: both instructions have two bytes.
  return -1;
}

void start(void) {
  RtlAddVectoredExceptionHandler(1, handler);
  for (int i = 0; i < 100; i++) {
    char c = 0;
    __asm__ volatile("movb (%1), %b0" : "+a"(c) : "d"(heap));
    if (denied != 2 * i + 1) NtTerminateProcess((H)-1, 1);
    __asm__ volatile("movb %b0, (%1)" : : "a"(c), "d"(heap));
    if (denied != 2 * i + 2) NtTerminateProcess((H)-1, 2);
    NtTestAlert();
  }
  NtTerminateProcess((H)-1, 0);
}
