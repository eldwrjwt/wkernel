// Has the kernel start its graphics driver, then calls the driver's service. Exits with the
// step that went wrong in either.
typedef unsigned long long u64;
typedef struct { unsigned short len, max; unsigned pad; const unsigned short *at; } Str;
typedef struct { char pad[0x58]; void **callbacks; } PEB;
__declspec(dllimport) unsigned NtSetSystemInformation(unsigned, void *, unsigned);
__declspec(dllimport) unsigned NtTerminateProcess(void *, unsigned);
__declspec(dllimport) unsigned NtCallbackReturn(void *, unsigned, unsigned);

__attribute__((naked)) static unsigned service(u64 a, u64 b, u64 c, u64 d, u64 e, u64 f, u64 g, u64 h, u64 i, u64 j) {
#if defined(_M_ARM64)
  __asm__("svc #0x1000\n ret");
#else
  __asm__("movq %rcx, %r10\n movl $0x1000, %eax\n syscall\n ret");
#endif
}

static void called(u64 *in, unsigned len) {
  u64 out = in[0] + in[1];
  // A call within the call.
  unsigned r = service(1, 2, 3, 4, 5, 6, 7, 8, 9, 0);
  NtCallbackReturn(&out, sizeof out, len == 16 && r == 0 ? 0x123 : 0x321);
}

void start(PEB *peb) {
  static const unsigned short path[] = u"\\SystemRoot\\System32\\win32k.sys";
  static void *callbacks[2] = {0, called};
  Str name = {sizeof path - 2, sizeof path, 0, path};
  // SystemExtendServiceTableInformation
  unsigned r = NtSetSystemInformation(0x26, &name, sizeof name);
  peb->callbacks = callbacks;
  for (int i = 0; i < 1000 && r == 0; i++) r = service(1, 2, 3, 4, 5, 6, 7, 8, 9, 1);
  NtTerminateProcess((void *)-1, r & 0xFF);
}
