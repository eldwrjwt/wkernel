// Processes and threads that Windows cannot be without. The last letter of the command line says who ends:
// p the process, t a thread, and n the process after it has said that it can be done without.
typedef void *H;
typedef unsigned int U32;
typedef unsigned short W;
typedef unsigned long long U64;
typedef struct { char pad[0x28]; H out; char pad2[0x40]; W len, max; U32 pad3; W *command; } PARAMS;
typedef struct { char pad[0x20]; PARAMS *params; } PEB;
#define API __declspec(dllimport)
API U32 NtWriteFile(H, H, void *, void *, void *, const void *, U32, void *, void *);
API U32 NtSetInformationProcess(H, U32, void *, U32);
API U32 NtQueryInformationProcess(H, U32, void *, U32, U32 *);
API U32 NtSetInformationThread(H, U32, void *, U32);
API U32 NtQueryInformationThread(H, U32, void *, U32, U32 *);
API U32 NtCreateThreadEx(H *, U32, void *, H, void *, void *, U32, U64, U64, U64, void *);
API U32 NtWaitForSingleObject(H, U32, long long *);
API U32 NtTerminateProcess(H, U32);
API U32 NtTerminateThread(H, U32);
API U32 RtlAdjustPrivilege(U32, U32, U32, unsigned char *);
API PEB *RtlGetCurrentPeb(void);
#define PROCESS ((H)-1)
#define THREAD ((H)-2)
static H out; static int bad;
static void check(int line, U32 got, U32 want) {
  if (got == want) return;
  U64 io[2]; char s[] = "line 000 is wrong\n"; bad = 1;
  for (int i = 7; i > 4; i--, line /= 10) s[i] = '0' + line % 10;
  NtWriteFile(out, 0, 0, 0, io, s, sizeof s - 1, 0, 0);
}
#define IS(a, b) check(__LINE__, (a), (b))
static U32 yes = 1, no = 0;

static void other(void *x) {
  U32 is = 7;
  IS(NtQueryInformationThread(THREAD, 18, &is, 4, 0), 0); IS(is, 0);
  IS(NtSetInformationThread(THREAD, 18, &yes, 4), 0);
  IS(NtQueryInformationThread(THREAD, 18, &is, 4, 0), 0); IS(is, 1);
  if (bad) NtTerminateProcess(PROCESS, 1);
  NtTerminateThread(THREAD, 5);
}

void start(void) {
  PARAMS *p = RtlGetCurrentPeb()->params; W how = p->command[p->len / 2 - 1]; out = p->out;
  unsigned char old; U32 is = 7; H thread;
  // It takes the privilege to debug.
  IS(RtlAdjustPrivilege(20, 0, 0, &old), 0);
  IS(NtSetInformationProcess(PROCESS, 29, &yes, 4), 0xC0000061); IS(NtSetInformationThread(THREAD, 18, &yes, 4), 0xC0000061);
  IS(RtlAdjustPrivilege(20, 1, 0, &old), 0);
  IS(NtQueryInformationProcess(PROCESS, 29, &is, 4, 0), 0); IS(is, 0);
  if (how == 't') {
    long long limit = -50000000;
    IS(NtCreateThreadEx(&thread, 0x1FFFFF, 0, PROCESS, other, 0, 0, 0, 0, 0, 0), 0);
    NtWaitForSingleObject(thread, 0, 0); NtWaitForSingleObject(PROCESS, 0, &limit);
    NtTerminateProcess(PROCESS, 2);
  }
  IS(NtSetInformationProcess(PROCESS, 29, &yes, 4), 0);
  IS(NtQueryInformationProcess(PROCESS, 29, &is, 4, 0), 0); IS(is, 1);
  if (how == 'n' || bad) { IS(NtSetInformationProcess(PROCESS, 29, &no, 4), 0); IS(NtQueryInformationProcess(PROCESS, 29, &is, 4, 0), 0); IS(is, 0); }
  NtTerminateProcess(PROCESS, bad ? 1 : 7);
}
