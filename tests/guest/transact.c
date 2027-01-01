// Transactions of the kernel transaction manager: the registry takes part, files do not.
typedef void *H;
typedef unsigned int U32;
typedef unsigned long long U64;
typedef unsigned short W;
typedef struct { W len, max; U32 pad; const W *text; } STR;
typedef struct { U32 len, pad; H root; STR *name; U32 flags, pad2; void *security, *quality; } OA;
typedef struct { U32 id[4], state, outcome; } BASIC;
#define API __declspec(dllimport)
API int NtCreateTransaction(H *, U32, OA *, void *, H, U32, U32, U32, U64 *, STR *);
API int NtCommitTransaction(H, int);
API int NtRollbackTransaction(H, int);
API int NtCommitRegistryTransaction(H, int);
API int NtQueryInformationTransaction(H, U32, void *, U32, U32 *);
API int NtCreateKeyTransacted(H *, U32, OA *, U32, STR *, U32, H, U32 *);
API int NtOpenKey(H *, U32, OA *);
API int NtDeleteKey(H);
API int NtClose(H);
API int RtlSetCurrentTransaction(H);
API void RtlInitUnicodeString(STR *, const W *);
API H CreateFileW(const W *, U32, U32, void *, U32, U32, H);
API U32 GetLastError(void);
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
#define IS(a, b) check(__LINE__, (U32)(U64)(a), (U32)(b))

static STR path;
static OA key = {sizeof key, 0, 0, &path, 0x40};
static H begin(void) {
  OA a = {sizeof a}; H t = 0; STR why; RtlInitUnicodeString(&why, L"test");
  IS(NtCreateTransaction(&t, 0x1F003F, &a, 0, 0, 0, 0, 0, 0, &why), 0);
  return t;
}
static U32 outcome(H t) { BASIC b = {{0}}; U32 n; IS(NtQueryInformationTransaction(t, 0, &b, sizeof b, &n), 0); IS(n, 24); return b.outcome; }
static void make(H t) { H k; IS(NtCreateKeyTransacted(&k, 0xF003F, &key, 0, 0, 1, t, 0), 0); NtClose(k); }

void start(void) {
  H t, k, f; struct { U64 a, b; U32 outcome, n; W text[8]; } p; U32 n;
  RtlInitUnicodeString(&path, L"\\Registry\\Machine\\Software\\wkernel transaction");
  t = begin(); IS(outcome(t), 1);
  IS(NtQueryInformationTransaction(t, 1, &p, sizeof p, &n), 0); IS(p.n, 8); IS(p.text[3], 't'); IS(n, 32);
  IS(NtCommitRegistryTransaction(t, 1), 0xC0000024);
  make(t); IS(NtRollbackTransaction(t, 1), 0); IS(outcome(t), 3);
  IS(NtOpenKey(&k, 0xF003F, &key), 0xC0000034); IS(NtCommitTransaction(t, 1), 0xC0190003); NtClose(t);
  t = begin(); make(t); IS(NtCommitTransaction(t, 1), 0); IS(outcome(t), 2); NtClose(t);
  IS(NtOpenKey(&k, 0xF003F, &key), 0); IS(NtDeleteKey(k), 0); NtClose(k);
  // Given up with the last handle.
  t = begin(); make(t); NtClose(t);
  for (int i = 0; i < 1000000 && !NtOpenKey(&k, 0xF003F, &key); i++) NtClose(k);
  IS(NtOpenKey(&k, 0xF003F, &key), 0xC0000034);
  // A file is not opened as if it took part.
  t = begin(); RtlSetCurrentTransaction(t);
  f = CreateFileW(L"C:\\Windows\\System32\\ntdll.dll", 0x80000000, 1, 0, 3, 0, 0); IS(f, -1); IS(GetLastError(), 6801);
  RtlSetCurrentTransaction(0); NtClose(t);
  f = CreateFileW(L"C:\\Windows\\System32\\ntdll.dll", 0x80000000, 1, 0, 3, 0, 0); IS(f == (H)-1, 0);
  text(bad ? "transactions FAILED\r\n" : "transactions passed\r\n");
  ExitProcess(bad);
}
