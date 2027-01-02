// The states of the Windows Notification Facility of a session and of a user: everybody has his
// own, and only the system may name another one. Runs as the system in session 0, beside session 1.
typedef void *H;
typedef unsigned int U32;
typedef unsigned char B;
typedef unsigned long long U64;
#define API __declspec(dllimport)
API U32 NtCreateWnfStateName(U64 *, U32, U32, U32, const void *, U32, const void *);
API U32 NtDeleteWnfStateName(const U64 *);
API U32 NtUpdateWnfStateData(const U64 *, const void *, U32, const void *, const void *, U32, U32);
API U32 NtQueryWnfStateData(const U64 *, const void *, const void *, U32 *, void *, U32 *);
API U32 NtDeleteWnfStateData(const U64 *, const void *);
API U32 NtQueryWnfStateNameInformation(const U64 *, U32, const void *, void *, U32);
API U32 RtlAdjustPrivilege(U32, B, B, B *);
API void Sleep(U32);
API void ExitProcess(U32);
API H GetStdHandle(U32);
API int WriteFile(H, const void *, U32, U32 *, void *);

static int bad;
static void text(const char *s) { U32 n = 0, w; while (s[n]) n++; WriteFile(GetStdHandle(-11), s, n, &w, 0); }
static void hex(U32 v) { char b[11]; int i = 10; b[i] = 0; do b[--i] = "0123456789abcdef"[v & 15]; while (v >>= 4); text(b + i); }
static void check(int line, U32 got, U32 want) {
  if (got == want) return;
  bad++; text("line 0x"); hex(line); text(": "); hex(got); text(", not "); hex(want); text("\r\n");
}
#define IS(a, b) check(__LINE__, (U32)(a), (U32)(b))
enum { INVALID = 0xC000000D, NO_PRIVILEGE = 0xC0000061, NO_NAME = 0xC0000034, TCB = 7 };
enum { TEMPORARY = 3, SYSTEM = 0, SESSION = 1, USER = 2, PROCESS = 3, MACHINE = 4, HARDWARE = 5 };

static U32 stamp, value, size;
static U32 ask(const U64 *name, const void *whose) { stamp = value = ~0u; size = 4; return NtQueryWnfStateData(name, 0, whose, &stamp, &value, &size); }
static U32 tell(const U64 *name, U32 v, const void *whose) { return NtUpdateWnfStateData(name, &v, 4, 0, whose, 0, 0); }

// A permissive descriptor: everybody, everything.
static const B all[] = { 1, 0, 4, 0x80, 0,0,0,0, 0,0,0,0, 0,0,0,0, 20,0,0,0, 2,0, 28,0, 1,0,0,0, 0,0, 20,0, 0,0,0,0x10, 1,1,0,0,0,0,0,1, 0,0,0,0 };
static const B own[] = { 1,1,0,0,0,0,0,5, 18,0,0,0 }, other[] = { 1,1,0,0,0,0,0,5, 19,0,0,0 };

void start(void) {
  // The well-known state that the shell host of a session is ready. Nobody tells it on Core.
  const U64 ready = 0x13810338A3BC0835;
  const U32 zero = 0, one = 1, none = 77;
  U64 user = 0, machine = 0, no; U32 exists; B old;
  for (int i = 0; i < 300 && ask(&ready, &one) == INVALID; i++) Sleep(100);

  // Into another session, as the system.
  IS(tell(&ready, 5, &one), 0);
  IS(ask(&ready, &one), 0); IS(stamp, 1); IS(value, 5); IS(size, 4);
  IS(ask(&ready, 0), 0); IS(stamp, 0); IS(size, 0);
  IS(tell(&ready, 6, 0), 0);
  IS(ask(&ready, &zero), 0); IS(value, 6);
  IS(ask(&ready, &one), 0); IS(value, 5);
  IS(tell(&ready, 7, &none), INVALID); IS(ask(&ready, &none), INVALID);

  // Deleted data leaves the count.
  IS(NtDeleteWnfStateData(&ready, &one), 0);
  IS(ask(&ready, &one), 0); IS(stamp, 0); IS(size, 0);
  IS(tell(&ready, 8, &one), 0); IS(ask(&ready, &one), 0); IS(stamp, 2);

  // Of a user; a temporary name is only of its maker.
  IS(NtCreateWnfStateName(&user, TEMPORARY, USER, 0, 0, 4, all), 0);
  IS(tell(&user, 1, own), 0); IS(ask(&user, 0), 0); IS(value, 1);
  IS(ask(&user, other), NO_NAME);

  // What is of all has no other to name.
  IS(NtCreateWnfStateName(&machine, TEMPORARY, MACHINE, 0, 0, 4, all), 0);
  IS(tell(&machine, 1, 0), 0); IS(tell(&machine, 1, &zero), INVALID); IS(ask(&machine, &zero), INVALID);
  IS(NtCreateWnfStateName(&no, TEMPORARY, PROCESS, 0, 0, 4, all), INVALID);
  IS(NtCreateWnfStateName(&no, TEMPORARY, HARDWARE, 0, 0, 4, all), INVALID);

  // Without the privilege not even the own one may be named, but it may be used.
  IS(RtlAdjustPrivilege(TCB, 0, 0, &old), 0); IS(old, 1);
  IS(tell(&ready, 9, &one), NO_PRIVILEGE); IS(ask(&ready, &one), NO_PRIVILEGE);
  IS(NtDeleteWnfStateData(&ready, &one), NO_PRIVILEGE);
  IS(tell(&ready, 9, &zero), NO_PRIVILEGE); IS(tell(&ready, 9, &none), INVALID);
  IS(tell(&user, 9, own), NO_PRIVILEGE); IS(ask(&user, other), NO_PRIVILEGE);
  IS(tell(&ready, 10, 0), 0); IS(ask(&ready, 0), 0); IS(value, 10);
  IS(RtlAdjustPrivilege(TCB, 1, 0, &old), 0);
  IS(ask(&ready, &one), 0); IS(value, 8);

  IS(NtQueryWnfStateNameInformation(&user, 0, 0, &exists, 4), 0); IS(exists, 1);
  IS(NtDeleteWnfStateName(&user), 0);
  IS(NtQueryWnfStateNameInformation(&user, 0, 0, &exists, 4), 0); IS(exists, 0);
  IS(NtQueryWnfStateNameInformation(&user, 1, 0, &exists, 4), NO_NAME);
  IS(ask(&user, 0), NO_NAME); IS(tell(&user, 1, 0), NO_NAME);
  text(bad ? "FAILED\r\n" : "all passed\r\n");
  ExitProcess(bad);
}
