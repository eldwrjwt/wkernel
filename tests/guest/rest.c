// The states of the Windows Notification Facility tell who watches them and whether what they told
// last has been taken in, which is measured on Windows 11. Two processes: B does what A says.
typedef void *H; typedef unsigned int U32; typedef unsigned short W; typedef unsigned char B8; typedef unsigned long long U64;
#define API __declspec(dllimport)
API U32 NtCreateWnfStateName(U64 *, U32, U32, U32, const void *, U32, const void *);
API U32 NtDeleteWnfStateName(const U64 *);
API U32 NtDeleteWnfStateData(const U64 *, const void *);
API U32 NtUpdateWnfStateData(const U64 *, const void *, U32, const void *, const void *, U32, U32);
API U32 NtQueryWnfStateNameInformation(const U64 *, U32, const void *, void *, U32);
API U32 NtSubscribeWnfStateChange(const U64 *, U32, U32, U64 *);
API U32 NtUnsubscribeWnfStateChange(const U64 *);
API U32 NtGetCompleteWnfStateSubscription(const U64 *, const U64 *, U32, U32, void *, U32);
API U32 NtSetWnfProcessNotificationEvent(H);
API H CreateEventW(void *, int, int, const W *);
API U32 WaitForSingleObject(H, U32);
API H CreateFileMappingW(H, void *, U32, U32, U32, const W *);
API void *MapViewOfFile(H, U32, U32, U32, U64);
API int VirtualProtect(void *, U64, U32, U32 *);
API void *VirtualAlloc(void *, U64, U32, U32);
API int FlushInstructionCache(H, const void *, U64);
API void Sleep(U32);
API void ExitProcess(U32);
API H GetStdHandle(U32);
API int WriteFile(H, const void *, U32, U32 *, void *);
API const W *GetCommandLineW(void);
API U32 GetModuleFileNameW(H, W *, U32);
typedef struct { U32 size; U64 a[3]; U32 b[8]; U64 c[5]; } START;
typedef struct { H process, thread; U32 pid, tid; } MADE;
API int CreateProcessW(const W *, W *, void *, void *, int, U32, void *, const W *, START *, MADE *);

static int bad;
static void text(const char *s) { U32 n = 0, w; while (s[n]) n++; WriteFile(GetStdHandle(-11), s, n, &w, 0); }
static void hex(U32 v) { char b[11]; int i = 10; b[i] = 0; do b[--i] = "0123456789abcdef"[v & 15]; while (v >>= 4); text(b + i); }

enum { NOTHING_MORE = 0x8000001A, INVALID = 0xC000000D, AGAIN = 0xC000022D, REGISTERED = 0xC0000718, NO_CLASS = 0xC0000003, NO_NAME = 0xC0000034 };
// Windows loses count when data are deleted that somebody has not fetched: the state never rests again.
enum { ANY = 9 };
enum { A, B };
// Fetches: with nothing to say about the last one, done with it, not able to deal with it now, done
// with the given events of it, and with an id that it did not have; done with it without room for
// another, as ntdll does it after each.
enum { SUB, UNSUB, GET, DONE, NO_ROOM, LATER, DONE_WITH, OTHER_ID, PUBLISH, CLEAR, DROP, FRESH, END_B };
typedef struct {
  U32 who, op, mask, seen;
  // The events fetched or an error, 0 for none, and the stamp; then whether anybody watches, and the rest.
  U32 events, stamp, watched, rest;
  const char *name;
} STEP;
#define NEW(n) {A, FRESH, 0, 0, 0, 0, 0, 0, n},
#define TELL(v) {A, PUBLISH, v}
#define DELETE {A, CLEAR}
#define NO_MORE_NAME {A, DROP}
#define END {A, END_B}
static const STEP steps[] = {
  NEW("nobody")
  TELL(1),
  {A, GET, 0, 0, 0, 0, 0, 1},
  NEW("one reads, one watches")
  {B, SUB, 0xe, ~0u, 0, 0, 0, 1},
  {B, GET, 0, 0, 0xc, 0, 0, 1},
  {B, DONE, 0, 0, 0, 0, 0, 1},
  {A, SUB, 0x11, 0x0, 0, 0, 1, 1},
  {B, GET, 0, 0, 0x2, 0, 1, 1},
  {B, DONE, 0, 0, 0, 0, 1, 1},
  TELL(1),
  {B, GET, 0, 0, 0, 0, 1, 0},
  {A, GET, 0, 0, 0x1, 1, 1, 0},
  {B, GET, 0, 0, 0, 0, 1, 0},
  {A, DONE, 0, 0, 0, 0, 1, 1},
  {B, GET, 0, 0, 0x8, 0, 1, 1},
  {B, DONE, 0, 0, 0, 0, 1, 1},
  {B, GET, 0, 0, 0, 0, 1, 1},
  TELL(2),
  TELL(3),
  {A, GET, 0, 0, 0x1, 3, 1, 0},
  {A, DONE, 0, 0, 0, 0, 1, 1},
  {B, GET, 0, 0, 0x8, 0, 1, 1},
  {B, DONE, 0, 0, 0, 0, 1, 1},
  TELL(4),
  {A, GET, 0, 0, 0x1, 4, 1, 0},
  TELL(5),
  {A, DONE, 0, 0, 0x1, 5, 1, 0},
  {B, GET, 0, 0, 0, 0, 1, 0},
  {A, DONE, 0, 0, 0, 0, 1, 1},
  {B, GET, 0, 0, 0x8, 0, 1, 1},
  {B, DONE, 0, 0, 0, 0, 1, 1},
  TELL(6),
  {A, GET, 0, 0, 0x1, 6, 1, 0},
  {A, LATER, 0, 0, 0, 0, 1, 0},
  {B, GET, 0, 0, 0, 0, 1, 0},
  {A, GET, 0, 0, 0, 0, 1, 0},
  {A, DONE, 0, 0, 0, 0, 1, 1},
  {B, GET, 0, 0, 0x8, 0, 1, 1},
  {B, DONE, 0, 0, 0, 0, 1, 1},
  TELL(7),
  {A, UNSUB, 0, 0, 0, 0, 0, 1},
  {B, GET, 0, 0, 0xc, 0, 0, 1},
  {B, DONE, 0, 0, 0, 0, 0, 1},
  {B, DONE, 0, 0, 0, 0, 0, 1},
  {B, GET, 0, 0, 0, 0, 0, 1},
  TELL(8),
  {B, GET, 0, 0, 0x8, 0, 0, 1},
  {A, SUB, 0x11, 0x0, 0, 0, 1, 0},
  {B, GET, 0, 0, 0, 0, 1, 0},
  {A, GET, 0, 0, 0x1, 8, 1, 0},
  {A, DONE, 0, 0, 0, 0, 1, 1},
  {B, GET, 0, 0, 0, 0, 1, 1},
  {B, DONE, 0, 0, 0xa, 0, 1, 1},
  {B, GET, 0, 0, 0, 0, 1, 1},
  {B, UNSUB, 0, 0, 0, 0, 1, 1},
  {A, UNSUB, 0, 0, 0, 0, 0, 1},
  NEW("another mask 1")
  {A, SUB, 0x1, 0x0, 0, 0, 1, 1},
  TELL(1),
  {A, GET, 0, 0, 0x1, 1, 1, 0},
  {A, DONE, 0, 0, 0, 0, 1, 1},
  {A, SUB, 0xe, 0x0, 0, 0, 0, 1},
  {A, GET, 0, 0, 0xc, 0, 0, 1},
  TELL(2),
  {A, GET, 0, 0, 0, 0, 0, 1},
  {A, SUB, 0x1f, 0x1, 0, 0, 1, 0},
  {A, GET, 0, 0, 0, 0, 1, 0},
  {A, DONE, 0, 0, 0xb, 2, 1, 0},
  {A, DONE, 0, 0, 0x8, 0, 1, 1},
  {A, UNSUB, 0, 0, 0, 0, 0, 1},
  NEW("another mask 10")
  {A, SUB, 0x10, 0x0, 0, 0, 0, 1},
  TELL(1),
  {A, GET, 0, 0, 0, 0, 0, 1},
  {A, DONE, 0, 0, 0, 0, 0, 1},
  {A, SUB, 0xe, 0x0, 0, 0, 0, 1},
  {A, GET, 0, 0, 0xc, 0, 0, 1},
  TELL(2),
  {A, GET, 0, 0, 0, 0, 0, 1},
  {A, SUB, 0x1f, 0x1, 0, 0, 1, 0},
  {A, GET, 0, 0, 0, 0, 1, 0},
  {A, DONE, 0, 0, 0xb, 2, 1, 0},
  {A, DONE, 0, 0, 0x8, 0, 1, 1},
  {A, UNSUB, 0, 0, 0, 0, 0, 1},
  NEW("another mask 11")
  {A, SUB, 0x11, 0x0, 0, 0, 1, 1},
  TELL(1),
  {A, GET, 0, 0, 0x1, 1, 1, 0},
  {A, DONE, 0, 0, 0, 0, 1, 1},
  {A, SUB, 0xe, 0x0, 0, 0, 0, 1},
  {A, GET, 0, 0, 0xc, 0, 0, 1},
  TELL(2),
  {A, GET, 0, 0, 0, 0, 0, 1},
  {A, SUB, 0x1f, 0x1, 0, 0, 1, 0},
  {A, GET, 0, 0, 0, 0, 1, 0},
  {A, DONE, 0, 0, 0xb, 2, 1, 0},
  {A, DONE, 0, 0, 0x8, 0, 1, 1},
  {A, UNSUB, 0, 0, 0, 0, 0, 1},
  NEW("two read")
  {B, SUB, 0x11, 0x0, 0, 0, 1, 1},
  {A, SUB, 0x19, 0x0, 0, 0, 1, 1},
  {A, GET, 0, 0, 0x8, 0, 1, 1},
  TELL(1),
  {A, GET, 0, 0, 0, 0, 1, 0},
  {A, DONE, 0, 0, 0x1, 1, 1, 0},
  {B, GET, 0, 0, 0x1, 1, 1, 0},
  {A, GET, 0, 0, 0, 0, 1, 0},
  {B, DONE, 0, 0, 0, 0, 1, 0},
  {A, GET, 0, 0, 0, 0, 1, 0},
  {A, DONE, 0, 0, 0x8, 0, 1, 1},
  TELL(2),
  DELETE,
  {A, GET, 0, 0, 0, 0, 1, 0},
  {B, GET, 0, 0, 0, 0, 1, 0},
  {B, UNSUB, 0, 0, 0, 0, 1, 0},
  {A, UNSUB, 0, 0, 0, 0, 0, ANY},
  NEW("late")
  TELL(1),
  {A, SUB, 0x11, 0x0, 0, 0, 1, 0},
  {A, GET, 0, 0, 0x1, 1, 1, 0},
  {A, DONE, 0, 0, 0, 0, 1, 1},
  {A, UNSUB, 0, 0, 0, 0, 0, 1},
  {A, SUB, 0x11, 0x1, 0, 0, 1, 1},
  {A, GET, 0, 0, 0, 0, 1, 1},
  {A, UNSUB, 0, 0, 0, 0, 0, 1},
  {A, SUB, 0x11, ~0u, 0, 0, 1, 0},
  {A, GET, 0, 0, 0x1, 1, 1, 0},
  {A, SUB, 0x11, 0x0, 0, 0, 1, 0},
  {A, GET, 0, 0, 0, 0, 1, 0},
  {A, UNSUB, 0, 0, 0, 0, 0, 1},
  NEW("come and go")
  {B, SUB, 0xe, 0x0, 0, 0, 0, 1},
  {B, GET, 0, 0, 0xc, 0, 0, 1},
  {B, DONE, 0, 0, 0, 0, 0, 1},
  {A, SUB, 0x1, 0x0, 0, 0, 1, 1},
  {A, UNSUB, 0, 0, 0, 0, 0, 1},
  {B, GET, 0, 0, 0x6, 0, 0, 1},
  {B, DONE, 0, 0, 0, 0, 0, 1},
  {A, SUB, 0x1, 0x0, 0, 0, 1, 1},
  {B, GET, 0, 0, 0x2, 0, 1, 1},
  {B, DONE, 0, 0, 0, 0, 1, 1},
  {A, UNSUB, 0, 0, 0, 0, 0, 1},
  {A, SUB, 0x1, 0x0, 0, 0, 1, 1},
  {B, GET, 0, 0, 0x6, 0, 1, 1},
  {B, DONE, 0, 0, 0, 0, 1, 1},
  {A, UNSUB, 0, 0, 0, 0, 0, 1},
  {B, GET, 0, 0, 0x4, 0, 0, 1},
  {B, DONE, 0, 0, 0, 0, 0, 1},
  NEW("rest and not")
  {A, SUB, 0x1, 0x0, 0, 0, 1, 1},
  {B, SUB, 0xe, 0x0, 0, 0, 1, 1},
  {B, GET, 0, 0, 0xa, 0, 1, 1},
  {B, DONE, 0, 0, 0, 0, 1, 1},
  TELL(1),
  {A, GET, 0, 0, 0x1, 1, 1, 0},
  {A, DONE, 0, 0, 0, 0, 1, 1},
  TELL(2),
  {B, GET, 0, 0, 0x8, 0, 1, 0},
  {B, DONE, 0, 0, 0, 0, 1, 0},
  {A, GET, 0, 0, 0x1, 2, 1, 0},
  {A, DONE, 0, 0, 0, 0, 1, 1},
  {B, GET, 0, 0, 0x8, 0, 1, 1},
  {B, DONE, 0, 0, 0, 0, 1, 1},
  {B, SUB, 0xe, 0x0, 0, 0, 1, 1},
  {B, GET, 0, 0, 0xa, 0, 1, 1},
  {B, DONE, 0, 0, 0, 0, 1, 1},
  {B, SUB, 0x8, 0x0, 0, 0, 1, 1},
  {B, GET, 0, 0, 0x8, 0, 1, 1},
  {B, DONE, 0, 0, 0, 0, 1, 1},
  {B, SUB, 0x6, 0x0, 0, 0, 1, 1},
  {B, GET, 0, 0, 0x2, 0, 1, 1},
  {B, DONE, 0, 0, 0, 0, 1, 1},
  TELL(3),
  {A, GET, 0, 0, 0x1, 3, 1, 0},
  {A, DONE, 0, 0, 0, 0, 1, 1},
  {B, GET, 0, 0, 0, 0, 1, 1},
  NEW("a second reader")
  {A, SUB, 0x1, 0x0, 0, 0, 1, 1},
  {B, SUB, 0xf, 0x0, 0, 0, 1, 1},
  {B, GET, 0, 0, 0xa, 0, 1, 1},
  {B, DONE, 0, 0, 0, 0, 1, 1},
  {A, UNSUB, 0, 0, 0, 0, 1, 1},
  {B, GET, 0, 0, 0, 0, 1, 1},
  {B, DONE, 0, 0, 0, 0, 1, 1},
  {A, SUB, 0x1, 0x0, 0, 0, 1, 1},
  {B, GET, 0, 0, 0, 0, 1, 1},
  {B, DONE, 0, 0, 0, 0, 1, 1},
  TELL(1),
  {B, GET, 0, 0, 0x1, 1, 1, 0},
  {B, DONE, 0, 0, 0, 0, 1, 0},
  {B, DONE, 0, 0, 0, 0, 1, 0},
  {A, GET, 0, 0, 0x1, 1, 1, 0},
  {A, DONE, 0, 0, 0, 0, 1, 1},
  {B, GET, 0, 0, 0x8, 0, 1, 1},
  {B, DONE, 0, 0, 0, 0, 1, 1},
  {B, SUB, 0xe, 0x1, 0, 0, 1, 1},
  {B, GET, 0, 0, 0xa, 0, 1, 1},
  {B, DONE, 0, 0, 0, 0, 1, 1},
  NEW("again")
  {A, SUB, 0x1, 0x0, 0, 0, 1, 1},
  TELL(1),
  {A, GET, 0, 0, 0x1, 1, 1, 0},
  {A, LATER, 0, 0, 0, 0, 1, 0},
  {A, GET, 0, 0, 0, 0, 1, 0},
  {A, GET, 0, 0, 0, 0, 1, 0},
  {A, GET, 0, 0, 0, 0, 1, 0},
  TELL(2),
  {A, GET, 0, 0, 0x1, 2, 1, 0},
  {A, LATER, 0, 0, 0, 0, 1, 0},
  {A, GET, 0, 0, 0, 0, 1, 0},
  {A, DONE, 0, 0, 0, 0, 1, 1},
  {A, DONE, 0, 0, 0, 0, 1, 1},
  NEW("the last seen")
  TELL(1),
  TELL(2),
  {A, SUB, 0x1, 0x1, 0, 0, 1, 0},
  {A, GET, 0, 0, 0x1, 2, 1, 0},
  {A, SUB, 0x1, 0x2, 0, 0, 1, 0},
  {A, DONE, 0, 0, 0, 0, 1, 1},
  {A, SUB, 0x1, 0x1, 0, 0, 1, 0},
  {A, GET, 0, 0, 0x1, 2, 1, 0},
  {A, DONE, 0, 0, 0, 0, 1, 1},
  {A, SUB, 0x1, 0x5, 0, 0, 1, 0},
  {A, GET, 0, 0, 0x1, 2, 1, 0},
  TELL(3),
  {A, GET, 0, 0, 0, 0, 1, 0},
  {A, DONE, 0, 0, 0x1, 3, 1, 0},
  TELL(4),
  {A, SUB, 0x1, 0x4, 0, 0, 1, 0},
  {A, GET, 0, 0, 0, 0, 1, 0},
  NEW("deleted")
  {A, SUB, 0x1, 0x0, 0, 0, 1, 1},
  {B, SUB, 0x8, 0x0, 0, 0, 1, 1},
  {B, GET, 0, 0, 0x8, 0, 1, 1},
  {B, DONE, 0, 0, 0, 0, 1, 1},
  TELL(1),
  DELETE,
  {A, GET, 0, 0, 0, 0, 1, 0},
  {B, GET, 0, 0, 0, 0, 1, 0},
  TELL(2),
  {A, GET, 0, 0, 0x1, 2, 1, 0},
  {A, DONE, 0, 0, 0, 0, 1, ANY},
  {B, UNSUB, 0, 0, 0, 0, 1, ANY},
  NEW("an unknown one")
  {A, SUB, 0x1, 0x0, 0, 0, 1, 1},
  TELL(1),
  {A, GET, 0, 0, 0x1, 1, 1, 0},
  {A, UNSUB, 0, 0, 0, 0, 0, 1},
  {A, DONE, 0, 0, 0, 0, 0, 1},
  NEW("deleted when taken in")
  {A, SUB, 1, 0, 0, 0, 1, 1},
  {B, SUB, 8, 0, 0, 0, 1, 1},
  {B, GET, 0, 0, 8, 0, 1, 1},
  {B, DONE, 0, 0, 0, 0, 1, 1},
  DELETE,
  {A, GET, 0, 0, 0, 0, 1, 1},
  TELL(1),
  {A, GET, 0, 0, 1, 1, 1, 0},
  {A, DONE, 0, 0, 0, 0, 1, 1},
  {B, GET, 0, 0, 8, 0, 1, 1},
  {B, DONE, 0, 0, 0, 0, 1, 1},
  DELETE,
  {A, GET, 0, 0, 0, 0, 1, 1},
  {A, SUB, 1, 5, 0, 0, 1, 1},
  {A, GET, 0, 0, 0, 0, 1, 1},
  {B, GET, 0, 0, 0, 0, 1, 1},
  NEW("others put off")
  {B, SUB, 0xe, 0, 0, 0, 0, 1},
  {B, GET, 0, 0, 0xc, 0, 0, 1},
  {B, LATER, 0, 0, 0, 0, 0, 1},
  {B, GET, 0, 0, 0, 0, 0, 1},
  {A, SUB, 1, 0, 0, 0, 1, 1},
  {B, GET, 0, 0, 2, 0, 1, 1},
  NEW("acknowledged wrongly")
  {A, SUB, 1, 0, 0, 0, 1, 1},
  TELL(1),
  {A, GET, 0, 0, 1, 1, 1, 0},
  {A, OTHER_ID, 0, 0, 0, 0, 1, 0},
  {A, DONE_WITH, 8, 0, 0, 0, 1, 1},
  {A, DONE_WITH, 0, 0, INVALID, 0, 1, 1},
  {A, DONE, 0, 0, 0, 0, 1, 1},
  NEW("acknowledged in part")
  TELL(1),
  {A, SUB, 0x1f, 0, 0, 0, 1, 0},
  {A, GET, 0, 0, 0xb, 1, 1, 0},
  {A, DONE_WITH, 2, 0, 8, 0, 1, 1},
  {A, DONE, 0, 0, 0, 0, 1, 1},
  TELL(2),
  {A, GET, 0, 0, 1, 2, 1, 0},
  {A, DONE, 0, 0, 8, 0, 1, 1},
  TELL(3),
  {A, LATER, 0, 0, 1, 3, 1, 0},
  {A, LATER, 0, 0, 0, 0, 1, 0},
  TELL(4),
  {A, DONE, 0, 0, 1, 4, 1, 0},
  {A, DONE, 0, 0, 8, 0, 1, 1},
  NEW("put off twice")
  {A, SUB, 1, 0, 0, 0, 1, 1},
  TELL(1),
  {A, GET, 0, 0, 1, 1, 1, 0},
  TELL(2),
  {A, LATER, 0, 0, 1, 2, 1, 0},
  {A, DONE, 0, 0, 0, 0, 1, 1},
  NEW("subscribed again before the first look")
  {A, SUB, 1, 0, 0, 0, 1, 1},
  {B, SUB, 0xe, 0, 0, 0, 1, 1},
  {A, UNSUB, 0, 0, 0, 0, 0, 1},
  {B, SUB, 0xe, 0, 0, 0, 0, 1},
  {B, GET, 0, 0, 0xe, 0, 0, 1},
  {B, DONE, 0, 0, 0, 0, 0, 1},
  {B, UNSUB, 0, 0, 0, 0, 0, 1},
  NEW("subscribed while another is behind")
  {A, SUB, 1, 0, 0, 0, 1, 1},
  TELL(1),
  {B, SUB, 0xf, 0, 0, 0, 1, 0},
  {B, GET, 0, 0, 3, 1, 1, 0},
  {B, DONE, 0, 0, 0, 0, 1, 0},
  {A, GET, 0, 0, 1, 1, 1, 0},
  {B, SUB, 0xf, 0, 0, 0, 1, 0},
  {A, DONE, 0, 0, 0, 0, 1, 0},
  {B, GET, 0, 0, 3, 1, 1, 0},
  {B, DONE, 0, 0, 8, 0, 1, 1},
  {B, DONE, 0, 0, 0, 0, 1, 1},
  {B, SUB, 0xf, 0, 0, 0, 1, 0},
  {B, GET, 0, 0, 0xb, 1, 1, 0},
  {B, SUB, 0xf, 0, 0, 0, 1, 0},
  {B, DONE, 0, 0, 3, 1, 1, 0},
  {B, DONE, 0, 0, 8, 0, 1, 1},
  NEW("the name is deleted")
  {A, SUB, 0x11, 0, 0, 0, 1, 1},
  {B, SUB, 0xf, 0, 0, 0, 1, 1},
  {B, GET, 0, 0, 0xa, 0, 1, 1},
  {B, DONE, 0, 0, 0, 0, 1, 1},
  TELL(1),
  {A, GET, 0, 0, 1, 1, 1, 0},
  NO_MORE_NAME,
  {A, GET, 0, 0, 0, 0, NO_NAME, NO_NAME},
  {A, DONE, 0, 0, 0x10, 0, NO_NAME, NO_NAME},
  {A, DONE, 0, 0, 0, 0, NO_NAME, NO_NAME},
  {B, GET, 0, 0, 0, 0, NO_NAME, NO_NAME},
  {B, DONE, 0, 0, 0, 0, NO_NAME, NO_NAME},
  {B, UNSUB, 0, 0, 0, 0, NO_NAME, NO_NAME},
  {A, UNSUB, 0, 0, 0, 0, NO_NAME, NO_NAME},
  NEW("no room")
  {B, SUB, 0xe, ~0u, 0, 0, 0, 1},
  {B, NO_ROOM, 0, 0, 0, 0, 0, 1},
  {B, DONE, 0, 0, 0xc, 0, 0, 1},
  {B, NO_ROOM, 0, 0, 0, 0, 0, 1},
  {B, DONE, 0, 0, 0, 0, 0, 1},
  NEW("the reader ends")
  {B, SUB, 0x11, 0x0, 0, 0, 1, 1},
  {A, SUB, 0xe, ~0u, 0, 0, 1, 1},
  {A, GET, 0, 0, 0xa, 0, 1, 1},
  {A, DONE, 0, 0, 0, 0, 1, 1},
  TELL(1),
  {A, GET, 0, 0, 0, 0, 1, 0},
  END,
  {A, GET, 0, 0, 0xc, 0, 0, 1},
  {A, DONE, 0, 0, 0, 0, 0, 1},
  {A, DONE, 0, 0, 0, 0, 0, 1},
};

typedef struct { volatile U32 turn; U32 op, mask, seen, events, stamp, status; U64 name; } SHARED;
static SHARED *s;
static U64 name, last, lastname, id;
static U32 lastevents;
typedef struct { U64 id, name; U32 stamp, size, events, tail[4], at; B8 data[0x1000]; } DELIVERY;
static DELIVERY d;

// ntdll has a thread that fetches, too. In this process it gets to hear that there is nothing.
static U32 (*fetch)(const U64 *, const U64 *, U32, U32, void *, U32);
static void alone(void) {
#ifdef __aarch64__
  static const U32 nothing[] = { 0x52800340, 0x72B00000, 0xD65F03C0 };  // mov w0, #0x1a; movk w0, #0x8000, lsl #16; ret
#else
  static const B8 nothing[] = { 0xB8, 0x1A, 0, 0, 0x80, 0xC3 };
#endif
  B8 *own = VirtualAlloc(0, 4096, 0x3000, 0x40), *its = (B8 *)NtGetCompleteWnfStateSubscription;
  U32 old;
  for (int i = 0; i < 32; i++) own[i] = its[i];
  VirtualProtect(its, 32, 0x40, &old);
  for (U32 i = 0; i < sizeof nothing; i++) its[i] = ((const B8 *)nothing)[i];
  FlushInstructionCache((H)-1, own, 32); FlushInstructionCache((H)-1, its, 32);
  fetch = (void *)own;
}
static void act(void) {
  s->events = s->stamp = 0;
  if (s->op == SUB) s->status = NtSubscribeWnfStateChange(&name, s->seen, s->mask, &id);
  else if (s->op == UNSUB) s->status = NtUnsubscribeWnfStateChange(&name);
  else {
    U64 which = last + (s->op == OTHER_ID);
    U32 what = s->op == DONE_WITH ? s->mask : lastevents, status = s->op == LATER ? AGAIN : 0;
    U32 r = s->op == NO_ROOM ? fetch(&lastname, &which, what, 0, 0, 0) : s->op == GET ? fetch(0, 0, 0, 0, &d, sizeof d) : fetch(&lastname, &which, what, status, &d, sizeof d);
    s->status = 0;
    if (r == NOTHING_MORE || s->op == NO_ROOM) return;
    if (r) { s->events = r; return; }
    last = d.id; lastevents = d.events; lastname = d.name; s->events = d.events; s->stamp = d.stamp;
    // What is told is its own count here.
    if (d.events & 1 ? d.size != 4 || *(U32 *)((B8 *)&d + d.at) != d.stamp : d.size != 0) s->status = 1;
    if (d.name != name || d.id != id) s->status = 2;
  }
}
static U32 about(U32 class) { U32 v = ~0u, r = NtQueryWnfStateNameInformation(&name, class, 0, &v, 4); return r ? r : v; }

void start(void) {
  // A permissive descriptor: everybody, everything.
  static const B8 all[] = { 1, 0, 4, 0x80, 0,0,0,0, 0,0,0,0, 0,0,0,0, 20,0,0,0, 2,0, 28,0, 1,0,0,0, 0,0, 20,0, 0,0,0,0x10, 1,1,0,0,0,0,0,1, 0,0,0,0 };
  static W path[300], line[] = L"rest !";
  START si = {sizeof si}; MADE m;
  int second = 0;
  for (const W *l = GetCommandLineW(); *l; l++) second |= *l == '!';
  s = MapViewOfFile(CreateFileMappingW((H)-1, 0, 4, 0, 4096, L"Local\\wnf-rest"), 6, 0, 0, 0);
  alone();
  // The one of ntdll, if it is there already, stays.
  H bell = CreateEventW(0, 0, 0, 0);
  NtSetWnfProcessNotificationEvent(bell);
  U32 twice = NtSetWnfProcessNotificationEvent(bell);
  if (second) for (s->turn = 0;; s->turn = 0) { while (!s->turn) Sleep(1); if (s->op == END_B) ExitProcess(0); name = s->name; act(); }
  if (twice != REGISTERED) { bad++; text("a second event: "); hex(twice); text("\r\n"); }
  GetModuleFileNameW(0, path, 300); s->turn = 1;
  if (!CreateProcessW(path, line, 0, 0, 1, 0, 0, 0, &si, &m)) { text("FAILED: no second process\r\n"); ExitProcess(1); }
  while (s->turn) Sleep(1);

  const char *part = "";
  for (U32 i = 0, n = 0; i < sizeof steps / sizeof *steps; i++, n++) {
    const STEP *t = &steps[i];
    U32 r = 0;
    switch (t->op) {
      case FRESH:
        part = t->name; n = 0;
        if (name) NtDeleteWnfStateName(&name);
        r = NtCreateWnfStateName(&name, 3, 4, 0, 0, 64, all); s->name = name;
        break;
      case PUBLISH: r = NtUpdateWnfStateData(&name, &t->mask, 4, 0, 0, 0, 0); break;
      case DROP: r = NtDeleteWnfStateName(&name); break;
      case CLEAR: r = NtDeleteWnfStateData(&name, 0); break;
      case END_B: s->op = END_B; s->turn = 1; WaitForSingleObject(m.process, -1); break;
      default:
        s->op = t->op; s->mask = t->mask; s->seen = t->seen;
        if (t->who == A) act(); else { s->turn = 1; while (s->turn) Sleep(1); }
        r = s->status;
        U32 watched = about(1), rest = about(2);
        if (s->events != t->events || s->stamp != t->stamp || watched != t->watched || (t->rest != ANY && rest != t->rest)) {
          bad++; text(part); text(", step 0x"); hex(n); text(": events "); hex(s->events); text(" stamp "); hex(s->stamp);
          text(" watched "); hex(watched); text(" rest "); hex(rest); text("\r\n");
        }
    }
    if (r) { bad++; text(part); text(", step 0x"); hex(n); text(": "); hex(r); text("\r\n"); }
  }
  if (about(3) != NO_CLASS) { bad++; text("class 3: "); hex(about(3)); text("\r\n"); }
  text(bad ? "FAILED\r\n" : "all passed\r\n");
  ExitProcess(bad);
}
