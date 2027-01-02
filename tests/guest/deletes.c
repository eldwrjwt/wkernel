// Files that are deleted with their last handle, unless it is taken back; and second names.
typedef void *H;
typedef unsigned int U32;
typedef unsigned long long U64;
typedef unsigned short W;
#define API __declspec(dllimport)
API H CreateFileW(const W *, U32, U32, void *, U32, U32, H);
API int SetFileInformationByHandle(H, U32, const void *, U32);
API int CreateHardLinkW(const W *, const W *, void *);
API int CreateDirectoryW(const W *, void *);
API int DeleteFileW(const W *);
API int RemoveDirectoryW(const W *);
API int MoveFileExW(const W *, const W *, U32);
API U32 GetFileAttributesW(const W *);
API int ReadFile(H, void *, U32, U32 *, void *);
API int CloseHandle(H);
API U32 GetLastError(void);
API H GetStdHandle(U32);
API int WriteFile(H, const void *, U32, U32 *, void *);
API void ExitProcess(U32);
API H CreateThread(void *, U64, void *, void *, U32, U32 *);
API U32 WaitForSingleObject(H, U32);
API H FindFirstChangeNotificationW(const W *, int, U32);
API int FindNextChangeNotification(H);
API int FindCloseChangeNotification(H);

static int bad;
static void text(const char *s) { U32 n = 0, w; while (s[n]) n++; WriteFile(GetStdHandle(-11), s, n, &w, 0); }
static void hex(U32 v) { char b[12]; int i = 11; b[i] = 0; do b[--i] = "0123456789abcdef"[v & 15]; while (v >>= 4); text(b + i); }
static void check(int line, U32 got, U32 want) {
  if (got == want) return;
  bad++; text("line 0x"); hex(line); text(": "); hex(got); text(", not "); hex(want); text(", error "); hex(GetLastError()); text("\r\n");
}
#define IS(a, b) check(__LINE__, (U32)(a), (U32)(b))
#define D L"C:\\deletes"
#define F D L"\\one"
#define G D L"\\two"
#define THERE(f) (GetFileAttributesW(f) != (U32)-1)
#define ON_CLOSE 0x04000000
#define BACKUP 0x02000000
static H file(const W *name, U32 flags) { H h = CreateFileW(name, 0xC0010000, 7, 0, 4, flags, 0); IS(h != (H)-1, 1); return h; }
// The error if it cannot be made.
static U32 new(const W *name) { H h = CreateFileW(name, 0xC0010000, 7, 0, 1, 0, 0); if (h == (H)-1) return GetLastError(); CloseHandle(h); return 0; }
// FileDispositionInfo and FileDispositionInfoEx.
static int disposition(H h, char on) { return SetFileInformationByHandle(h, 4, &on, 1); }
static int extended(H h, U32 flags) { return SetFileInformationByHandle(h, 21, &flags, 4); }

// One thread closes the handle that another renames or marks the file with, and opens the file again.
enum { ROUNDS = 4000 };
static H volatile shared; static volatile long turn;
static U32 racer(void *x) {
  static struct { U64 over; H root; U32 size; W name[16]; } to = {1, 0, 2 * (sizeof D / 2 + 3), D L"\\two"};
  for (long i = 1; i <= ROUNDS; i++) {
    while (turn < i) ;
    if (i % 3 == 0) SetFileInformationByHandle(shared, 3, &to, sizeof to); else if (i % 3 == 1) disposition(shared, 1); else extended(shared, 3);
    __atomic_store_n(&turn, -i, __ATOMIC_SEQ_CST);
    while (turn == -i) ;
  }
  return 0;
}
static void race(void) {
  U32 id; H t = CreateThread(0, 0, racer, 0, 0, &id), w = FindFirstChangeNotificationW(D, 0, 1), late;
  for (long i = 1; i <= ROUNDS && !bad; i++) {
    H h = file(F, 0), other = i & 1 ? file(F, 0) : 0; shared = h;
    // Somebody waits for the next change, so that it is told while the file is renamed.
    while (!WaitForSingleObject(w, 0)) FindNextChangeNotification(w);
    __atomic_store_n(&turn, i, __ATOMIC_SEQ_CST);
    for (volatile int n = i % 64 * 2500; n; n--) ;
    CloseHandle(h); late = CreateFileW(F, 0xC0010000, 7, 0, 3, 0, 0);
    while (turn != -i) ;
    if (late != (H)-1) CloseHandle(late);
    if (other) CloseHandle(other);
    // Whatever came first, nothing stays marked.
    h = file(F, 0); CloseHandle(h); DeleteFileW(F); DeleteFileW(G); IS(THERE(F), 0); IS(GetLastError(), 2);
    __atomic_store_n(&turn, 0, __ATOMIC_SEQ_CST);
  }
  if (!bad) IS(WaitForSingleObject(t, 10000), 0);
  FindCloseChangeNotification(w); CloseHandle(t);
}

void start(void) {
  U32 n; char b[4];
  CreateDirectoryW(D, 0);
  H h = file(F, 0); IS(disposition(h, 1), 1); IS(disposition(h, 0), 1); CloseHandle(h); IS(THERE(F), 1);
  h = file(F, 0); IS(disposition(h, 1), 1); CloseHandle(h); IS(THERE(F), 0);
  h = file(F, 0); IS(extended(h, 3), 1); IS(extended(h, 0), 1); CloseHandle(h); IS(THERE(F), 1);
  h = file(F, 0); IS(extended(h, 3), 1); CloseHandle(h); IS(THERE(F), 0);
  // It was opened to be deleted, which is another matter.
  h = file(F, ON_CLOSE); IS(disposition(h, 0), 1); CloseHandle(h); IS(THERE(F), 0);
  h = file(F, ON_CLOSE); IS(extended(h, 8), 1); CloseHandle(h); IS(THERE(F), 1);
  // Who else has it open keeps the name, that nobody can use; he may take it back.
  H other = file(F, 0); h = file(F, 0); IS(disposition(h, 1), 1); CloseHandle(h);
  IS(new(F), 5); IS(THERE(F), 0); IS(GetLastError(), 5); IS(disposition(other, 0), 1); IS(THERE(F), 1);
  h = file(F, ON_CLOSE); IS(THERE(F), 1); CloseHandle(h); IS(new(F), 5); CloseHandle(other); IS(THERE(F), 0); IS(GetLastError(), 2);
  // Unless it is to go at once.
  other = file(F, 0); h = file(F, 0); IS(extended(h, 3), 1); IS(new(F), 5); CloseHandle(h); IS(new(F), 0); CloseHandle(other); IS(THERE(F), 1);
  // A directory with something in it stays.
  h = file(D, BACKUP); IS(disposition(h, 1), 0); IS(GetLastError(), 145); CloseHandle(h); IS(THERE(F), 1);

  h = file(F, 0); IS(WriteFile(h, "abc", 3, &n, 0), 1); CloseHandle(h);
  IS(CreateHardLinkW(G, F, 0), 1); IS(CreateHardLinkW(G, F, 0), 0); IS(GetLastError(), 183);
  IS(DeleteFileW(F), 1); IS(THERE(F), 0);
  h = file(G, 0); IS(ReadFile(h, b, 4, &n, 0), 1); IS(n, 3); IS(b[2], 'c'); CloseHandle(h);
  IS(CreateHardLinkW(F, D, 0), 0); IS(GetLastError(), 5);
  IS(MoveFileExW(G, F, 0), 1); IS(THERE(G), 0);
  IS(DeleteFileW(F), 1); race(); IS(RemoveDirectoryW(D), 1); IS(THERE(D), 0);
  text(bad ? "deletes: FAILED\r\n" : "deletes: all passed\r\n");
  ExitProcess(bad);
}
