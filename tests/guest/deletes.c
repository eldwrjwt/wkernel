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
// FileDispositionInfo and FileDispositionInfoEx.
static int disposition(H h, char on) { return SetFileInformationByHandle(h, 4, &on, 1); }
static int extended(H h, U32 flags) { return SetFileInformationByHandle(h, 21, &flags, 4); }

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
  // A directory with something in it stays.
  h = file(D, BACKUP); IS(disposition(h, 1), 0); IS(GetLastError(), 145); CloseHandle(h); IS(THERE(F), 1);

  h = file(F, 0); IS(WriteFile(h, "abc", 3, &n, 0), 1); CloseHandle(h);
  IS(CreateHardLinkW(G, F, 0), 1); IS(CreateHardLinkW(G, F, 0), 0); IS(GetLastError(), 183);
  IS(DeleteFileW(F), 1); IS(THERE(F), 0);
  h = file(G, 0); IS(ReadFile(h, b, 4, &n, 0), 1); IS(n, 3); IS(b[2], 'c'); CloseHandle(h);
  IS(CreateHardLinkW(F, D, 0), 0); IS(GetLastError(), 5);
  IS(MoveFileExW(G, F, 0), 1); IS(THERE(G), 0);
  IS(DeleteFileW(F), 1); IS(RemoveDirectoryW(D), 1); IS(THERE(D), 0);
  text(bad ? "deletes: FAILED\r\n" : "deletes: all passed\r\n");
  ExitProcess(bad);
}
