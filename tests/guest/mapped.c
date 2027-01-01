// A file that somebody has mapped is neither cut short nor deleted: its views keep what they
// show.
typedef void *H;
typedef unsigned int U32;
typedef unsigned long long U64;
typedef unsigned short W;
#define API __declspec(dllimport)
API H CreateFileW(const W *, U32, U32, void *, U32, U32, H);
API H CreateFileMappingW(H, void *, U32, U32, U32, const W *);
API void *MapViewOfFile(H, U32, U32, U32, U64);
API int UnmapViewOfFile(const void *);
API int SetFileInformationByHandle(H, U32, const void *, U32);
API int GetFileSizeEx(H, U64 *);
API int DeleteFileW(const W *);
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
#define F L"C:\\mapped.bin"
#define NONE ((H)-1)
enum { DISPOSITION = 4, ALLOCATION = 5, END = 6, DISPOSITION_EX = 21, USER_MAPPED = 1224, DENIED = 5, EMPTY = 1006 };
static H file(U32 how) { return CreateFileW(F, 0xC0010000, 7, 0, how, 0, 0); }
static int end(H h, U64 at) { return SetFileInformationByHandle(h, END, &at, 8); }
static U32 size(H h) { U64 n = 0; IS(GetFileSizeEx(h, &n), 1); return n; }
// Another file, to be put in the place of the first: FileRenameInfo, which knows no flags.
static int replace(const W *name) {
  struct { U32 replace, pad; H root; U32 bytes; W name[40]; } r = {1, 0, 0, 0, {0}};
  for (U32 i = 0; name[i]; i++) { r.name[i] = name[i]; r.bytes += 2; }
  H h = CreateFileW(L"C:\\mapped.new", 0xC0010000, 7, 0, 2, 0, 0); IS(h != NONE, 1);
  int ok = SetFileInformationByHandle(h, 3, &r, sizeof r); U32 e = GetLastError();
  if (!ok) { char yes = 1; SetFileInformationByHandle(h, DISPOSITION, &yes, 1); }
  CloseHandle(h); return ok ? 0 : e;
}
static void refused(H h) {
  IS(end(h, 0x3000), 0); IS(GetLastError(), USER_MAPPED); IS(end(h, 0), 0); IS(GetLastError(), USER_MAPPED);
  U64 few = 0x1000; IS(SetFileInformationByHandle(h, ALLOCATION, &few, 8), 0); IS(GetLastError(), USER_MAPPED);
  IS(file(2) == NONE, 1); IS(GetLastError(), USER_MAPPED); IS(file(5) == NONE, 1); IS(GetLastError(), USER_MAPPED);
  char yes = 1; IS(SetFileInformationByHandle(h, DISPOSITION, &yes, 1), 0); IS(GetLastError(), DENIED);
  IS(CreateFileW(F, 0xC0010000, 7, 0, 3, 0x04000000, 0) == NONE, 1); IS(GetLastError(), DENIED);
  IS(replace(F), DENIED); IS(size(h), 0x20000);
}

void start(void) {
  U32 n; static char all[0x20000]; all[0x1FFFF] = 7;
  H h = file(2), s = CreateFileMappingW(h, 0, 2, 0, 0, 0); IS(s, 0); IS(GetLastError(), EMPTY);
  IS(WriteFile(h, all, sizeof all, &n, 0), 1);
  // The section alone, a view alone; of less than the file, and one that copies what is written.
  s = CreateFileMappingW(h, 0, 2, 0, 0, 0); refused(h);
  volatile char *v = MapViewOfFile(s, 4, 0, 0x10000, 0x10000); CloseHandle(s); refused(h); IS(v[0xFFFF], 7);
  IS(end(h, 0x30000), 1); IS(size(h), 0x30000); IS(end(h, 0x20000), 1);
  IS(UnmapViewOfFile((void *)v), 1); IS(end(h, 0x3000), 1); IS(size(h), 0x3000);
  s = CreateFileMappingW(h, 0, 8, 0, 0x1000, 0); v = MapViewOfFile(s, 1, 0, 0, 0); CloseHandle(s);
  IS(end(h, 0xFFF), 1); v[1] = 1; IS(end(h, 0), 0); IS(GetLastError(), USER_MAPPED);
  // It goes from its directory all the same if it may live on.
  IS(SetFileInformationByHandle(h, DISPOSITION_EX, &(U32){3}, 4), 1); IS(SetFileInformationByHandle(h, DISPOSITION_EX, &(U32){0}, 4), 1);
  IS(UnmapViewOfFile((void *)v), 1); IS(end(h, 0), 1); IS(size(h), 0); CloseHandle(h); IS(DeleteFileW(F), 1);
  // A program that runs, this one.
  h = CreateFileW(L"C:\\mapped.exe", 0x80010000, 7, 0, 3, 0, 0); IS(h != NONE, 1);
  char yes = 1; IS(SetFileInformationByHandle(h, DISPOSITION, &yes, 1), 0); IS(GetLastError(), DENIED); CloseHandle(h);
  IS(replace(L"C:\\mapped.exe"), DENIED); IS(replace(F), 0); IS(DeleteFileW(F), 1);
  text(bad ? "mapped: FAILED\r\n" : "mapped: all passed\r\n");
  ExitProcess(bad);
}
