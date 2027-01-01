// What a file's attributes do, and that they stay with it.
typedef void *H;
typedef unsigned int U32;
typedef unsigned long long U64;
typedef unsigned short W;
#define API __declspec(dllimport)
API H CreateFileW(const W *, U32, U32, void *, U32, U32, H);
API int SetFileInformationByHandle(H, U32, const void *, U32);
API int CreateDirectoryW(const W *, void *);
API int DeleteFileW(const W *);
API int RemoveDirectoryW(const W *);
API int MoveFileExW(const W *, const W *, U32);
API int CopyFileW(const W *, const W *, int);
API U32 GetFileAttributesW(const W *);
API int SetFileAttributesW(const W *, U32);
API H FindFirstFileW(const W *, void *);
API int FindClose(H);
API U32 GetShortPathNameW(const W *, W *, U32);
API int CloseHandle(H);
API U32 GetLastError(void);
API H GetStdHandle(U32);
API int WriteFile(H, const void *, U32, U32 *, void *);
API void ExitProcess(U32);
API U32 NtQueryInformationFile(H, void *, void *, U32, U32);

static int bad;
static void text(const char *s) { U32 n = 0, w; while (s[n]) n++; WriteFile(GetStdHandle(-11), s, n, &w, 0); }
static void hex(U32 v) { char b[12]; int i = 11; b[i] = 0; do b[--i] = "0123456789abcdef"[v & 15]; while (v >>= 4); text(b + i); }
static void check(int line, U32 got, U32 want) {
  if (got == want) return;
  bad++; text("line 0x"); hex(line); text(": "); hex(got); text(", not "); hex(want); text(", error "); hex(GetLastError()); text("\r\n");
}
#define IS(a, b) check(__LINE__, (U32)(a), (U32)(b))
#define D L"C:\\attributes"
#define F D L"\\file"
enum { RO = 1, HID = 2, SYS = 4, DIR = 0x10, ARC = 0x20, NORMAL = 0x80, TEMP = 0x100, NOINDEX = 0x2000 };
enum { NEW = 1, ALWAYS = 2, OPEN = 3 };
#define READ 0x80000000
#define WRITE 0x40000000
#define DELETE 0x10000

// The error of opening a file, or zero.
static U32 try(const W *name, U32 access, U32 how, U32 flags) {
  H h = CreateFileW(name, access, 7, 0, how, flags | 0x2000000, 0);
  if (h == (H)-1) return GetLastError();
  CloseHandle(h);
  return 0;
}
static U32 found(const W *name) {
  U32 d[160];
  H h = FindFirstFileW(name, d);
  if (h == (H)-1) return -1;
  FindClose(h);
  return d[0];
}
static void clear(const W *name) { SetFileAttributesW(name, NORMAL); DeleteFileW(name); }

void start(void) {
  clear(F); clear(D L"\\second"); clear(D L"\\sub\\inside"); clear(D L"\\other\\inside");
  SetFileAttributesW(D L"\\sub", NORMAL); RemoveDirectoryW(D L"\\sub"); RemoveDirectoryW(D L"\\other");
  CreateDirectoryW(D, 0);
  SetFileAttributesW(D, NOINDEX); SetFileAttributesW(D, NORMAL);
  IS(GetFileAttributesW(D), DIR);

  // A new file has what it was made with, and is to be archived.
  IS(try(F, WRITE, NEW, HID), 0); IS(GetFileAttributesW(F), HID | ARC); IS(found(F), HID | ARC);
  // Who replaces it has to know of that.
  IS(try(F, WRITE, ALWAYS, NORMAL), 5);
  IS(try(F, WRITE, ALWAYS, HID | SYS), 0); IS(GetFileAttributesW(F), HID | SYS | ARC);
  IS(try(F, READ | WRITE, OPEN, 0), 0);
  IS(SetFileAttributesW(F, NORMAL), 1); IS(GetFileAttributesW(F), NORMAL); IS(found(F), NORMAL);
  IS(try(F, WRITE, ALWAYS, NORMAL), 0); IS(GetFileAttributesW(F), ARC);

  IS(SetFileAttributesW(F, HID | NOINDEX), 1);
  IS(try(F, WRITE, ALWAYS, HID), 0); IS(GetFileAttributesW(F), HID | NOINDEX | ARC);

  // Read-only.
  IS(SetFileAttributesW(F, RO), 1); IS(GetFileAttributesW(F), RO);
  IS(try(F, READ, OPEN, 0), 0); IS(try(F, WRITE, OPEN, 0), 5); IS(try(F, 4, OPEN, 0), 5);
  IS(try(F, 0x100, OPEN, 0), 0); IS(try(F, 0x2000000, OPEN, 0), 0);
  IS(try(F, WRITE, ALWAYS, RO), 5); IS(try(F, READ | DELETE, OPEN, 0x4000000), 5);
  IS(DeleteFileW(F), 0); IS(GetLastError(), 5);
  IS(CopyFileW(F, D L"\\second", 0), 1); IS(GetFileAttributesW(D L"\\second"), RO | ARC);
  IS(MoveFileExW(F, D L"\\second", 1), 0); IS(GetLastError(), 5);
  IS(SetFileAttributesW(D L"\\second", HID), 1);
  IS(MoveFileExW(F, D L"\\second", 1), 1); IS(GetFileAttributesW(D L"\\second"), RO | ARC);
  IS(GetFileAttributesW(F), -1);
  H h = CreateFileW(D L"\\second", DELETE, 7, 0, OPEN, 0, 0);
  U32 flags = 1; IS(SetFileInformationByHandle(h, 21, &flags, 4), 0);
  flags = 0x13; IS(SetFileInformationByHandle(h, 21, &flags, 4), 1);
  CloseHandle(h); IS(GetFileAttributesW(D L"\\second"), -1);

  // Made read-only, but for who makes it.
  IS(try(F, WRITE, NEW, RO | TEMP), 0); IS(GetFileAttributesW(F), RO | TEMP | ARC);
  IS(SetFileAttributesW(F, NOINDEX), 1); IS(GetFileAttributesW(F), NOINDEX);

  // Directories, and what is inside when they move.
  IS(CreateDirectoryW(D L"\\sub", 0), 1);
  IS(SetFileAttributesW(D L"\\sub", TEMP), 0); IS(GetLastError(), 87);
  IS(SetFileAttributesW(D L"\\sub", RO | HID), 1); IS(GetFileAttributesW(D L"\\sub"), DIR | RO | HID);
  IS(try(D L"\\sub\\inside", WRITE, NEW, SYS), 0);
  IS(RemoveDirectoryW(D L"\\sub"), 0);
  IS(MoveFileExW(D L"\\sub", D L"\\other", 0), 1); IS(GetFileAttributesW(D L"\\other"), DIR | RO | HID);
  IS(GetFileAttributesW(D L"\\other\\inside"), SYS | ARC);
  clear(D L"\\other\\inside");
  IS(RemoveDirectoryW(D L"\\other"), 0); IS(GetLastError(), 5);
  IS(SetFileAttributesW(D L"\\other", NORMAL), 1); IS(RemoveDirectoryW(D L"\\other"), 1);

  // Short names, where the image has some.
  W s[64]; U32 n = GetShortPathNameW(L"C:\\Program Files", s, 64);
  if (n == 11) {
    IS(s[9], '~'); IS(GetFileAttributesW(s), DIR | RO);
    U64 io[2]; U32 name[16] = {0};
    h = CreateFileW(L"C:\\Program Files", 0x80, 7, 0, OPEN, 0x2000000, 0);
    IS(NtQueryInformationFile(h, io, name, sizeof name, 21), 0); IS(name[0], 16); IS(name[1], 'P' | 'R' << 16);
    CloseHandle(h);
    h = CreateFileW(L"C:\\Windows", 0x80, 7, 0, OPEN, 0x2000000, 0);
    IS(NtQueryInformationFile(h, io, name, sizeof name, 21), 0xC0000034);
    CloseHandle(h);
    // The directory itself is listed without.
    U32 d[160];
    h = FindFirstFileW(L"C:\\Program Files\\*", d); FindClose(h);
    IS(((W *)d)[22], '.'); IS(((W *)d)[22 + 260], 0);
    text("with short names\r\n");
  }
  clear(F); RemoveDirectoryW(D);
  text(bad ? "attributes: FAILED\r\n" : "attributes: all passed\r\n");
  ExitProcess(bad != 0);
}
