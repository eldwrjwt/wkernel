// Files that the drive came with are changed, moved and deleted, and the system is started again:
// run twice with the same changes. What is there already says which time it is.
typedef void *H;
typedef unsigned int U32;
typedef unsigned long long U64;
typedef unsigned short W;
#define API __declspec(dllimport)
API H CreateFileW(const W *, U32, U32, void *, U32, U32, H);
API int SetFileInformationByHandle(H, U32, const void *, U32);
API int GetFileInformationByHandleEx(H, U32, void *, U32);
API int CreateHardLinkW(const W *, const W *, void *);
API int CreateDirectoryW(const W *, void *);
API int DeleteFileW(const W *);
API int RemoveDirectoryW(const W *);
API int MoveFileExW(const W *, const W *, U32);
API U32 GetFileAttributesW(const W *);
API int SetFileAttributesW(const W *, U32);
API int ReadFile(H, void *, U32, U32 *, void *);
API int WriteFile(H, const void *, U32, U32 *, void *);
API int LockFile(H, U32, U32, U32, U32);
API int UnlockFile(H, U32, U32, U32, U32);
API U32 SetFilePointer(H, int, int *, U32);
API int CloseHandle(H);
API U32 GetLastError(void);
API H GetStdHandle(U32);
API void ExitProcess(U32);
API H FindFirstFileW(const W *, void *);
API int FindNextFileW(H, void *);
API int FindClose(H);

API H CreateFileMappingW(H, void *, U32, U32, U32, const W *);
API H OpenFileMappingW(U32, int, const W *);
API void *MapViewOfFile(H, U32, U32, U32, U64);
API int UnmapViewOfFile(const void *);
API H CreateEventW(void *, int, int, const W *);
API int SetEvent(H);
API U32 WaitForSingleObject(H, U32);
API U32 GetModuleFileNameW(H, W *, U32);
API W *GetCommandLineW(void);
API int CreateProcessW(const W *, W *, void *, void *, int, U32, void *, const W *, void *, void *);
API int GetExitCodeProcess(H, U32 *);

static int bad;
static void text(const char *s) { U32 n = 0, w; while (s[n]) n++; WriteFile(GetStdHandle(-11), s, n, &w, 0); }
static void hex(U32 v) { char b[12]; int i = 11; b[i] = 0; do b[--i] = "0123456789abcdef"[v & 15]; while (v >>= 4); text(b + i); }
static void check(int line, U32 got, U32 want) {
  if (got == want) return;
  bad++; text("line 0x"); hex(line); text(": "); hex(got); text(", not "); hex(want); text(", error "); hex(GetLastError()); text("\r\n");
}
#define IS(a, b) check(__LINE__, (U32)(a), (U32)(b))
#define ETC L"C:\\Windows\\System32\\drivers\\etc"
#define D L"C:\\layers"
#define THERE(f) (GetFileAttributesW(f) != (U32)-1)
#define READ 0x80000000
#define WRITE 0x40000000
static H file(const W *name, U32 access, U32 share, U32 how) { return CreateFileW(name, access, share, 0, how, 0x02000000, 0); }
static U64 number(const W *name) { U64 id[3] = {0}; H h = file(name, 0x80, 7, 3); IS(GetFileInformationByHandleEx(h, 18, id, 24), 1); CloseHandle(h); return id[1]; }
static U32 links(const W *name) { struct { U64 a, b; U32 links; char deleted, dir; } s = {0}; H h = file(name, 0x80, 7, 3); GetFileInformationByHandleEx(h, 1, &s, 24); CloseHandle(h); return s.links; }
// The first four characters.
static U32 begins(const W *name) { U32 v = 0, n; H h = file(name, READ, 7, 3); if (h == (H)-1) return -1; ReadFile(h, &v, 4, &n, 0); CloseHandle(h); return v; }
static U32 put(const W *name, const char *four, U32 how) { U32 n = 0; H h = file(name, READ | WRITE, 7, how); if (h == (H)-1) return 0; WriteFile(h, four, 4, &n, 0); CloseHandle(h); return n; }
static U32 at(H h, int place) { U32 v = 0, n; SetFilePointer(h, place, 0, 0); ReadFile(h, &v, 4, &n, 0); return v; }
static U32 put_at(H h, int place, const char *four) { U32 n = 0; SetFilePointer(h, place, 0, 0); return WriteFile(h, four, 4, &n, 0) ? 0 : GetLastError(); }
#define IS4(name, s) IS(begins(name), *(const U32 *)(s))
static U32 count(const W *all) { static struct { U32 a[11]; W name[280]; } f; H h = FindFirstFileW(all, &f); U32 n = 0; if (h == (H)-1) return 0; do n++; while (FindNextFileW(h, &f)); FindClose(h); return n; }

#define LICENSE L"C:\\License.txt"
#define VIEW(h, access) ((volatile U32 *)MapViewOfFile(h, access, 0, 0, 0))
// Another process with a view of the file as the drive came with it.
static void other(void) {
  H seen = CreateEventW(0, 0, 0, L"layers seen"), changed = CreateEventW(0, 0, 0, L"layers changed");
  volatile U32 *v = VIEW(OpenFileMappingW(4, 0, L"layers view"), 4);
  U32 was = *v;
  SetEvent(seen); IS(WaitForSingleObject(changed, 20000), 0);
  IS(*v == was, 0); IS(*v, *(const U32 *)"# 1#"); IS(v[1024], *(const U32 *)"# 2#");
  SetEvent(seen); IS(WaitForSingleObject(changed, 20000), 0);
  IS(*v, *(const U32 *)"# 3#");
  ExitProcess(bad);
}
static void views(void) {
  static W me[300], line[] = L"layers other"; U32 start[26] = {104}, code = 1; H p[3];
  H seen = CreateEventW(0, 0, 0, L"layers seen"), changed = CreateEventW(0, 0, 0, L"layers changed");
  H a = file(LICENSE, READ, 3, 3), all = CreateFileMappingW(a, 0, 2, 0, 0, L"layers view");
  volatile U32 *v = VIEW(all, 4), *second = VIEW(all, 4);
  U32 later = v[1], was = *second;
  GetModuleFileNameW(0, me, 300);
  IS(CreateProcessW(me, line, 0, 0, 0, 0, 0, 0, start, p), 1);
  IS(WaitForSingleObject(seen, 20000), 0);
  // By a write.
  H b = file(LICENSE, READ | WRITE, 3, 3);
  IS(*second, was); IS(put_at(b, 0, "# 1#"), 0); IS(put_at(b, 4096, "# 2#"), 0);
  IS(*v, *(const U32 *)"# 1#"); IS(*second, *v); IS(second[1024], v[1024]); IS(v[1], later); IS(v[1024], *(const U32 *)"# 2#");
  SetEvent(changed); IS(WaitForSingleObject(seen, 20000), 0);
  // By another view.
  H some = CreateFileMappingW(b, 0, 4, 0, 0, 0); volatile U32 *w = VIEW(some, 2);
  *w = *(const U32 *)"# 3#"; IS(*v, *w); IS(at(a, 0), *w); IS(begins(LICENSE), *w);
  SetEvent(changed); WaitForSingleObject(p[0], 20000); GetExitCodeProcess(p[0], &code); IS(code, 0);
  UnmapViewOfFile((void *)v); UnmapViewOfFile((void *)second); CloseHandle(all); CloseHandle(a);
  // By a view that is the first to write, with one that is read-only there.
  UnmapViewOfFile((void *)w); CloseHandle(some); CloseHandle(b); CloseHandle(p[0]); CloseHandle(p[1]);
  a = file(ETC L"\\services", READ | WRITE, 3, 3); all = CreateFileMappingW(a, 0, 4, 0, 0, 0);
  v = VIEW(all, 4); was = *v; w = VIEW(all, 2); *w = ~was; IS(*v, ~was); IS(at(a, 0), ~was); *w = was; IS(*v, was);
  UnmapViewOfFile((void *)v); UnmapViewOfFile((void *)w); CloseHandle(all); CloseHandle(a);
}

static void change(void) {
  views();
  U64 id = number(ETC L"\\hosts"), dir = number(ETC);
  U32 many = count(ETC L"\\*");
  // Opened for writing and not written to, then written to.
  CloseHandle(file(ETC L"\\hosts", READ | WRITE, 7, 3));
  IS(number(ETC L"\\hosts") == id, 1);
  H other = file(ETC L"\\hosts", READ, 3, 3);
  IS(put(ETC L"\\hosts", "# 1#", 3), 4);
  IS(number(ETC L"\\hosts") == id, 1); IS4(ETC L"\\hosts", "# 1#");
  // Who had it open before sees what others write.
  IS(at(other, 0), *(const U32 *)"# 1#");
  // Who had it open still counts.
  IS(DeleteFileW(ETC L"\\hosts"), 0); IS(GetLastError(), 32);
  IS(LockFile(other, 0, 0, 4, 0), 1);
  IS(put(ETC L"\\hosts", "# 2#", 3), 0);
  CloseHandle(other);
  IS(count(ETC L"\\*"), many);
  // Locks and the number go on while it is copied, and so does who keeps others off.
  H a = file(ETC L"\\protocol", READ | WRITE, 7, 3), b = file(ETC L"\\protocol", READ | WRITE, 7, 3);
  id = number(ETC L"\\protocol");
  IS(LockFile(a, 0, 0, 4, 0), 1); IS(put_at(b, 0, "no! "), 33);
  IS(put_at(b, 8, "# 8#"), 0); IS(at(a, 8), *(const U32 *)"# 8#");
  IS(put_at(b, 0, "no! "), 33); IS(UnlockFile(a, 0, 0, 4, 0), 1); IS(put_at(b, 0, "# 0#"), 0); IS(at(a, 0), *(const U32 *)"# 0#");
  IS(number(ETC L"\\protocol") == id, 1);
  CloseHandle(a); CloseHandle(b);
  a = file(ETC L"\\services", READ | WRITE, 1, 3);
  U32 was = at(a, 4);
  IS(put_at(a, 4, "# 4#"), 0); IS(file(ETC L"\\services", WRITE, 7, 3) == (H)-1, 1); IS(GetLastError(), 32);
  IS(put_at(a, 4, (char *)&was), 0);
  CloseHandle(a);
  // Two names.
  IS(CreateHardLinkW(D L"\\second", ETC L"\\networks", 0), 1);
  IS(number(D L"\\second") == number(ETC L"\\networks"), 1); IS(links(D L"\\second"), 2);
  IS(put(D L"\\second", "# 2#", 3), 4); IS4(ETC L"\\networks", "# 2#");
  IS(put(ETC L"\\networks", "# 3#", 3), 4); IS4(D L"\\second", "# 3#");
  // By a third one of two that nobody has written to.
  IS(CreateHardLinkW(D L"\\third", ETC L"\\lmhosts.sam", 0), 1); IS(CreateHardLinkW(D L"\\fourth", D L"\\third", 0), 1);
  IS(links(D L"\\third"), 3);
  a = file(ETC L"\\lmhosts.sam", READ, 7, 3);
  IS(put(D L"\\fourth", "# 4#", 3), 4); IS4(D L"\\third", "# 4#"); IS(at(a, 0), *(const U32 *)"# 4#");
  CloseHandle(a);
  // Deleted, and another one in its place. One is only deleted.
  id = number(ETC L"\\lmhosts.sam");
  IS(DeleteFileW(ETC L"\\lmhosts.sam"), 1); IS(THERE(ETC L"\\lmhosts.sam"), 0); IS(count(ETC L"\\*"), many - 1);
  IS(put(ETC L"\\LMHOSTS.SAM", "new ", 1), 4); IS4(ETC L"\\lmhosts.sam", "new "); IS(number(ETC L"\\lmhosts.sam") != id, 1);
  IS(DeleteFileW(LICENSE), 1);
  // Moved without a change, and over another one.
  id = number(ETC L"\\services");
  was = begins(ETC L"\\services");
  IS(MoveFileExW(ETC L"\\services", ETC L"\\protocol", 1), 1);
  IS(number(ETC L"\\protocol") == id, 1); IS(begins(ETC L"\\protocol"), was); IS(THERE(ETC L"\\services"), 0);
  // A whole directory, and a new one with its name, which is empty.
  IS(MoveFileExW(ETC, D L"\\etc", 0), 1);
  IS(number(D L"\\etc") == dir, 1); IS(THERE(ETC), 0); IS(count(D L"\\etc\\*"), many - 1);
  IS(CreateDirectoryW(ETC, 0), 1); IS(count(ETC L"\\*"), 2);
  IS(put(D L"\\etc\\protocol", "# 4#", 3), 4); IS(number(D L"\\etc\\protocol") == id, 1);
  IS(SetFileAttributesW(D L"\\etc\\hosts", 2), 1);
  // One with something in it stays.
  IS(RemoveDirectoryW(D L"\\etc"), 0); IS(GetLastError(), 145);
}

static void again(void) {
  IS4(D L"\\etc\\hosts", "# 1#"); IS(GetFileAttributesW(D L"\\etc\\hosts"), 2);
  IS4(D L"\\etc\\networks", "# 3#"); IS4(D L"\\second", "# 3#");
  IS(number(D L"\\second") == number(D L"\\etc\\networks"), 1); IS(links(D L"\\second"), 2);
  IS(number(D L"\\third") == number(D L"\\fourth"), 1); IS(links(D L"\\third"), 2); IS4(D L"\\third", "# 4#");
  IS4(D L"\\etc\\lmhosts.sam", "new "); IS4(D L"\\etc\\protocol", "# 4#"); IS(THERE(D L"\\etc\\services"), 0);
  IS(THERE(LICENSE), 0);
  IS(THERE(ETC), 1); IS(count(ETC L"\\*"), 2); IS(THERE(ETC L"\\hosts"), 0);
  // All of it goes, and the directory comes back to its place.
  IS(RemoveDirectoryW(ETC), 1); IS(MoveFileExW(D L"\\etc", ETC, 0), 1);
  IS4(ETC L"\\hosts", "# 1#");
}

void start(void) {
  W *last = GetCommandLineW(); while (*last) last++;
  if (last[-1] == 'r') other();
  int first = CreateDirectoryW(D, 0);
  if (first) change(); else again();
  text(bad ? "layers: FAILED\r\n" : first ? "layers: all passed before the restart\r\n" : "layers: all passed\r\n");
  ExitProcess(bad);
}
