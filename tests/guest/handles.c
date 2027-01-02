// Copies of handles: with fewer rights, and with more, which the object's descriptor has to grant. Then
// what is told of their objects' names, and which can be closed.
typedef void *H;
typedef unsigned int U32;
typedef unsigned long long U64;
typedef unsigned short W;
typedef struct { U32 size; void *descriptor; int inherit; } ATTRIBUTES;
#define API __declspec(dllimport)
API H CreateFileMappingW(H, void *, U32, U32, U32, const W *);
API H CreateFileW(const W *, U32, U32, void *, U32, U32, H);
API H CreateEventW(void *, int, int, const W *);
API void *MapViewOfFile(H, U32, U32, U32, U64);
API int DuplicateHandle(H, H, H, H *, U32, int, U32);
API int InitializeSecurityDescriptor(void *, U32);
API int InitializeAcl(void *, U32, U32);
API int SetSecurityDescriptorDacl(void *, int, void *, int);
API int CloseHandle(H);
API U32 GetLastError(void);
API H GetStdHandle(U32);
API int WriteFile(H, const void *, U32, U32 *, void *);
API void ExitProcess(U32);
API U32 NtQueryObject(H, U32, void *, U32, U32 *);
API U32 NtClose(H);

static int bad;
static void text(const char *s) { U32 n = 0, w; while (s[n]) n++; WriteFile(GetStdHandle(-11), s, n, &w, 0); }
static void hex(U32 v) { char b[12]; int i = 11; b[i] = 0; do b[--i] = "0123456789abcdef"[v & 15]; while (v >>= 4); text(b + i); }
static void check(int line, U32 got, U32 want) {
  if (got == want) return;
  bad++; text("line 0x"); hex(line); text(": "); hex(got); text(", not "); hex(want); text(", error "); hex(GetLastError()); text("\r\n");
}
#define IS(a, b) check(__LINE__, (U32)(a), (U32)(b))
#define SELF ((H)-1)
#define WRITE 2
#define READ 4
static H copy(H h, U32 access, U32 options) { H n = 0; return DuplicateHandle(SELF, h, SELF, &n, access, 0, options) ? n : 0; }
static U32 length(H h, U32 n, U32 *need) { static U64 b[64]; *need = 0; return NtQueryObject(h, 1, b, n, need); }

void start(void) {
  U64 sd[5], acl[4]; ATTRIBUTES none = {sizeof none, sd, 0};
  IS(InitializeSecurityDescriptor(sd, 1), 1); IS(InitializeAcl(acl, sizeof acl, 2), 1); IS(SetSecurityDescriptorDacl(sd, 1, acl, 0), 1);
  // A list without entries: who made the section has every right to it, and nobody gets one from it.
  H all = CreateFileMappingW(SELF, &none, 4, 0, 4096, 0), read = copy(all, READ, 0);
  IS(all != 0, 1); IS(read != 0, 1);
  IS(copy(read, WRITE, 0), 0); IS(GetLastError(), 5);
  IS(copy(read, 0x80000000, 0), 0); IS(GetLastError(), 5);
  IS(copy(read, READ, 0) != 0, 1); IS(copy(read, 0, 2) != 0, 1); IS(copy(all, READ | WRITE, 0) != 0, 1);
  // The source is closed even if there is no copy.
  IS(copy(read, WRITE, 1), 0); IS(copy(read, READ, 0), 0); IS(GetLastError(), 6);
  // Without a descriptor nothing is kept from anybody.
  H open = CreateFileMappingW(SELF, 0, 4, 0, 4096, 0); read = copy(open, READ, 0);
  H wide = copy(read, WRITE | READ, 0); IS(wide != 0, 1); IS(MapViewOfFile(wide, WRITE, 0, 0, 0) != 0, 1);
  // With a name it has the list of the token, which gives the system everything.
  H event = CreateEventW(0, 1, 0, L"handles-test"), wait = copy(event, 0x100000, 0); IS(wait != 0, 1); IS(copy(wait, 0x1F0003, 0) != 0, 1);
  // The length of a name: a file tells of a part, others want room for all. Who has none needs no more than for that.
  U32 need; H f = CreateFileW(L"C:\\Windows", 0x80, 7, 0, 3, 0x2000000, 0), e = CreateEventW(0, 1, 0, 0);
  IS(length(f, 15, &need), 0xC0000004); IS(length(f, 16, &need), 0x80000005); IS(length(f, need - 1, &need), 0x80000005); IS(length(f, need, &need), 0);
  IS(length(e, 15, &need), 0xC0000004); IS(need, 16); IS(length(e, 16, &need), 0); IS(need, 16);
  IS(length(event, 18, &need), 0xC0000004); IS(length(event, need - 1, &need), 0xC0000004); IS(length(event, need, &need), 0);
  // What stands for the own process and the like can be closed, but no handle of the kernel.
  for (long long i = -6; i < 0; i++) IS(NtClose((H)i), 0);
  IS(NtClose((H)-7), 0xC0000008); IS(NtClose(0), 0xC0000008);
  for (U32 i = 4; i < 0x400; i += 4) IS(NtClose((H)(0xFFFFFFFF80000000 | i)), 0xC0000008);
  text(bad ? "handles: FAILED\r\n" : "handles: all passed\r\n");
  ExitProcess(bad);
}
