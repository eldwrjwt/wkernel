// The security descriptors of files: what a new one gets, what is set later, and that it stays. What
// is expected is what Windows 11 was seen to do.
typedef void *H;
typedef unsigned char U8;
typedef unsigned short W;
typedef unsigned int U32;
typedef unsigned long long U64;
#define API __declspec(dllimport)
API H CreateFileW(const W *, U32, U32, void *, U32, U32, H);
API int CreateDirectoryW(const W *, void *);
API int DeleteFileW(const W *);
API int RemoveDirectoryW(const W *);
API int MoveFileExW(const W *, const W *, U32);
API int SetFileAttributesW(const W *, U32);
API int GetFileSecurityW(const W *, U32, void *, U32, U32 *);
API int CloseHandle(H);
API U32 GetLastError(void);
API H GetStdHandle(U32);
API int WriteFile(H, const void *, U32, U32 *, void *);
API void ExitProcess(U32);
API U32 NtSetSecurityObject(H, U32, void *);

static int bad;
static void text(const char *s) { U32 n = 0, w; while (s[n]) n++; WriteFile(GetStdHandle(-11), s, n, &w, 0); }
static void hex(U32 v) { char b[12]; int i = 11; b[i] = 0; do b[--i] = "0123456789abcdef"[v & 15]; while (v >>= 4); text(b + i); }
static void check(int line, U32 got, U32 want) {
  if (got == want) return;
  bad++; text("line 0x"); hex(line); text(": "); hex(got); text(", not "); hex(want); text(", error "); hex(GetLastError()); text("\r\n");
}
#define IS(a, b) check(__LINE__, (U32)(a), (U32)(b))
#define D L"C:\\descriptors"
#define ALL (1 << 28)
#define READ (1u << 31)
// Who: everyone, the creator as owner, administrators, the low label.
enum { WORLD, OWNER, ADMINS, LOW };
enum { OI = 1, CI = 2, NP = 4, IO = 8, ID = 16, LABEL = 0x11 };
enum { AUTO = 0x400, LABEL_AUTO = 0x800, PROTECTED = 0x1000 };
typedef struct { U32 kind, flags, mask, who; } ACE;

static U32 put(U8 *p, U32 who) {
  static const U32 s[4][4] = {{0x101, 1 << 24, 0}, {0x101, 3 << 24, 0}, {0x201, 5 << 24, 32, 544}, {0x101, 16 << 24, 0x1000}};
  U32 n = who == ADMINS ? 4 : 3;
  for (U32 i = 0; i < n; i++) ((U32 *)p)[i] = s[who][i];
  return n * 4;
}
static U32 list(U8 *p, const ACE *a, U32 n) {
  U32 at = 8;
  for (U32 i = 0; i < n; i++) {
    U32 s = 8 + put(p + at + 8, a[i].who);
    p[at] = a[i].kind; p[at + 1] = a[i].flags; *(W *)(p + at + 2) = s; *(U32 *)(p + at + 4) = a[i].mask; at += s;
  }
  *(U32 *)p = 2 | at << 16; *(U32 *)(p + 4) = n;
  return at;
}
// A descriptor in one piece with the administrators as owner, `n` entries and perhaps a label.
static void *make(U32 control, const ACE *a, U32 n, const ACE *label) {
  static U8 b[512]; U32 *h = (U32 *)b, at = 20;
  h[0] = 1 | (0x8004 | control) << 16; h[1] = at; at += put(b + at, ADMINS); h[2] = h[3] = 0;
  if (label) { h[0] |= 0x10 << 16; h[3] = at; at += list(b + at, label, 1); }
  h[4] = at; list(b + at, a, n);
  return b;
}
static void dir(const W *name, void *sd) { struct { U32 n; void *sd; int i; } a = {24, sd, 0}; IS(CreateDirectoryW(name, &a), 1); }
static void file(const W *name, void *sd) {
  struct { U32 n; void *sd; int i; } a = {24, sd, 0};
  H h = CreateFileW(name, 0x40000000, 7, &a, 2, 0, 0); IS(h != (H)-1, 1); CloseHandle(h);
}
static void set(const W *name, U32 info, void *sd) { H h = CreateFileW(name, 0x40000, 7, 0, 3, 0x2000000, 0); IS(NtSetSecurityObject(h, info, sd), 0); CloseHandle(h); }
static void entries(int line, const U8 *l, const ACE *a, U32 n) {
  check(line, *(W *)(l + 4), n); l += 8;
  for (U32 i = 0; i < n; i++, l += *(W *)(l + 2)) { check(line, l[0] | l[1] << 8, a[i].kind | a[i].flags << 8); check(line, *(U32 *)(l + 4), a[i].mask); check(line, ((U32 *)l)[2 + (l[9] == 1 ? 2 : 3)], (U32[]){0, 0, 544, 0x1000}[a[i].who]); }
}
// What a file shows: control bits without the one that the label is there, entries, and the label.
static void shows(int line, const W *name, U32 control, const ACE *a, U32 n, const ACE *label) {
  static U8 b[4096]; U32 need, *h = (U32 *)b;
  check(line, GetFileSecurityW(name, 0x17, b, sizeof b, &need), 1);
  check(line, h[0] >> 16 & ~0x10, control | 0x8004); check(line, ((U32 *)(b + h[1]))[3], 544);
  check(line, h[3] != 0, label != 0);
  if (label && h[3]) entries(line, b + h[3], label, 1);
  if (h[4]) entries(line, b + h[4], a, n); else check(line, 0, n);
}
#define A(...) (ACE[]){__VA_ARGS__}, sizeof(ACE[]){__VA_ARGS__} / sizeof(ACE)
#define SHOWS(...) shows(__LINE__, __VA_ARGS__)

void start(void) {
  static const W *const all[] = {D L"\\f", D L"\\moved", D L"\\sub\\f", D L"\\auto\\f", D L"\\auto\\g", D L"\\sub", D L"\\auto", D};
  for (int i = 0; i < 8; i++) { SetFileAttributesW(all[i], 0x80); DeleteFileW(all[i]); RemoveDirectoryW(all[i]); }
  ACE low = {LABEL, OI | CI | IO, 1, LOW}, down = {LABEL, OI | CI | ID, 1, LOW}, leaf = {LABEL, ID, 1, LOW};

  // The list that the Recycle Bin asks for: rights are spelled out, the same entry is there once.
  dir(D, make(PROTECTED, A({0, OI | CI, ALL, ADMINS}, {0, OI | CI | IO, ALL, OWNER}, {0, CI | NP, READ, WORLD}, {0, 0, READ, WORLD}, {0, 0, READ, WORLD}), &low));
  SHOWS(D, PROTECTED | LABEL_AUTO, A({0, OI | CI, 0x1F01FF, ADMINS}, {0, OI | CI | IO, ALL, OWNER}, {0, CI | NP, 0x120089, WORLD}, {0, 0, 0x120089, WORLD}), &low);
  // What is inside takes after it. The entries do not say so, as those of the list above do not.
  // The owner alone is given, so that the lists come from there.
  U32 mine[9] = {1 | 0x8000 << 16, 20}; put((U8 *)(mine + 5), ADMINS);
  dir(D L"\\sub", mine);
  SHOWS(D L"\\sub", LABEL_AUTO, A({0, OI | CI, 0x1F01FF, ADMINS}, {0, 0, 0x1F01FF, ADMINS}, {0, OI | CI | IO, ALL, OWNER}, {0, 0, 0x120089, WORLD}), &down);
  file(D L"\\f", mine); SHOWS(D L"\\f", LABEL_AUTO, A({0, 0, 0x1F01FF, ADMINS}), &leaf);
  // A list that is given takes nothing from above, and cannot say that it does.
  file(D L"\\sub\\f", make(AUTO, A({0, 0, READ, WORLD}), 0)); SHOWS(D L"\\sub\\f", LABEL_AUTO, A({0, 0, 0x120089, WORLD}), &leaf);

  // Set later, by who owns it; CreateFileW also asks for the attributes and to wait. Only who asks for it can say that a list takes after that above.
  set(D L"\\f", 4, make(AUTO, A({0, 0, READ, WORLD}), 0)); SHOWS(D L"\\f", LABEL_AUTO, A({0, 0, 0x120089, WORLD}), &leaf);
  set(D L"\\f", 4, make(AUTO | 0x100, A({0, ID, 0x100081, WORLD}), 0)); SHOWS(D L"\\f", AUTO | LABEL_AUTO, A({0, ID, 0x100081, WORLD}), &leaf);
  set(D L"\\f", 0x80000004, make(0, A({0, 0, 0x100081, WORLD}), 0)); SHOWS(D L"\\f", LABEL_AUTO, A({0, 0, 0x100081, WORLD}), &leaf);
  set(D L"\\f", 0x20000004, make(PROTECTED, A({0, 0, ALL, WORLD}), 0)); SHOWS(D L"\\f", PROTECTED | LABEL_AUTO, A({0, 0, 0x1F01FF, WORLD}), &leaf);

  // It stays when the file is emptied, moved or read-only.
  file(D L"\\f", make(0, A({0, 0, READ, ADMINS}), 0)); IS(SetFileAttributesW(D L"\\f", 1), 1);
  IS(MoveFileExW(D L"\\f", D L"\\moved", 0), 1); SHOWS(D L"\\moved", PROTECTED | LABEL_AUTO, A({0, 0, 0x1F01FF, WORLD}), &leaf);
  set(D L"\\moved", 4, make(0, A({0, 0, 0x100084, WORLD}), 0)); SHOWS(D L"\\moved", LABEL_AUTO, A({0, 0, 0x100084, WORLD}), &leaf);

  // Below a list that says where it is from, entries say so too.
  dir(D L"\\auto", mine); set(D L"\\auto", 4, make(AUTO | 0x100, A({0, OI, ALL, WORLD}), 0));
  file(D L"\\auto\\f", mine); SHOWS(D L"\\auto\\f", AUTO | LABEL_AUTO, A({0, ID, 0x1F01FF, WORLD}), &leaf);

  SetFileAttributesW(D L"\\moved", 0x80);
  text(bad ? "descriptors: FAILED\r\n" : "descriptors: all passed\r\n");
  ExitProcess(bad != 0);
}
