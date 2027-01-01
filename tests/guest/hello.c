// Imports ntdll only, so it runs as soon as the loader's own initialisation works.
typedef void *H;
typedef struct { unsigned long long status, info; } IOSB;
__declspec(dllimport) long NtWriteFile(H, H, H, H, IOSB *, const void *, unsigned long, void *, void *);
__declspec(dllimport) long NtTerminateProcess(H, long);
__declspec(dllimport) int _snprintf(char *, unsigned long long, const char *, ...);
typedef struct { char pad[0x20]; H in, out, err; } PARAMS;
typedef struct { char pad[0x20]; PARAMS *params; } PEB;

void start(PEB *peb) {
  IOSB io;
  char b[128];
  int n = _snprintf(b, sizeof b, "hello through ntdll, peb %s\n", peb ? "ok" : "missing");
  NtWriteFile(peb->params->out, 0, 0, 0, &io, b, n, 0, 0);
  NtTerminateProcess((H)-1, 7);
}
