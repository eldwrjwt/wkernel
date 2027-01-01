// The part of wkgpu.dll that belongs to Windows: what d3d11.dll looks for, and a log if the
// environment names a file for it in WKGPU_LOG.
#include <windows.h>

#include <stdio.h>

#include "core.h"

System host;
static HANDLE file;

static void write(const char *line) {
  char text[300];
  int n = snprintf(text, sizeof text, "%lu: %s\r\n", GetCurrentProcessId(), line);
  DWORD done;
  WriteFile(file, text, n, &done, 0);
}

static BOOL CALLBACK start(INIT_ONCE *, void *, void **) {
  char path[MAX_PATH];
  DWORD n = GetEnvironmentVariableA("WKGPU_LOG", path, sizeof path);
  if (!n || n >= sizeof path) return TRUE;
  file = CreateFileA(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OPEN_ALWAYS, 0, 0);
  if (file != INVALID_HANDLE_VALUE) host.log = write;
  return TRUE;
}

extern "C" __declspec(dllexport) HRESULT WINAPI OpenAdapter10_2(ddi::OpenAdapter *o) {
  static INIT_ONCE once = INIT_ONCE_STATIC_INIT;
  InitOnceExecuteOnce(&once, start, 0, 0);
  return open_adapter(o);
}
