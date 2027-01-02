// The part of wkgpu.dll that belongs to Windows: what d3d11.dll looks for, and a log if the
// environment names a file for it in WKGPU_LOG. If that is a directory, with \ at its end, each process
// has a file of its own there: they run as different users. WKGPU_STAGING is for tests of surfaces.
#include <windows.h>

#include <stdio.h>
#include <string.h>

#include "core.h"
#include "dxvk.h"

System host = {nullptr, dxvk_level, dxvk_feature, dxvk_create, &dxvk_surfaces};
static HANDLE file;

static void write(const char *line) {
  char text[600];
  int n = snprintf(text, sizeof text, "%lu: %.500s\r\n", GetCurrentProcessId(), line);
  DWORD done;
  WriteFile(file, text, n, &done, 0);
}

static BOOL CALLBACK start(INIT_ONCE *, void *, void **) {
  // The runtime unloads a driver with its last device. Vulkan stays open, and DXVK has threads.
  HMODULE self;
  GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, (const wchar_t *)start, &self);
  surfaces_by_processor = GetEnvironmentVariableA("WKGPU_STAGING", nullptr, 0);
  char path[2 * MAX_PATH], exe[MAX_PATH];
  DWORD n = GetEnvironmentVariableA("WKGPU_LOG", path, MAX_PATH);
  if (!n || n >= MAX_PATH) return TRUE;
  if (path[n - 1] == '\\' && GetModuleFileNameA(0, exe, sizeof exe)) {
    const char *name = strrchr(exe, '\\');
    snprintf(path + n, sizeof path - n, "%s-%lu.txt", name ? name + 1 : exe, GetCurrentProcessId());
  }
  file = CreateFileA(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OPEN_ALWAYS, 0, 0);
  if (file != INVALID_HANDLE_VALUE) host.log = write;
  return TRUE;
}

extern "C" __declspec(dllexport) HRESULT WINAPI OpenAdapter10_2(ddi::OpenAdapter *o) {
  static INIT_ONCE once = INIT_ONCE_STATIC_INIT;
  InitOnceExecuteOnce(&once, start, 0, 0);
  return open_adapter(o);
}
