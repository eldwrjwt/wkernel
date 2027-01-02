// The part of wkgpu12.dll that belongs to Windows: what the runtime of Direct3D 12 looks for, and a log if
// the environment names a file for it in WKGPU_LOG. If that is a directory, with \ at its end, each
// process has a file of its own there: they run as different users.
#include <windows.h>

#include <stdio.h>
#include <string.h>

#include "core.h"
#include "create.h"

static HANDLE file;
static PFN_vkGetInstanceProcAddr vulkan;

static void write(const char *line) {
  char text[600];
  int n = snprintf(text, sizeof text, "%lu: %.500s\r\n", GetCurrentProcessId(), line);
  DWORD done;
  WriteFile(file, text, n, &done, 0);
}
static ddi::Result create(ID3D12Device **out) {
  if (vulkan) return new_device(vulkan, out);
  if (host.log) host.log("there is no Vulkan");
  return E_NOINTERFACE;
}
System host = {nullptr, create};

static BOOL CALLBACK start(INIT_ONCE *, void *, void **) {
  // The runtime unloads a driver with its last device. Vulkan stays open, and vkd3d-proton has threads.
  HMODULE self;
  GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, (const wchar_t *)start, &self);
  // Not from the directory of the program.
  if (HMODULE m = LoadLibraryExW(L"vulkan-1.dll", 0, LOAD_LIBRARY_SEARCH_SYSTEM32)) {
    vulkan = reinterpret_cast<PFN_vkGetInstanceProcAddr>(reinterpret_cast<void *>(GetProcAddress(m, "vkGetInstanceProcAddr")));
  }
  char path[2 * MAX_PATH], exe[MAX_PATH];
  DWORD n = GetEnvironmentVariableA("WKGPU_LOG", path, MAX_PATH);
  if (!n || n >= MAX_PATH) return TRUE;
  if (path[n - 1] == '\\' && GetModuleFileNameA(0, exe, sizeof exe)) {
    const char *name = strrchr(exe, '\\');
    snprintf(path + n, sizeof path - n, "%s-%lu-12.txt", name ? name + 1 : exe, GetCurrentProcessId());
  }
  file = CreateFileA(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OPEN_ALWAYS, 0, 0);
  if (file != INVALID_HANDLE_VALUE) host.log = write;
  return TRUE;
}

extern "C" __declspec(dllexport) HRESULT WINAPI OpenAdapter12(ddi::OpenAdapter *o) {
  static INIT_ONCE once = INIT_ONCE_STATIC_INIT;
  InitOnceExecuteOnce(&once, start, 0, 0);
  return open_adapter(o);
}
