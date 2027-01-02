// lose.dll, for a test in the guest: takes the place of vulkan-1.dll in System32, where the library has to be
// vulkan-2.dll then. guest_test12.exe has it lose the device.
// The exports are in build.sh: the other name of the second is declared already.
#include <windows.h>

#include "lose.h"

extern "C" void lose_now(bool now) { lose::now = now; }
extern "C" PFN_vkVoidFunction VKAPI_CALL wrapped(VkInstance i, const char *name) {
  static auto library = LoadLibraryExW(L"vulkan-2.dll", 0, LOAD_LIBRARY_SEARCH_SYSTEM32);
  if (!library) return nullptr;
  lose::real = reinterpret_cast<PFN_vkGetInstanceProcAddr>(reinterpret_cast<void *>(GetProcAddress(library, "vkGetInstanceProcAddr")));
  return lose::of_instance(i, name);
}
