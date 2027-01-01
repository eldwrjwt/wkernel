// vulkan-1.dll for guests: the host's Vulkan. Each function is a system call of its own, whose
// number is its place in functions.h; here is only who finds them by name.
#include "functions.h"

typedef unsigned long long U64;
typedef void (*Function)(void);

#define DECLARE(name) void name(void);
FUNCTIONS(DECLARE)
// Whether the host has function `n`, for an instance or a device.
U64 ask(U64 instance, U64 device, U64 n, U64 check);
Function vkGetInstanceProcAddr(U64, const char *);
Function vkGetDeviceProcAddr(U64, const char *);

// In the order of their names.
static const struct {
  const char *name;
  Function f;
} all[] = {
#define ENTRY(name) {#name, name},
    FUNCTIONS(ENTRY)};
enum { COUNT = sizeof all / sizeof *all };

static int compare(const char *a, const char *b) {
  while (*a && *a == *b) a++, b++;
  return (unsigned char)*a - (unsigned char)*b;
}

static Function find(U64 instance, U64 device, const char *name) {
  int low = 0, high = COUNT;
  while (low < high) {
    int i = (low + high) / 2, c = compare(name, all[i].name);
    if (!c) return ask(instance, device, i + 1, CHECK) ? all[i].f : 0;
    if (c < 0) high = i; else low = i + 1;
  }
  return 0;
}

Function vkGetInstanceProcAddr(U64 instance, const char *name) {
  if (!compare(name, "vkGetInstanceProcAddr")) return (Function)vkGetInstanceProcAddr;
  if (instance && !compare(name, "vkGetDeviceProcAddr")) return (Function)vkGetDeviceProcAddr;
  return find(instance, 0, name);
}
Function vkGetDeviceProcAddr(U64 device, const char *name) {
  if (!compare(name, "vkGetDeviceProcAddr")) return (Function)vkGetDeviceProcAddr;
  return find(0, device, name);
}

int start(void *module, unsigned reason, void *reserved) { return 1; }
