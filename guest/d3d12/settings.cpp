// vkd3d-proton takes its settings from the environment. Without one it would keep a file of compiled
// shaders in the directory of each program, and write what it finds to the program's standard error. We want
// that only if somebody asks for it, and the linker (--wrap) has the library ask here first. Built without
// optimisation at link time, which would not see that.
#include <stdio.h>
#include <string.h>

static constexpr struct { const char *name, *value; } OURS[] = {
    {"VKD3D_SHADER_CACHE_PATH", "0"}, // no file
    {"VKD3D_DEBUG", "none"},
    {"VKD3D_SHADER_DEBUG", "none"},
};

extern "C" bool __real_vkd3d_get_env_var(const char *name, char *value, size_t size);
extern "C" bool __wrap_vkd3d_get_env_var(const char *name, char *value, size_t size) {
  if (__real_vkd3d_get_env_var(name, value, size)) return true;
  for (auto &o : OURS) if (!strcmp(name, o.name)) return snprintf(value, size, "%s", o.value), true;
  return false;
}
