// vkd3d-proton takes its settings from the environment. Without one it would keep a file of compiled
// shaders in the directory of each program, and write what it finds to the program's standard error. We want
// that only if somebody asks for it, and the linker (--wrap) has the library ask here first. Built without
// optimisation at link time, which would not see that.
//
// Indirect arguments that change more than the numbers of a draw need an extension of Vulkan. Without it
// vkd3d-proton leaves the changes out and draws on, unless it is told to refuse them: that one is always set.
#include <stdio.h>
#include <string.h>

static constexpr struct { const char *name, *value; } OURS[] = {
    {"VKD3D_SHADER_CACHE_PATH", "0"}, // no file
    {"VKD3D_DEBUG", "none"},
    {"VKD3D_SHADER_DEBUG", "none"},
};

extern "C" bool __real_vkd3d_get_env_var(const char *name, char *value, size_t size);
extern "C" bool __wrap_vkd3d_get_env_var(const char *name, char *value, size_t size) {
  bool there = __real_vkd3d_get_env_var(name, value, size);
  if (!strcmp(name, "VKD3D_CONFIG")) {
    constexpr char REFUSE[] = "fail_unsupported_state_template";
    size_t n = there ? strlen(value) : 0;
    if (n + sizeof REFUSE < size) snprintf(value + n, size - n, "%s%s", n ? "," : "", REFUSE);
    return true;
  }
  if (there) return true;
  for (auto &o : OURS) if (!strcmp(name, o.name)) return snprintf(value, size, "%s", o.value), true;
  return false;
}
