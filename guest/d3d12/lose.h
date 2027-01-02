// For tests: a Vulkan that loses the device when it is told to. It stands between vkd3d-proton and the library.
#pragma once
#include <string.h>

#include <atomic>

#include "create.h"

namespace lose {

inline std::atomic<bool> now;
inline PFN_vkGetInstanceProcAddr real;
inline PFN_vkGetDeviceProcAddr real_device;
inline PFN_vkQueueSubmit2 submit;
inline PFN_vkWaitSemaphores wait;

inline VKAPI_ATTR VkResult VKAPI_CALL submit_or_not(VkQueue q, uint32_t n, const VkSubmitInfo2 *s, VkFence f) {
  return now ? VK_ERROR_DEVICE_LOST : submit(q, n, s, f);
}
// One that is waiting already hears of it too, as it would from a driver.
inline VKAPI_ATTR VkResult VKAPI_CALL wait_or_not(VkDevice d, const VkSemaphoreWaitInfo *w, uint64_t timeout) {
  constexpr uint64_t STEP = 10'000'000;
  for (uint64_t waited = 0;; waited += STEP) {
    if (now) return VK_ERROR_DEVICE_LOST;
    if (timeout - waited <= STEP) return wait(d, w, timeout - waited);
    if (VkResult r = wait(d, w, STEP); r != VK_TIMEOUT) return r;
  }
}
inline VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL of_device(VkDevice d, const char *name) {
  auto f = real_device(d, name);
  auto ours = [&](auto &kept, auto *own) { return kept = reinterpret_cast<std::remove_reference_t<decltype(kept)>>(f), reinterpret_cast<PFN_vkVoidFunction>(own); };
  if (!strcmp(name, "vkQueueSubmit2")) return ours(submit, submit_or_not);
  if (!strcmp(name, "vkWaitSemaphores")) return ours(wait, wait_or_not);
  return f;
}
inline VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL of_instance(VkInstance i, const char *name) {
  auto f = real(i, name);
  if (strcmp(name, "vkGetDeviceProcAddr")) return f;
  return real_device = reinterpret_cast<PFN_vkGetDeviceProcAddr>(f), reinterpret_cast<PFN_vkVoidFunction>(of_device);
}

} // namespace lose
