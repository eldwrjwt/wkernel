#include "create.h"

// The library asks these of whoever links it. They are for its own tests, which set them.
extern "C" {
bool vkd3d_debug_control_is_test_suite(void) { return false; }
bool vkd3d_debug_control_explode_on_vvl_error(void) { return false; }
bool vkd3d_debug_control_has_out_of_spec_test_behavior(VKD3D_DEBUG_CONTROL_OUT_OF_SPEC_BEHAVIOR) { return false; }
VKD3D_DEBUG_CONTROL_BEHAVIOR_FLAGS vkd3d_debug_control_get_behavior_flags(void) { return VKD3D_DEBUG_CONTROL_BEHAVIOR_DEFAULT; }
bool vkd3d_debug_control_mute_message_id(const char *) { return false; }
}

HRESULT new_device(PFN_vkGetInstanceProcAddr vulkan, ID3D12Device **out) {
  *out = nullptr;
  vkd3d_instance_create_info instance = {};
  instance.pfn_vkGetInstanceProcAddr = vulkan;
  vkd3d_device_create_info device = {};
  device.minimum_feature_level = D3D_FEATURE_LEVEL_11_0;
  device.instance_create_info = &instance;
  HRESULT r = vkd3d_create_device(&device, IID_ID3D12Device, reinterpret_cast<void **>(out));
  if (r < 0 || (*out)->GetDeviceRemovedReason() >= 0) return r;
  // All in a process get the same one, also a lost one while anybody still has it.
  (*out)->Release(), *out = nullptr;
  device.independent = true;
  return vkd3d_create_device(&device, IID_ID3D12Device, reinterpret_cast<void **>(out));
}
