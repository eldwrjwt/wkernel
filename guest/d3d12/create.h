// A device of vkd3d-proton's from its library, without its d3d12.dll: that wants extensions for windows, which we do not.
#pragma once
#include "api.h"

HRESULT new_device(PFN_vkGetInstanceProcAddr vulkan, ID3D12Device **);
