// The part of wkgpu.dll that knows nothing of Windows: from the driver interface to DXVK.
#pragma once
#include "ddi.h"
#include "surface.h"

struct ID3D11Device;

// What the core wants from the system it runs on. Only for starting, creating and failing, never
// where a program draws.
struct System {
  void (*log)(const char *line); // null: nobody reads it
  // The highest D3D_FEATURE_LEVEL of the GPU, 0 without one. Null: there is no DXVK.
  uint32_t (*level)();
  // What else it can do: as ID3D11Device::CheckFeatureSupport, before there is a device.
  ddi::Result (*feature)(uint32_t what, uint32_t size, void *data);
  // Makes a device of DXVK's with such a level.
  ddi::Result (*create)(uint32_t level, ID3D11Device **);
  const SurfaceCalls *surfaces; // null: nothing can be shared
};
extern System host;

ddi::Result open_adapter(ddi::OpenAdapter *);
