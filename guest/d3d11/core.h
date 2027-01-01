// The part of wkgpu.dll that knows nothing of Windows: from the driver interface to DXVK.
#pragma once
#include "ddi.h"

struct ID3D11Device;

// What the core wants from the system it runs on. Only for starting, creating and failing, never
// where a program draws.
struct System {
  void (*log)(const char *line); // null: nobody reads it
  // Makes a device of DXVK's with a D3D_FEATURE_LEVEL. Null: there is no DXVK.
  ddi::Result (*create)(uint32_t level, ID3D11Device **);
};
extern System host;

ddi::Result open_adapter(ddi::OpenAdapter *);
