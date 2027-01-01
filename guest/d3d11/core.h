// The part of wkgpu.dll that knows nothing of Windows: from the driver interface to DXVK.
#pragma once
#include "ddi.h"

// What the core wants from the system it runs on. Only for starting, creating and failing, never
// where a program draws.
struct System {
  void (*log)(const char *line); // null: nobody reads it
};
extern System host;

ddi::Result open_adapter(ddi::OpenAdapter *);
