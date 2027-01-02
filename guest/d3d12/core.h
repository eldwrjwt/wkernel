// The part of wkgpu12.dll that knows nothing of Windows: from the driver interface to vkd3d-proton.
#pragma once
#include "ddi.h"

struct ID3D12Device;
struct ID3D12CommandQueue;

// What the core wants from the system it runs on. Only for starting, creating and failing, never where
// a program records.
struct System {
  void (*log)(const char *line); // null: nobody reads it
  // Makes a device of vkd3d-proton's.
  ddi::Result (*create)(ID3D12Device **);
};
extern System host;

size_t device_size();
ddi::Result create_device(ddi::Device *, const ddi::Callbacks *, void *runtime_device);
void destroy_device(ddi::Device *);

extern const ddi::DeviceTable device_table;
extern const ddi::CommandListTable command_list_table;
extern const ddi::CommandQueueTable command_queue_table;

// The queue behind a handle. The runtime signals and waits past the driver, so that is for others to do.
ID3D12CommandQueue *queue_of(ddi::CommandQueue *);
