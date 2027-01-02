// Pictures for the adapter with the screen. The kernel has made the memory, with rows of pixels, and who
// shows a picture copies it there. Used when one is opened and when it is copied to, never where a program draws.
#pragma once
#include "api.h"
#include "ddi.h"

struct Surface {
  // A view of Vulkan's to the memory: an image there could have rows of another length.
  ID3D12Heap *heap;
  ID3D12Resource *buffer;
  D3D12_SUBRESOURCE_FOOTPRINT rows;
  size_t size;
  void *memory;
  // Null if the GPU writes to that memory itself. Else it writes here, and the processor copies it when that is done.
  const void *instead;
  uint32_t allocation;
  void *runtime; // its handle of the resource
};
ddi::Result open_surface(ID3D12Device *, const ddi::CreateDevice &, const ddi::OpenHeap *, void *runtime, Surface **);
void close_surface(const ddi::CreateDevice &, Surface *);
// For tests: as if Vulkan could not take memory of the system's.
extern bool surfaces_by_processor;
