#include "surface.h"

#include <string.h>

#include <new>

#include "log.h"

using namespace ddi;

bool surfaces_by_processor;

namespace {

constexpr uint64_t PAGE = 4096;
struct Format {
  uint32_t told, pixel;
  DXGI_FORMAT format;
};
// What the kernel makes: see miniport.rs.
constexpr Format FORMATS[] = {{21, 4, DXGI_FORMAT_B8G8R8A8_UNORM},
                              {22, 4, DXGI_FORMAT_B8G8R8X8_UNORM},
                              {32, 4, DXGI_FORMAT_R8G8B8A8_UNORM},
                              {31, 4, DXGI_FORMAT_R10G10B10A2_UNORM},
                              {A16B16G16R16F, 8, DXGI_FORMAT_R16G16B16A16_FLOAT}};

Result take_memory(ID3D12Device *d, Surface *s) {
  ID3D12Device13 *more;
  Result r = d->QueryInterface(IID_ID3D12Device13, reinterpret_cast<void **>(&more));
  if (r < 0) return r;
  r = more->OpenExistingHeapFromAddress1(surfaces_by_processor ? nullptr : s->memory, (s->size + PAGE - 1) & ~(PAGE - 1), IID_ID3D12Heap, reinterpret_cast<void **>(&s->heap));
  more->Release();
  if (r < 0) return r;
  D3D12_RESOURCE_DESC desc = {D3D12_RESOURCE_DIMENSION_BUFFER, 0, s->size, 1, 1, 1, DXGI_FORMAT_UNKNOWN, {1, 0}, D3D12_TEXTURE_LAYOUT_ROW_MAJOR, D3D12_RESOURCE_FLAG_NONE};
  D3D12_HEAP_DESC heap;
  if (s->heap->GetDesc(&heap)->Flags & D3D12_HEAP_FLAG_SHARED_CROSS_ADAPTER) desc.Flags = D3D12_RESOURCE_FLAG_ALLOW_CROSS_ADAPTER;
  r = d->CreatePlacedResource(s->heap, 0, &desc, D3D12_RESOURCE_STATE_COMMON, nullptr, IID_ID3D12Resource, reinterpret_cast<void **>(&s->buffer));
  void *mapped;
  if (r < 0 || (r = s->buffer->Map(0, nullptr, &mapped)) < 0) return r;
  if (mapped == s->memory) return OK;
  // vkd3d-proton takes other memory where Vulkan does not want this, and does not say so. Or it is the same at
  // another address: then what is written to one is in the other.
  auto *here = static_cast<volatile uint32_t *>(s->memory), *there = static_cast<volatile uint32_t *>(mapped);
  uint32_t was = *here;
  bool same = *there == was;
  *here = ~was;
  same = same && *there == ~was;
  *here = was;
  if (!same) s->instead = mapped, log("surface: Vulkan does not take the system's memory: the processor copies each picture");
  return OK;
}

void give_back(const CreateDevice &c, Surface *s) {
  if (s->buffer) s->buffer->Release();
  if (s->heap) s->heap->Release();
  Unlock2 u = {s->allocation};
  if (s->memory) c.kernel->unlock2(c.runtime, &u);
  delete s;
}

} // namespace

Result open_surface(ID3D12Device *d, const CreateDevice &c, const OpenHeap *o, void *runtime, Surface **out) {
  Told t;
  if (!c.kernel || o->count != 1 || o->allocations->size != sizeof t) return refuse("opened resource", "only pictures for the screen are written", NOT_IMPLEMENTED);
  memcpy(&t, o->allocations->data, sizeof t);
  const Format *f = nullptr;
  for (auto &i : FORMATS)
    if (i.told == t.format) f = &i;
  // It may be from another process, so nothing outside of the memory is to be reached by it.
  if (!f || !t.width || !t.height || t.pitch % f->pixel || t.pitch / f->pixel < t.width || t.size / t.pitch < t.height) return refuse("surface", "its size makes no sense", INVALID);
  auto *s = new (std::nothrow) Surface();
  if (!s) return OUT_OF_MEMORY;
  *s = {nullptr, nullptr, {f->format, t.width, t.height, 1, t.pitch}, t.size, nullptr, nullptr, o->allocations->allocation, runtime};
  // The memory stays where the processor sees it until the surface is closed.
  Lock2 l = {s->allocation, 0, nullptr};
  Result r = c.kernel->lock2(c.runtime, &l);
  s->memory = r < 0 ? nullptr : l.data;
  if (r >= 0) r = take_memory(d, s);
  if (r < 0) return give_back(c, s), say("surface", r); // the runtime keeps what was not opened
  log("surface: %u x %u, %s", t.width, t.height, s->instead ? "copied by the processor" : "written by the GPU");
  return *out = s, OK;
}

void close_surface(const CreateDevice &c, Surface *s) {
  Deallocate12 d = {s->runtime, 0, nullptr, 0};
  give_back(c, s);
  c.callbacks->deallocate(c.runtime, &d);
}
