#include "sharing.h"

#include <string.h>

#include <initializer_list>
#include <new>

using namespace ddi;

// The form in which the driver in the kernel, src/km/miniport.rs, tells of a surface.
struct Told {
  uint32_t width, height, pitch, size, format; // a D3DDDIFORMAT
};
constexpr uint32_t A16B16G16R16F = 113;
constexpr Result NO_MEMORY = Result(0x8007000E);

Result Sharing::make_fence(Fence *f) {
  CreateFence c = {};
  c.type = MONITORED_FENCE;
  Result r = kernel->create_fence(runtime, &c);
  if (r >= 0) *f = {c.fence, c.value};
  return r;
}

Result Sharing::start(ID3D11Device *device, const KernelCallbacks *kernel, void *runtime, const SurfaceCalls *calls, Sharing **out) {
  auto *s = new (std::nothrow) Sharing();
  if (!s) return NO_MEMORY;
  s->kernel = kernel, s->runtime = runtime, s->calls = calls;
  Result r = s->make_fence(&s->arrived);
  if (r >= 0) r = s->make_fence(&s->done);
  for (void **context : {&s->in, &s->out}) {
    if (r < 0) break;
    CreateContextVirtual c = {};
    r = kernel->create_context_virtual(runtime, &c);
    *context = c.context;
  }
  if (r >= 0) {
    SurfaceOwner owner = {s, [](void *arg, uint64_t turn) {
      auto *s = static_cast<Sharing *>(arg);
      // If it fails, the device is lost to the kernel, and nobody comes any more.
      WaitFromCpu w = {1, &s->arrived.handle, &turn, nullptr, 0};
      s->kernel->wait_from_cpu(s->runtime, &w);
    }, [](void *arg, uint64_t frame) {
      auto *s = static_cast<Sharing *>(arg);
      SignalFromCpu w = {1, &s->done.handle, &frame, 0};
      s->kernel->signal_from_cpu(s->runtime, &w);
    }};
    s->surfaces = calls->start(device, owner);
    if (!s->surfaces) r = NO_MEMORY;
  }
  if (r < 0) return s->stop(), r;
  *out = s;
  return OK;
}

void Sharing::stop() {
  if (surfaces) calls->stop(surfaces);
  for (void *context : {in, out}) {
    DestroyContext c = {context};
    if (context) kernel->destroy_context(runtime, &c);
  }
  for (Fence *f : {&arrived, &done}) {
    DestroyFence c = {f->handle};
    if (f->handle) kernel->destroy_fence(runtime, &c);
  }
  delete this;
}

Result Sharing::open(const OpenResource *o, void *resource, Shared **out) {
  Told t;
  if (o->count != 1 || o->allocations->size != sizeof t) return INVALID;
  memcpy(&t, o->allocations->data, sizeof t);
  // It may be from another process, so nothing outside of the memory is to be reached by it.
  uint32_t pixel = t.format == A16B16G16R16F ? 8 : 4;
  if (!t.width || !t.height || t.pitch / pixel < t.width || t.size / t.pitch < t.height) return INVALID;
  Shared s = {nullptr, resource, o->allocations->allocation};
  // The memory stays where the processor sees it until the surface is closed.
  Lock2 l = {s.allocation, 0, nullptr};
  if (Result r = kernel->lock2(runtime, &l); r < 0) return r;
  SurfaceLayout layout = {t.width, t.height, t.pitch, pixel, t.size};
  auto *copy = new (std::nothrow) Shared;
  if (copy) s.surface = calls->open(surfaces, layout, l.data);
  if (s.surface) return *copy = s, *out = copy, OK;
  delete copy;
  Unlock2 u = {s.allocation};
  kernel->unlock2(runtime, &u);
  return NO_MEMORY;
}

void Sharing::close(Shared *s) {
  calls->close(surfaces, s->surface);
  Unlock2 u = {s->allocation};
  kernel->unlock2(runtime, &u);
  Deallocate d = {s->resource, 0, nullptr};
  kernel->deallocate(runtime, &d);
  delete s;
}

Result Sharing::take(void *token) {
  SyncToken t = {token, 1, &in};
  Result r = kernel->acquire_resource(runtime, &t);
  if (r < 0) return r;
  uint64_t next = turn + 1;
  ContextFences f = {in, 1, &arrived.handle, &next, {}};
  if (r = kernel->signal_from_gpu(runtime, &f); r >= 0) turn = next;
  return r;
}

Result Sharing::give(void *token) {
  frame++;
  ContextFences f = {out, 1, &done.handle, &frame, {}};
  Result wait = kernel->wait_from_gpu(runtime, &f);
  SyncToken t = {token, 1, &out};
  Result r = kernel->release_resource(runtime, &t);
  return wait < 0 ? wait : r;
}
