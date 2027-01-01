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
      s->wait(s->arrived, turn);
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
  DestroyPagingQueue q = {paging};
  if (paging) kernel->destroy_paging_queue(runtime, &q);
  for (Fence *f : {&arrived, &done}) {
    DestroyFence c = {f->handle};
    if (f->handle) kernel->destroy_fence(runtime, &c);
  }
  delete this;
}

Result Sharing::create(const CreateResource *c, void *resource, Shared **out) {
  // Numbers of DXGI_FORMAT and D3DDDIFORMAT for the same pixels.
  static constexpr struct { uint32_t dxgi, ddi; } FORMATS[] = {{87, 21}, {91, 21}, {88, 22}, {93, 22}, {28, 32}, {29, 32}, {24, 31}, {10, A16B16G16R16F}};
  Told t = {c->mips->width, c->mips->height, 0, 0, 0};
  for (auto f : FORMATS) if (f.dxgi == c->format) t.format = f.ddi;
  if (!t.format || c->dimension != TEXTURE2D || c->mip_levels != 1 || c->array_size != 1 || c->samples != 1 || c->data) return NOT_IMPLEMENTED;
  // As Surface::new in miniport.rs, which takes nothing else.
  t.pitch = (t.width * (t.format == A16B16G16R16F ? 8 : 4) + 127) & ~127u;
  t.size = t.pitch * ((t.height + 3) & ~3u);
  NewAllocation i = {};
  i.data = &t, i.size = sizeof t;
  Allocate a = {nullptr, 0, resource, 0, 1, &i};
  if (Result r = kernel->allocate(runtime, &a); r < 0) return r;
  return map(t, i.allocation, resource, out);
}

Result Sharing::open(const OpenResource *o, void *resource, Shared **out) {
  Told t;
  if (o->count != 1 || o->allocations->size != sizeof t) return INVALID;
  memcpy(&t, o->allocations->data, sizeof t);
  // It may be from another process, so nothing outside of the memory is to be reached by it.
  uint32_t pixel = t.format == A16B16G16R16F ? 8 : 4;
  if (!t.width || !t.height || t.pitch / pixel < t.width || t.size / t.pitch < t.height) return INVALID;
  return map(t, o->allocations->allocation, resource, out);
}

Result Sharing::map(const Told &t, uint32_t allocation, void *resource, Shared **out) {
  uint32_t pixel = t.format == A16B16G16R16F ? 8 : 4;
  Shared s = {nullptr, resource, allocation};
  // The memory stays where the processor sees it until the surface is closed.
  Lock2 l = {s.allocation, 0, nullptr};
  if (Result r = kernel->lock2(runtime, &l); r < 0) return forget(s), r;
  SurfaceLayout layout = {t.width, t.height, t.pitch, pixel, t.size};
  auto *copy = new (std::nothrow) Shared;
  if (copy) s.surface = calls->open(surfaces, layout, l.data);
  if (s.surface) return *copy = s, *out = copy, OK;
  delete copy;
  Unlock2 u = {s.allocation};
  kernel->unlock2(runtime, &u);
  forget(s);
  return NO_MEMORY;
}

void Sharing::forget(const Shared &s) {
  Deallocate d = {s.resource, s.resource ? 0u : 1u, s.resource ? nullptr : &s.allocation};
  kernel->deallocate(runtime, &d);
}

void Sharing::close(Shared *s) {
  calls->close(surfaces, s->surface);
  Unlock2 u = {s->allocation};
  kernel->unlock2(runtime, &u);
  forget(*s);
  delete s;
}

Result Sharing::wait(const Fence &f, uint64_t value) {
  WaitFromCpu w = {1, &f.handle, &value, nullptr, 0};
  return kernel->wait_from_cpu(runtime, &w);
}

Result Sharing::show(Shared *s, const DxgiCallbacks *dxgi, void *arg) {
  Result r = OK;
  if (!paging) {
    CreatePagingQueue q = {};
    if (r = kernel->create_paging_queue(runtime, &q); r < 0) return r;
    paging = q.queue, resident = {q.fence, q.value};
  }
  // It is in memory as long as it lives.
  MakeResident m = {paging, 1, &s->allocation, nullptr, 0, 0, 0};
  r = kernel->make_resident(runtime, &m);
  if (r == PENDING) r = wait(resident, m.value);
  if (r >= 0) r = wait(done, frame);
  if (r < 0) return r;
  PresentByKernel p = {};
  p.from = s->allocation, p.dxgi = arg, p.context = out;
  return dxgi->present(runtime, &p);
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
