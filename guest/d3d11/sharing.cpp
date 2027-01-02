#include "sharing.h"

#include <string.h>

#include <chrono>
#include <initializer_list>
#include <new>
#include <thread>
#include <utility>

using namespace ddi;

// The form in which the driver in the kernel, src/km/miniport.rs, tells of a surface.
struct Told {
  uint32_t width, height, pitch, size, format; // a D3DDDIFORMAT
};
// And of an image: our kernel reads the first three, and the rest is for who opens it.
struct ToldImage {
  int32_t number;
  SharedImage image;
  uint32_t unused[3];
};
static_assert(sizeof(ToldImage) == 48 && sizeof(Told) != sizeof(ToldImage));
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
    SurfaceOwner owner = {s, [](void *arg) { return static_cast<Sharing *>(arg)->next_turn(); }, [](void *arg, uint64_t turn) {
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

// Long enough for work of others, and as long as Windows lets a GPU stand still.
constexpr std::chrono::seconds PATIENCE(2);

void Sharing::stop() {
  if (surfaces) {
    // A program may have let the device wait for what never comes, as its maker is gone.
    // Then what it still has to draw is drawn without.
    auto end = std::chrono::steady_clock::now() + PATIENCE;
    if (next_turn()) {
      while (*arrived.value < turn && !(alone = std::chrono::steady_clock::now() > end)) std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    SignalFromCpu s = {1, &arrived.handle, &turn, 0};
    if (alone) kernel->signal_from_cpu(runtime, &s);
    calls->stop(surfaces);
  }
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

Result Sharing::create_image(ID3D11Device *d, const SharedImage &image, void *resource, Shared **out, ID3D11Resource **p) {
  auto *s = new (std::nothrow) Shared{nullptr, resource, 0};
  if (!s) return NO_MEMORY;
  ToldImage t = {-1, image, {}};
  *p = calls->make_shared(d, image, &t.number);
  if (!*p) return delete s, NOT_IMPLEMENTED;
  NewAllocation i = {};
  i.data = &t, i.size = sizeof t;
  Allocate a = {nullptr, 0, resource, 0, 1, &i};
  if (Result r = kernel->allocate(runtime, &a); r < 0) return delete s, r;
  s->allocation = i.allocation;
  if (!std::exchange(ordered, true)) calls->order(surfaces, true);
  return *out = s, OK;
}
bool Sharing::is_image(const OpenResource *o) { return o->count == 1 && o->allocations->size == sizeof(ToldImage); }
Result Sharing::open_image(ID3D11Device *d, const OpenResource *o, void *resource, Shared **out, ID3D11Resource **p) {
  ToldImage t;
  memcpy(&t, o->allocations->data, sizeof t);
  auto *s = new (std::nothrow) Shared{nullptr, resource, o->allocations->allocation};
  if (!s) return NO_MEMORY;
  // Whatever it says, Vulkan makes no image that is larger than the memory.
  *p = calls->open_shared(d, t.image, t.number);
  if (!*p) return forget(*s), delete s, INVALID;
  if (!std::exchange(ordered, true)) calls->order(surfaces, true);
  return *out = s, OK;
}

void Sharing::close(Shared *s) {
  if (s->surface) {
    calls->close(surfaces, s->surface);
    Unlock2 u = {s->allocation};
    kernel->unlock2(runtime, &u);
  }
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
  return kernel->acquire_resource(runtime, &t);
}
uint64_t Sharing::next_turn() {
  if (alone) return 0;
  uint64_t next = turn + 1;
  ContextFences f = {in, 1, &arrived.handle, &next, {}};
  // If it fails, the device is lost to the kernel, which others hear of.
  if (kernel->signal_from_gpu(runtime, &f) < 0) return 0;
  turn = next;
  return *arrived.value < turn ? turn : 0;
}

// What the context does next, it does when the GPU has done the last frame.
Result Sharing::after_gpu(void *context) {
  ContextFences f = {context, 1, &done.handle, &frame, {}};
  return kernel->wait_from_gpu(runtime, &f);
}
Result Sharing::give(void *token) {
  frame++;
  Result wait = after_gpu(out);
  SyncToken t = {token, 1, &out};
  Result r = kernel->release_resource(runtime, &t);
  return wait < 0 ? wait : r;
}
