// Presents on this system as dxgi does on Windows: pictures of the driver's are copied to surfaces that
// somebody else reads, between tokens. The kernel and that somebody are played here.
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include <chrono>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <vector>

#include "d3d11/d3d11_device.h"

#include "core.h"
#include "dxvk.h"

#define EXPECT(x) ((x) ? (void)0 : (printf("FAILED, line %d: %s\n", __LINE__, #x), exit(1)))
#define DO(x) [&] { ddi::Result result = (x); if (result < 0) printf("FAILED, line %d: %s: %08x\n", __LINE__, #x, unsigned(result)), exit(1); }()

static int copied_by_processor;
static void log_line(const char *line) {
  if (strstr(line, "copied once more")) copied_by_processor++;
  if (getenv("VERBOSE")) puts(line);
}
System host = {log_line, dxvk_level, dxvk_feature, dxvk_create, &dxvk_surfaces};

// --- The kernel: contexts do their work in order, and stop where they have to wait

struct Kernel {
  struct Work { int kind; uint64_t what, value; }; // 0, 1: a fence is awaited, reached; 2, 3: a token is awaited, given
  std::mutex mutex;
  std::condition_variable change;
  uint64_t fences[8] = {};
  uint32_t used = 0, locked = 0, allocated = 0, next = 0;
  std::deque<Work> contexts[4];
  uint32_t contexts_used = 0;
  bool given[256] = {}, refuses_waits = false; // tokens, by their numbers
  void *memory[8] = {};
  bool resident = false;
  uint32_t shown = 0; // the last picture that the kernel was to show

  void run() {
    for (bool more = true; more;) {
      more = false;
      for (auto &c : contexts) {
        while (!c.empty()) {
          Work w = c.front();
          if (w.kind == 0 && fences[w.what] < w.value) break;
          if (w.kind == 2 && !given[w.what]) break;
          if (w.kind == 1) fences[w.what] = w.value;
          if (w.kind == 3) given[w.what] = true;
          c.pop_front(), more = true;
        }
      }
    }
    change.notify_all();
  }
  void add(void *context, Work w) {
    std::lock_guard lock(mutex);
    contexts[reinterpret_cast<uintptr_t>(context) - 1].push_back(w), run();
  }
  void give(uint32_t token) {
    std::lock_guard lock(mutex);
    given[token] = true, run();
  }
  bool is_given(uint32_t token) {
    std::lock_guard lock(mutex);
    return given[token];
  }
  void wait(uint32_t token) {
    std::unique_lock lock(mutex);
    EXPECT(change.wait_for(lock, std::chrono::seconds(20), [&] { return given[token]; }));
  }
};
static Kernel &kernel(void *k) { return *static_cast<Kernel *>(k); }
static uint32_t number(void *token) { return uint32_t(reinterpret_cast<uintptr_t>(token)); }

constexpr uint32_t W = 301, H = 97, PITCH = 1280, BUFFERS = 3, BYTES = PITCH * 100;
struct Told { uint32_t width, height, pitch, size, format; };

static ddi::KernelCallbacks kernel_callbacks() {
  using namespace ddi;
  KernelCallbacks c = {};
  c.create_fence = [](void *k, CreateFence *f) {
    EXPECT(f->type == MONITORED_FENCE);
    f->fence = ++kernel(k).used, f->value = &kernel(k).fences[f->fence];
    return OK;
  };
  c.destroy_fence = [](void *k, DestroyFence *) { return kernel(k).used--, OK; };
  c.create_context_virtual = [](void *k, CreateContextVirtual *v) {
    return v->context = reinterpret_cast<void *>(uintptr_t(++kernel(k).contexts_used)), OK;
  };
  c.destroy_context = [](void *k, DestroyContext *) { return kernel(k).contexts_used--, OK; };
  c.wait_from_gpu = [](void *k, ContextFences *f) {
    if (kernel(k).refuses_waits) return INVALID;
    return kernel(k).add(f->context, {0, *f->fences, *f->values}), OK;
  };
  c.signal_from_gpu = [](void *k, ContextFences *f) { return kernel(k).add(f->context, {1, *f->fences, *f->values}), OK; };
  c.acquire_resource = [](void *k, SyncToken *t) { return kernel(k).add(*t->contexts, {2, number(t->token), 0}), OK; };
  c.release_resource = [](void *k, SyncToken *t) { return kernel(k).add(*t->contexts, {3, number(t->token), 0}), OK; };
  c.wait_from_cpu = [](void *k, WaitFromCpu *w) {
    std::unique_lock lock(kernel(k).mutex);
    return kernel(k).change.wait(lock, [&] { return kernel(k).fences[*w->fences] >= *w->values; }), OK;
  };
  c.signal_from_cpu = [](void *k, SignalFromCpu *w) {
    std::lock_guard lock(kernel(k).mutex);
    return kernel(k).fences[*w->fences] = *w->values, kernel(k).run(), OK;
  };
  c.lock2 = [](void *k, Lock2 *l) { return l->data = kernel(k).memory[l->allocation], kernel(k).locked++, OK; };
  c.unlock2 = [](void *k, Unlock2 *) { return kernel(k).locked--, OK; };
  c.allocate = [](void *k, Allocate *a) {
    Told t;
    EXPECT(a->count == 1 && a->allocations->size == sizeof t);
    memcpy(&t, a->allocations->data, sizeof t);
    EXPECT(t.width == W && t.height == H && t.pitch == PITCH && t.size == BYTES && t.format == 21);
    return a->allocations->allocation = kernel(k).next, kernel(k).allocated++, OK;
  };
  c.deallocate = [](void *k, Deallocate *d) {
    EXPECT(!d->resource == (d->count == 1)); // what belongs to nothing is named
    return kernel(k).allocated--, OK;
  };
  c.create_paging_queue = [](void *k, CreatePagingQueue *q) {
    q->queue = 1, q->fence = ++kernel(k).used, q->value = &kernel(k).fences[q->fence];
    return OK;
  };
  c.destroy_paging_queue = [](void *k, DestroyPagingQueue *) { return kernel(k).used--, OK; };
  c.make_resident = [](void *k, MakeResident *m) {
    EXPECT(m->queue == 1 && m->count == 1);
    std::lock_guard lock(kernel(k).mutex);
    kernel(k).resident = true, m->value = 1, kernel(k).fences[3] = 1, kernel(k).run();
    return PENDING;
  };
  return c;
}

// --- A program with a swap chain

static ddi::Result last_error;
static void set_error(void *, ddi::Result r) { last_error = r; }

struct Program {
  Kernel k;
  ddi::KernelCallbacks calls = kernel_callbacks();
  ddi::DxgiCallbacks dxgi_calls = {[](void *runtime, ddi::PresentByKernel *p) {
    Kernel &k = kernel(runtime);
    EXPECT(k.resident && !p->to && p->context && p->dxgi == &k);
    return k.shown = *static_cast<uint32_t *>(k.memory[p->from]), ddi::OK;
  }};
  ddi::CoreCallbacks core = {set_error};
  ddi::AdapterTable adapter = {};
  ddi::DeviceTable t;
  ddi::DxgiTable dxgi;
  ddi::Device *d;
  ddi::Resource *back[BUFFERS], *shared[BUFFERS];
  ddi::RenderTargetView *view;
  uint32_t token = 0;

  template <class T> T *handle(size_t n) { return static_cast<T *>(memset(malloc(n), 0xCC, n)); }

  explicit Program(bool opened = true) {
    last_error = 0;
    ddi::OpenAdapter o = {};
    o.table = &adapter;
    DO(open_adapter(&o));
    ddi::CalcPrivateDeviceSize size = {};
    d = handle<ddi::Device>(adapter.calc_private_device_size(o.adapter, &size));
    ddi::CreateDevice c = {&k, 0, 0, &calls, &t, d, &dxgi_calls, &dxgi, nullptr, &core, ddi::LEVEL_11_0 << ddi::LEVEL_SHIFT, nullptr};
    DO(adapter.create_device(o.adapter, &c));
    for (uint32_t i = 0; i < BUFFERS; i++) {
      ddi::MipInfo m = {W, H, 1, W, H, 1};
      ddi::CreateResource b = {&m, nullptr, ddi::TEXTURE2D, 0, D3D11_BIND_RENDER_TARGET | ddi::BIND_PRESENT, 0, ddi::MISC_DISCARD_ON_PRESENT,
                               DXGI_FORMAT_B8G8R8A8_UNORM, 1, 0, 1, 1, nullptr, 0, 0, 0};
      back[i] = handle<ddi::Resource>(t.calc_private_resource_size(d, &b));
      t.create_resource(d, &b, back[i], nullptr);
      k.memory[i] = memset(aligned_alloc(4096, (BYTES + 4095) & ~4095u), 0x11, BYTES);
      if (opened) {
        k.allocated++, shared[i] = open(i, {W, H, PITCH, BYTES, 21});
      } else { // as for the blt model
        k.next = i, b.misc = ddi::MISC_SHARED | ddi::MISC_TWO_ADAPTERS;
        shared[i] = handle<ddi::Resource>(t.calc_private_resource_size(d, &b));
        t.create_resource(d, &b, shared[i], this);
      }
      EXPECT(last_error == 0);
    }
    ddi::CreateRenderTargetView v = {back[0], DXGI_FORMAT_B8G8R8A8_UNORM, ddi::TEXTURE2D, {{0, 0, 1}}};
    view = handle<ddi::RenderTargetView>(t.calc_private_render_target_view_size(d, &v));
    t.create_render_target_view(d, &v, view, nullptr);
  }
  ~Program() {
    t.destroy_render_target_view(d, view);
    for (uint32_t i = 0; i < BUFFERS; i++) t.destroy_resource(d, back[i]), close(shared[i]), free(back[i]), free(k.memory[i]);
    t.destroy_device(d);
    free(d), free(view);
    EXPECT(!k.locked && !k.allocated && !k.used && !k.contexts_used);
  }
  ddi::Resource *open(uint32_t allocation, Told told) {
    ddi::OpenedAllocation a = {allocation, &told, sizeof told};
    ddi::OpenResource o = {1, &a, 0, nullptr, 0};
    auto *r = handle<ddi::Resource>(t.calc_private_opened_resource_size(d, &o));
    t.open_resource(d, &o, r, this);
    return r;
  }
  void close(ddi::Resource *r) { t.destroy_resource(d, r), free(r); }

  static uint32_t color(uint32_t frame) { return 0xFF000000 | frame * 0x050301; }
  void draw(uint32_t frame) {
    float c[4] = {(frame * 5 & 255) / 255.f, (frame * 3 & 255) / 255.f, (frame & 255) / 255.f, 1};
    t.clear_render_target_view(d, view, c);
  }
  // Returns the token that says that the picture may be read.
  uint32_t present(uint32_t frame, uint32_t after) {
    DO(t.acquire_resource(d, nullptr, reinterpret_cast<void *>(uintptr_t(after)), nullptr));
    t.resource_copy_region(d, shared[frame % BUFFERS], 0, 0, 0, 0, back[0], 0, nullptr, 0);
    uint32_t mine = ++token;
    last_result = t.release_resource(d, shared[frame % BUFFERS], reinterpret_cast<void *>(uintptr_t(mine)), nullptr);
    ddi::RotateResources r = {d, back, BUFFERS};
    DO(dxgi.rotate_resource_identities(&r));
    return mine;
  }
  ddi::Result last_result = 0;
  uint32_t pixel(uint32_t frame, uint32_t x, uint32_t y) {
    return reinterpret_cast<uint32_t *>(static_cast<char *>(k.memory[frame % BUFFERS]) + y * PITCH)[x];
  }
};
constexpr uint32_t FREE = 200, LATER = 201; // tokens of the other side

static void test_frames(bool opened) {
  Program p(opened);
  p.k.give(FREE);
  for (uint32_t f = 0; f < 50; f++) {
    p.draw(f);
    p.k.wait(p.present(f, FREE));
    EXPECT(p.pixel(f, 0, 0) == p.color(f) && p.pixel(f, W - 1, H - 1) == p.color(f));
    EXPECT(p.pixel(f, W, 0) == 0x11111111 && p.pixel(f, 0, H) == 0x11111111); // nothing beside it
  }
  // A part of a picture, as of one that has changed only there.
  ddi::Box b = {10, 20, 0, 30, 25, 1};
  p.draw(77);
  p.t.resource_copy_region(p.d, p.shared[0], 0, 100, 50, 0, p.back[0], 0, &b, 0);
  uint32_t before = p.color(48);
  DO(p.t.release_resource(p.d, p.shared[0], reinterpret_cast<void *>(150), nullptr)), p.k.wait(150);
  EXPECT(p.pixel(0, 99, 50) == before && p.pixel(0, 100, 50) == p.color(77) && p.pixel(0, 119, 54) == p.color(77));
  EXPECT(p.pixel(0, 120, 54) == before && p.pixel(0, 119, 55) == before && last_error == 0);
  // What does not fit is refused before the GPU sees it.
  p.t.resource_copy_region(p.d, p.shared[0], 0, W - 1, 0, 0, p.back[0], 0, &b, 0);
  EXPECT(last_error == ddi::INVALID);
}

static void test_kernel_shows() {
  Program p(false);
  p.k.next = 4, p.k.memory[4] = memset(aligned_alloc(4096, (BYTES + 4095) & ~4095u), 0x11, BYTES);
  for (uint32_t f = 1; f < 4; f++) {
    p.draw(f), p.k.resident = false;
    ddi::PresentedSurface from = {p.back[0], 0};
    ddi::PresentResource r = {p.d, &from, 1, nullptr, 0, &p.k, ddi::PRESENT_BLT, 0};
    DO(p.dxgi.present1(&r));
    EXPECT(p.k.shown == p.color(f) && p.k.allocated == BUFFERS);
  }
  free(p.k.memory[4]);
}

static void test_order() {
  Program p;
  p.draw(1);
  // The surface is still shown: presenting comes back all the same, and nothing is written yet.
  uint32_t token = p.present(1, LATER);
  std::this_thread::sleep_for(std::chrono::milliseconds(100));
  EXPECT(!p.k.is_given(token) && p.pixel(1, 0, 0) == 0x11111111);
  p.k.give(LATER);
  p.k.wait(token);
  EXPECT(p.pixel(1, 0, 0) == p.color(1));
  // The kernel refuses: the others go on.
  p.k.refuses_waits = true;
  EXPECT(p.k.is_given(p.present(2, LATER)) && p.last_result == ddi::INVALID);
}

static void test_what_is_told() {
  Program p;
  for (Told t : {Told{PITCH / 8 + 1, H, PITCH, BYTES, 113}, {W, 101, PITCH, BYTES, 21}, {W, H, 0, BYTES, 21}, {0, H, PITCH, BYTES, 21}}) {
    last_error = 0;
    ddi::Resource *r = p.open(0, t);
    EXPECT(last_error == ddi::INVALID);
    p.close(r);
  }
}

// An image that two devices have.
static void test_images() {
  ID3D11Device *d[2], *other;
  ID3D11DeviceContext *c[2];
  for (int i = 0; i < 2; i++) DO(dxvk_create(D3D_FEATURE_LEVEL_11_0, &d[i])), d[i]->GetImmediateContext(&c[i]);
  for (DXGI_FORMAT f : {DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_FORMAT_A8_UNORM}) {
    SharedImage s = {W, H, uint32_t(f), 1, 1, 1, D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE, 0};
    int32_t number = -1;
    ID3D11Resource *r[2] = {dxvk_surfaces.make_shared(d[0], s, &number), nullptr};
    EXPECT(r[0] && number >= 0);
    r[1] = dxvk_surfaces.open_shared(d[1], s, number);
    EXPECT(r[1]);
    r[1]->GetDevice(&other), other->Release();
    EXPECT(other == d[1]);
    // One paints, and the other sees it, also when the first has let go.
    for (int i = 0; i < 2; i++) {
      ID3D11RenderTargetView *v;
      DO(d[i]->CreateRenderTargetView(r[i], nullptr, &v));
      float colour[] = {.2f * (i + 1), .2f * (i + 1), .2f * (i + 1), .2f * (i + 1)};
      c[i]->ClearRenderTargetView(v, colour), v->Release();
      D3D11_TEXTURE2D_DESC t = {W, H, 1, 1, f, {1, 0}, D3D11_USAGE_STAGING, 0, D3D11_CPU_ACCESS_READ, 0};
      D3D11_MAPPED_SUBRESOURCE m;
      for (int k : {i, 1 - i}) {
        if (!r[k]) continue;
        ID3D11Texture2D *copy;
        DO(d[k]->CreateTexture2D(&t, nullptr, &copy));
        c[k]->CopyResource(copy, r[k]);
        DO(c[k]->Map(copy, 0, D3D11_MAP_READ, 0, &m));
        EXPECT(static_cast<uint8_t *>(m.pData)[(H - 1) * m.RowPitch] == 51 * (i + 1));
        c[k]->Unmap(copy, 0), copy->Release();
      }
      if (!i) r[0]->Release(), r[0] = nullptr;
    }
    // More than there is in the memory.
    s.height = 16 * H;
    EXPECT(!dxvk_surfaces.open_shared(d[1], s, number) && !dxvk_surfaces.open_shared(d[1], s, -1));
    r[1]->Release(), close(number);
  }
  for (int i = 0; i < 2; i++) c[i]->Release(), d[i]->Release();
}

static VkResult VKAPI_CALL lose(VkQueue, uint32_t, const VkSubmitInfo2 *, VkFence) { return VK_ERROR_DEVICE_LOST; }
static ID3D11Device *made;
static void test_loss() {
  host.create = [](uint32_t level, ID3D11Device **out) { ddi::Result r = dxvk_create(level, out); return made = *out, r; };
  Program p;
  host.create = dxvk_create;
  p.k.give(FREE);
  p.k.wait(p.present(0, FREE));
  auto vk = static_cast<dxvk::D3D11Device *>(made)->GetDXVKDevice()->vkd();
  const_cast<PFN_vkQueueSubmit2 &>(vk->vkQueueSubmit2) = lose;
  for (uint32_t f = 1; f < 5; f++) p.k.wait(p.present(f, FREE));
}

int main() {
  for (bool by_processor : {false, true}) {
    surfaces_by_processor = by_processor;
    test_frames(true), test_frames(false), test_kernel_shows(), test_order();
    printf("%s: ok\n", copied_by_processor ? "copied by the processor" : "copied by Vulkan");
    EXPECT(copied_by_processor == by_processor);
  }
  test_images(), test_what_is_told(), test_loss();
  puts("ok");
}
