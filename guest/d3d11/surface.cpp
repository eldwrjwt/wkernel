#include "surface.h"

#include <functional>
#include <mutex>
#include <queue>

#ifndef _WIN32
#include <unistd.h>
#endif

#include "d3d11/d3d11_context_imm.h"
#include "d3d11/d3d11_device.h"
#include "d3d11/d3d11_texture.h"

using namespace dxvk;

bool surfaces_by_processor;

struct Surface {
  SurfaceLayout layout;
  Rc<DxvkBuffer> buffer;
  // The system's memory as Vulkan knows it, which is the buffer's then. Null: the buffer has memory of
  // its own, and the processor copies what has changed when the GPU is done.
  VkBuffer imported = VK_NULL_HANDLE;
  VkDeviceMemory memory = VK_NULL_HANDLE;
  void *to;
  uint32_t top = ~0u, bottom = 0; // rows that have changed since the last frame
};

struct Surfaces {
  Com<D3D11Device> device;
  SurfaceOwner owner;
  Rc<sync::Fence> idle = new sync::Fence();
  uint64_t idles = 0;

  // Turns are awaited by a thread, as a submission can wait for Vulkan only.
  Rc<DxvkFence> turn;
  dxvk::thread thread;
  dxvk::mutex mutex;
  dxvk::condition_variable more;
  std::queue<uint64_t> turns;
  bool stopping = false;
  // Whether all submissions ask for a turn, or the next one.
  bool ordered = false, all_ask = false, next_asks = false;

  DxvkDevice *dxvk() const { return device->GetDXVKDevice().ptr(); }
  D3D11ImmediateContext *context() const { return device->GetContext(); }
};

namespace {

// The commands of DXVK's context run in its own thread. Adding one is for its classes only.
struct Commands : D3D11ImmediateContext {
  // This one can be a part of a submission, which cannot make another.
  template <bool SUBMITS = true, class F> static void add(D3D11ImmediateContext *c, F &&f) {
    void (D3D11CommonContext<D3D11ImmediateContext>::*emit)(F &&) = &Commands::template EmitCs<SUBMITS, F>;
    (c->*emit)(std::move(f));
  }
};

// Calls a function once, when all that was asked for before is done. Commands keep it until then. When
// the device is lost they are dropped without a signal, and the end of this is what is left of them.
struct AtEnd final : sync::Signal {
  std::function<void()> f;
  explicit AtEnd(std::function<void()> &&f) : f(std::move(f)) {}
  ~AtEnd() { signal(0); }
  uint64_t value() const { return 0; }
  void signal(uint64_t) { if (f) std::exchange(f, nullptr)(); }
  void wait(uint64_t) {}
};
void at_end(Surfaces *s, std::function<void()> &&f) {
  Commands::add(s->context(), [end = Rc<sync::Signal>(new AtEnd(std::move(f)))](DxvkContext *c) { c->signal(end, 1); });
}

void wait_idle(Surfaces *s) {
  uint64_t n = ++s->idles;
  at_end(s, [idle = s->idle, n] { idle->signal(n); });
  s->context()->Flush();
  s->idle->wait(n);
}

void say_once(const char *why) {
  static std::atomic<bool> said;
  if (!said.exchange(true)) Logger::warn(str::format("pictures for the screen are copied once more, by the processor: ", why));
}

constexpr VkMemoryPropertyFlags VISIBLE = VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;

DxvkBufferCreateInfo buffer_info(VkDeviceSize size) {
  DxvkBufferCreateInfo i = {};
  i.size = size;
  i.usage = VK_BUFFER_USAGE_TRANSFER_DST_BIT;
  // So DXVK makes what the GPU has written visible outside of it.
  i.stages = VK_PIPELINE_STAGE_TRANSFER_BIT | VK_PIPELINE_STAGE_HOST_BIT;
  i.access = VK_ACCESS_TRANSFER_WRITE_BIT | VK_ACCESS_HOST_READ_BIT;
  i.debugName = "surface";
  return i;
}

// The only place where memory of the system's becomes Vulkan's. Returns why not, or null.
const char *import(DxvkDevice *d, Surface *s) {
  constexpr auto HOST = VK_EXTERNAL_MEMORY_HANDLE_TYPE_HOST_ALLOCATION_BIT_EXT;
  if (surfaces_by_processor) return "asked for";
  auto vk = d->vkd();
  auto properties = reinterpret_cast<PFN_vkGetMemoryHostPointerPropertiesEXT>(vk->sym("vkGetMemoryHostPointerPropertiesEXT"));
  if (!properties) return "Vulkan has no VK_EXT_external_memory_host";

  VkPhysicalDeviceExternalMemoryHostPropertiesEXT limits = {VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_MEMORY_HOST_PROPERTIES_EXT};
  VkPhysicalDeviceProperties2 all = {VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2, &limits};
  d->adapter()->vki()->vkGetPhysicalDeviceProperties2(d->adapter()->handle(), &all);
  VkDeviceSize unit = limits.minImportedHostPointerAlignment;
  // The system gives whole pages.
  constexpr VkDeviceSize PAGE = 4096;
  VkDeviceSize size = align(VkDeviceSize(s->layout.size), PAGE);
  if (!unit || reinterpret_cast<uintptr_t>(s->to) % unit || size % unit) return "the memory begins or ends where Vulkan cannot take it";

  VkMemoryHostPointerPropertiesEXT of = {VK_STRUCTURE_TYPE_MEMORY_HOST_POINTER_PROPERTIES_EXT};
  if (properties(vk->device(), HOST, s->to, &of) != VK_SUCCESS) return "Vulkan does not take the memory";

  VkExternalMemoryBufferCreateInfo external = {VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_BUFFER_CREATE_INFO, nullptr, HOST};
  VkBufferCreateInfo b = {VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, &external};
  b.size = size, b.usage = VK_BUFFER_USAGE_TRANSFER_DST_BIT;
  if (vk->vkCreateBuffer(vk->device(), &b, nullptr, &s->imported) != VK_SUCCESS) return s->imported = VK_NULL_HANDLE, "no buffer";
  VkMemoryRequirements needs;
  vk->vkGetBufferMemoryRequirements(vk->device(), s->imported, &needs);
  const VkPhysicalDeviceMemoryProperties &types = d->adapter()->memoryProperties();
  uint32_t bits = needs.memoryTypeBits & of.memoryTypeBits, type = 0;
  while (type < types.memoryTypeCount && !(bits >> type & 1 && (types.memoryTypes[type].propertyFlags & VISIBLE) == VISIBLE)) type++;
  if (type == types.memoryTypeCount || needs.size > size) return "no kind of Vulkan's memory fits";

  VkImportMemoryHostPointerInfoEXT from = {VK_STRUCTURE_TYPE_IMPORT_MEMORY_HOST_POINTER_INFO_EXT, nullptr, HOST, s->to};
  VkMemoryAllocateInfo a = {VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &from, size, type};
  if (vk->vkAllocateMemory(vk->device(), &a, nullptr, &s->memory) != VK_SUCCESS) return s->memory = VK_NULL_HANDLE, "Vulkan does not take the memory";
  if (vk->vkBindBufferMemory(vk->device(), s->imported, s->memory, 0) != VK_SUCCESS) return "the memory cannot be bound";
  DxvkBufferImportInfo i = {};
  i.buffer = s->imported, i.mapPtr = s->to;
  s->buffer = d->importBuffer(buffer_info(size), i, types.memoryTypes[type].propertyFlags);
  return nullptr;
}
void release_import(DxvkDevice *d, Surface *s) {
  auto vk = d->vkd();
  s->buffer = nullptr;
  if (s->imported) vk->vkDestroyBuffer(vk->device(), s->imported, nullptr);
  if (s->memory) vk->vkFreeMemory(vk->device(), s->memory, nullptr);
  s->imported = VK_NULL_HANDLE, s->memory = VK_NULL_HANDLE;
}

Surfaces *start(ID3D11Device *d, const SurfaceOwner &owner) try {
  auto *s = new Surfaces;
  s->device = static_cast<D3D11Device *>(d), s->owner = owner;
  return s;
} catch (...) {
  return nullptr;
}

void stop(Surfaces *s) {
  wait_idle(s);
  s->context()->SetSubmissionCallback(nullptr);
  if (s->thread.joinable()) {
    { std::lock_guard lock(s->mutex); s->stopping = true; }
    s->more.notify_one();
    s->thread.join();
  }
  delete s;
}

Surface *open(Surfaces *all, const SurfaceLayout &layout, void *memory) {
  auto s = std::make_unique<Surface>();
  s->layout = layout, s->to = memory;
  DxvkDevice *d = all->dxvk();
  try {
    const char *why = import(d, s.get());
    if (!why) return s.release();
    say_once(why);
    release_import(d, s.get());
    s->buffer = d->createBuffer(buffer_info(layout.size), VISIBLE | VK_MEMORY_PROPERTY_HOST_CACHED_BIT);
    memcpy(s->buffer->mapPtr(0), memory, layout.size); // whole rows are copied back
    return s.release();
  } catch (...) {
    release_import(d, s.get());
    return nullptr;
  }
}

void close(Surfaces *all, Surface *s) {
  // DXVK itself keeps a buffer while it is used, but not the memory behind one that is not its own.
  wait_idle(all);
  release_import(all->dxvk(), s);
  delete s;
}

void wait_for_turns(Surfaces *s) {
  for (;;) {
    uint64_t turn;
    {
      std::unique_lock lock(s->mutex);
      s->more.wait(lock, [s] { return s->stopping || !s->turns.empty(); });
      if (s->turns.empty()) return;
      turn = s->turns.front(), s->turns.pop();
    }
    s->owner.wait(s->owner.arg, turn);
    VkSemaphoreSignalInfo i = {VK_STRUCTURE_TYPE_SEMAPHORE_SIGNAL_INFO, nullptr, s->turn->handle(), turn};
    auto vk = s->dxvk()->vkd();
    vk->vkSignalSemaphore(vk->device(), &i);
  }
}

uint64_t turn(Surfaces *s) {
  if (!s->thread.joinable()) {
    if (s->turn == nullptr) s->turn = s->dxvk()->createFence(DxvkFenceCreateInfo());
    s->thread = dxvk::thread([s] { wait_for_turns(s); });
  }
  uint64_t turn = s->owner.turn(s->owner.arg);
  if (!turn) return 0;
  { std::lock_guard lock(s->mutex); s->turns.push(turn); }
  s->more.notify_one();
  return turn;
}

void hold(Surfaces *s, uint64_t turn) {
  Commands::add<false>(s->context(), [fence = s->turn, turn](DxvkContext *c) { c->waitFence(fence, turn); });
}

void order(Surfaces *s, bool all) {
  (all ? s->all_ask : s->next_asks) = true;
  if (std::exchange(s->ordered, true)) return;
  // By the thread that draws, so this comes after all that it had the kernel wait for, and before what it
  // has it wait for next. That may be for what is submitted here.
  s->context()->SetSubmissionCallback([s] {
    bool asks = std::exchange(s->next_asks, false) || s->all_ask;
    if (uint64_t n = asks ? turn(s) : 0) hold(s, n);
  });
}

bool copy(Surfaces *all, Surface *s, uint32_t x, uint32_t y, ID3D11Resource *from, uint32_t index, const SurfaceBox *box) {
  D3D11CommonTexture *t = GetCommonTexture(from);
  if (!t || index >= t->CountSubresources()) return false;
  Rc<DxvkImage> image = t->GetImage();
  if (image == nullptr || image->formatInfo()->elementSize != s->layout.pixel || image->info().sampleCount != VK_SAMPLE_COUNT_1_BIT) return false;
  auto part = t->GetSubresourceFromIndex(VK_IMAGE_ASPECT_COLOR_BIT, index);
  VkExtent3D size = image->mipLevelExtent(part.mipLevel);
  SurfaceBox b = box ? *box : SurfaceBox{0, 0, size.width, size.height};
  b.right = std::min(b.right, size.width), b.bottom = std::min(b.bottom, size.height);
  if (b.left >= b.right || b.top >= b.bottom) return true; // nothing
  uint32_t width = b.right - b.left, height = b.bottom - b.top;
  if (x > s->layout.width || width > s->layout.width - x || y > s->layout.height || height > s->layout.height - y) return false;
  s->top = std::min(s->top, y), s->bottom = std::max(s->bottom, y + height);

  VkImageSubresourceLayers layers = {part.aspectMask, part.mipLevel, part.arrayLayer, 1};
  VkOffset3D offset = {int32_t(b.left), int32_t(b.top), 0};
  VkExtent3D extent = {width, height, 1};
  VkDeviceSize at = VkDeviceSize(y) * s->layout.pitch + x * s->layout.pixel;
  Commands::add(all->context(), [=, buffer = s->buffer, pitch = VkDeviceSize(s->layout.pitch)](DxvkContext *c) {
    c->copyImageToBuffer(buffer, at, pitch, 0, image->info().format, image, layers, offset, extent);
  });
  return true;
}

void finish(Surfaces *all, Surface *s, uint64_t frame) try {
  const char *from = nullptr;
  size_t at = 0, size = 0;
  if (s && !s->imported && s->top < s->bottom) {
    at = size_t(s->top) * s->layout.pitch, size = size_t(s->bottom - s->top) * s->layout.pitch;
    from = static_cast<const char *>(s->buffer->mapPtr(at));
  }
  if (s) s->top = ~0u, s->bottom = 0;
  at_end(all, [owner = all->owner, frame, from, size, to = s ? static_cast<char *>(s->to) + at : nullptr] {
    if (size) memcpy(to, from, size);
    owner.done(owner.arg, frame);
  });
} catch (...) {
  // Too little memory to ask for it.
  all->owner.done(all->owner.arg, frame);
  throw;
}

bool rotate(Surfaces *all, ID3D11Resource *const *r, uint32_t count) {
  // Views stay those of their image; what is behind it changes, as when an image is discarded.
  small_vector<Rc<DxvkImage>, 4> images;
  for (uint32_t i = 0; i < count; i++) {
    D3D11CommonTexture *t = r[i] ? GetCommonTexture(r[i]) : nullptr;
    if (!t || t->GetImage() == nullptr) return false;
    images.push_back(t->GetImage());
  }
  if (count < 2) return true;
  Commands::add(all->context(), [images = std::move(images)](DxvkContext *c) {
    auto first = images[0]->storage();
    for (size_t i = 0; i + 1 < images.size(); i++) c->invalidateImage(images[i], images[i + 1]->storage());
    c->invalidateImage(images[images.size() - 1], std::move(first));
  });
  return true;
}

// Here alone is said how memory is shared between devices. The number is a descriptor; in Windows it is
// one that our kernel made up, and what it stands for is the kernel's (src/gpu/share.rs).
constexpr auto SHARED = VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_FD_BIT;
int32_t number_of(DxvkDevice *d, VkDeviceMemory memory) {
  auto vk = d->vkd();
  auto get = reinterpret_cast<PFN_vkGetMemoryFdKHR>(vk->sym("vkGetMemoryFdKHR"));
  VkMemoryGetFdInfoKHR i = {VK_STRUCTURE_TYPE_MEMORY_GET_FD_INFO_KHR, nullptr, memory, SHARED};
  int fd = -1;
  return get && get(vk->device(), &i, &fd) == VK_SUCCESS ? fd : -1;
}

Com<D3D11Texture2D> shared(D3D11Device *device, const SharedImage &s, DxvkSharedHandleMode mode, int32_t number) {
  D3D11_COMMON_TEXTURE_DESC t = {};
  t.Width = s.width, t.Height = s.height, t.Depth = 1, t.MipLevels = s.mips, t.ArraySize = s.layers;
  t.Format = DXGI_FORMAT(s.format), t.SampleDesc.Count = s.samples, t.BindFlags = s.bind, t.MiscFlags = s.misc;
  t.TextureLayout = D3D11_TEXTURE_LAYOUT_UNDEFINED;
  if (FAILED(D3D11CommonTexture::NormalizeTextureProperties(&t))) return nullptr;
  // DXVK finds out what it needs of an image when it takes one from outside. That one does not exist:
  // the real one is made by what it has found, and DXVK drops it when the GPU is done with it.
  auto none = VkImage(uintptr_t(1));
  Com<D3D11Texture2D> texture = new D3D11Texture2D(device, &t, 0, none);
  Rc<DxvkImage> image = texture->GetCommonTexture()->GetImage();
  DxvkImageCreateInfo i = image->info();
  i.sharing.mode = mode, i.sharing.type = SHARED;
  i.sharing.handle = reinterpret_cast<HANDLE>(intptr_t(number));

  DxvkDevice *d = device->GetDXVKDevice().ptr();
  DxvkFormatQuery q = {};
  q.format = i.format, q.type = i.type, q.tiling = i.tiling, q.usage = i.usage, q.flags = i.flags, q.handleType = SHARED;
  constexpr VkExternalMemoryFeatureFlags BOTH = VK_EXTERNAL_MEMORY_FEATURE_EXPORTABLE_BIT | VK_EXTERNAL_MEMORY_FEATURE_IMPORTABLE_BIT;
  auto limits = d->getFormatLimits(q);
  if (!d->vkd()->sym("vkGetMemoryFdKHR") || !limits || (limits->externalFeatures & BOTH) != BOTH) {
    Logger::warn(str::format("the host's Vulkan cannot share images of format ", i.format));
    return nullptr;
  }
  image->assignStorage(d->createImage(i, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT)->storage());
  return texture;
}

ID3D11Resource *make_shared(ID3D11Device *d, const SharedImage &s, int32_t *number) try {
  auto *device = static_cast<D3D11Device *>(d);
  Com<D3D11Texture2D> t = shared(device, s, DxvkSharedHandleMode::Export, -1);
  if (t == nullptr) return nullptr;
  Rc<DxvkImage> image = t->GetCommonTexture()->GetImage();
  *number = number_of(device->GetDXVKDevice().ptr(), image->storage()->getMemoryInfo().memory);
  if (*number < 0) return nullptr;
  // Nobody knows of it yet, so nobody could wait until it has its form. That is done once, here.
  Rc<sync::Signal> ready = new sync::Fence();
  device->GetContext()->InjectCs(DxvkCsQueue::HighPriority, [image, ready](DxvkContext *c) {
    c->initImage(image, VK_IMAGE_LAYOUT_UNDEFINED);
    c->signal(ready, 1);
    c->flushCommandList(nullptr, nullptr);
  });
  ready->wait(1);
  return t.ref();
} catch (const DxvkError &e) {
  return Logger::err(e.message()), nullptr;
}
ID3D11Resource *open_shared(ID3D11Device *d, const SharedImage &s, int32_t number) try {
#ifndef _WIN32
  number = dup(number); // Vulkan takes it
#endif
  return shared(static_cast<D3D11Device *>(d), s, DxvkSharedHandleMode::Import, number).ref();
} catch (const DxvkError &e) {
  return Logger::err(e.message()), nullptr;
}

} // namespace

const SurfaceCalls dxvk_surfaces = {start, stop, open, close, turn, hold, order, copy, finish, rotate, make_shared, open_shared};
