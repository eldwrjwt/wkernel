#include "core.h"

#include <new>

#include "log.h"
#include "missing.h"
#include "order.h"
#include "parts.h"
#include "surface.h"
#include "views.h"

using namespace ddi;

// What is in the memory of the runtime's handles. One object of vkd3d-proton's each, so a call costs one
// load more than calling vkd3d-proton.
struct ddi::Device {
  ID3D12Device12 *p;
  CreateDevice with;
  void *list_table; // the runtime's

  void fail(Result r) { with.callbacks->set_error(with.runtime, r); }
};
struct ddi::PipelineState {
  ID3D12PipelineState *p;
};
struct ddi::Resource {
  ID3D12Resource *p;
  uint32_t dimension;
  Viewed viewed_as;
  Surface *surface; // not null: a picture for the screen, and `p` is its buffer
  ID3D12Heap *heap; // not null: others can be placed in it

  static Viewed viewed(const Resource *r) { return r ? r->viewed_as : Viewed{}; }
  static ID3D12Resource *of(const Resource *r) { return r ? r->p : nullptr; }
};
struct ddi::Heap {
  ID3D12Resource *whole; // the resource that it was made with
  ID3D12Heap *p;         // null if there is nothing else in it
};
struct ddi::DescriptorHeap {
  ID3D12DescriptorHeap *p;
};
struct ddi::QueryHeap {
  ID3D12QueryHeap *p;
};
struct ddi::CommandSignature {
  ID3D12CommandSignature *p;
};
struct ddi::CommandQueue {
  ID3D12CommandQueue *p;
  Order *order; // null: nobody else is there
};
struct ddi::Fence {}; // the kernel has it, and the runtime asks that
struct ddi::CommandPool {
  ID3D12CommandAllocator *p; // null until a list uses it: only that says for which queues
};
struct ddi::CommandRecorder {
  CommandPool *pool;
};
struct ddi::CommandList {
  ID3D12GraphicsCommandList7 *p;
  Device *device;
  void *runtime;
  Result failed; // the first thing that did, since the last reset
  Surface *shown; // what the processor has to copy after the list
  bool bundle;    // other lists run it, with what they have set
};

ID3D12CommandQueue *queue_of(CommandQueue *q) { return q->p; }

namespace {

// C++ has exceptions for too little memory, the runtime has not.
template <class F> Result guarded(F f) {
  try {
    return f();
  } catch (...) {
    return OUT_OF_MEMORY;
  }
}

template <class T> void **address(T **p) { return reinterpret_cast<void **>(p); }
template <class T> size_t size_of(Device *, const auto *) { return sizeof(T); }
// Observed: a driver may only be out of memory. With any other error the runtime calls the driver broken, and the
// program's device is lost. The log has the real one.
Result answer(Result r) { return r < 0 ? OUT_OF_MEMORY : OK; }
template <auto F> struct Answered;
template <class... A, Result (*F)(A...)> struct Answered<F> {
  static Result call(A... a) { return answer(F(a...)); }
};

template <class T> void release(Device *, T *t) {
  if (t->p) t->p->Release();
}

// --- The parts of a pipeline

void create_element_layout(Device *, const CreateElementLayout *c, ElementLayout *l) {
  const char *wrong = fill_layout(*c, *l);
  l->broken = wrong ? refuse("layout of vertices", wrong, INVALID) : OK;
}
void create_blend_state(Device *, const Blend *c, BlendState *s) { s->desc = blend_desc(*c); }
void create_depth_stencil_state(Device *, const DepthStencil *c, DepthStencilState *s) { s->desc = depth_stencil_desc(*c); }
void create_rasterizer_state(Device *, const Rasterizer *c, RasterizerState *s) { s->desc = rasterizer_desc(*c); }
template <class T> void nothing_to_destroy(Device *, T *) {}

template <Stage STAGE> void create_shader(Device *, const CreateShader *c, Shader *memory) {
  Shader *s = new (memory) Shader{{}, STAGE, OK};
  s->broken = guarded([&] {
    const char *wrong = container(STAGE, c->code, c->signatures, s->container);
    return wrong ? refuse("shader", wrong, INVALID) : OK;
  });
}
// vkd3d-proton finds what goes to a buffer by name, and the interface has the numbers of registers.
void create_shader_with_streams(Device *, const CreateShaderWithStreams *, Shader *memory) {
  new (memory) Shader{{}, Stage::GEOMETRY, refuse("shader", "stream output is not written yet", NOT_IMPLEMENTED)};
}
void destroy_shader(Device *, Shader *s) { s->~Shader(); }

Result create_root_signature(Device *d, const CreateRootSignature *c, RootSignature *r) {
  r->p = nullptr;
  HRESULT result; // a long on Windows
  const char *wrong = make_root_signature(d->p, *c, &r->p, result);
  return wrong ? refuse("root signature", wrong, result) : say("root signature", result);
}
Result create_pipeline_state(Device *d, const CreatePipelineState *c, PipelineState *s) {
  s->p = nullptr;
  HRESULT result; // a long on Windows
  const char *wrong = make_pipeline(d->p, *c, &s->p, result);
  return wrong ? refuse("pipeline", wrong, result) : say("pipeline", result);
}

// --- Memory

// What the API has for a layout of the interface's, if it is one we know.
bool barrier_layout(uint32_t layout, D3D12_BARRIER_LAYOUT &out) {
  switch (layout) {
  case FROM_COPY_SOURCE: return out = D3D12_BARRIER_LAYOUT_COPY_SOURCE, true;
  case FROM_COPY_DEST: return out = D3D12_BARRIER_LAYOUT_COPY_DEST, true;
  case FROM_OTHER_RESOURCE:
  case FROM_PIXEL_RESOURCE: return out = D3D12_BARRIER_LAYOUT_SHADER_RESOURCE, true;
  }
  out = D3D12_BARRIER_LAYOUT(layout);
  return layout <= D3D12_BARRIER_LAYOUT_VIDEO_QUEUE_COMMON || layout == uint32_t(D3D12_BARRIER_LAYOUT_UNDEFINED);
}

D3D12_RESOURCE_DESC1 resource_desc(const CreateResource &c) {
  D3D12_RESOURCE_DESC1 desc = {};
  desc.Dimension = D3D12_RESOURCE_DIMENSION(c.type);
  desc.Width = c.width;
  desc.Height = c.height;
  desc.DepthOrArraySize = c.depth_or_slices;
  desc.MipLevels = c.mips;
  desc.Format = DXGI_FORMAT(c.format);
  desc.SampleDesc = {c.samples, c.sample_quality};
  desc.Layout = c.type == D3D12_RESOURCE_DIMENSION_BUFFER ? D3D12_TEXTURE_LAYOUT_ROW_MAJOR : D3D12_TEXTURE_LAYOUT_UNKNOWN;
  desc.Flags = D3D12_RESOURCE_FLAGS((c.flags & RENDER_TARGET ? D3D12_RESOURCE_FLAG_ALLOW_RENDER_TARGET : 0) |
                                    (c.flags & DEPTH_STENCIL ? D3D12_RESOURCE_FLAG_ALLOW_DEPTH_STENCIL : 0) |
                                    (c.flags & UNORDERED ? D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS : 0) |
                                    ((c.flags & (DEPTH_STENCIL | READ_BY_SHADERS)) == DEPTH_STENCIL ? D3D12_RESOURCE_FLAG_DENY_SHADER_RESOURCE : 0));
  return desc;
}

// What an image has to ask for to be at a multiple of this, where only small ones may be. 0 if all may.
uint64_t small_alignment(uint64_t at, uint32_t samples) {
  uint64_t usual = samples > 1 ? D3D12_DEFAULT_MSAA_RESOURCE_PLACEMENT_ALIGNMENT : D3D12_DEFAULT_RESOURCE_PLACEMENT_ALIGNMENT;
  if (at % usual == 0) return 0;
  return samples > 1 ? D3D12_SMALL_MSAA_RESOURCE_PLACEMENT_ALIGNMENT : D3D12_SMALL_RESOURCE_PLACEMENT_ALIGNMENT;
}

Result create_heap_and_resource(Device *d, const CreateHeap *h, Heap *heap, void *, const CreateResource *c, const ClearValue *clear,
                                void *session, Resource *r) {
  if (h) *heap = {nullptr, nullptr};
  if (c) *r = {nullptr, 0, {}, nullptr, nullptr};
  if (!c || (!h && !c->reuse.resource)) return refuse("memory", "a heap without a resource, or a resource without memory", INVALID);
  if (session || c->row_major) return refuse("resource", "protected, or with an arrangement of its own", NOT_IMPLEMENTED);
  if (c->flags & ~(RENDER_TARGET | DEPTH_STENCIL | READ_BY_SHADERS | UNORDERED)) return refuse("resource", "flags that we do not know", NOT_IMPLEMENTED);
  if (h && (h->pool > POOL_1 || h->cpu_page > WRITE_BACK)) return refuse("heap", "a kind of memory that we do not know", INVALID);
  if (c->cast_count && !c->cast_formats) return refuse("resource", "formats are missing", INVALID);
  constexpr D3D12_CPU_PAGE_PROPERTY PAGES[] = {D3D12_CPU_PAGE_PROPERTY_NOT_AVAILABLE, D3D12_CPU_PAGE_PROPERTY_WRITE_COMBINE,
                                               D3D12_CPU_PAGE_PROPERTY_WRITE_BACK};
  bool buffer = c->type == D3D12_RESOURCE_DIMENSION_BUFFER;
  D3D12_RESOURCE_DESC1 desc = resource_desc(*c);
  // A buffer has no layout, but the interface gives it one from the state that the program named.
  D3D12_BARRIER_LAYOUT layout = D3D12_BARRIER_LAYOUT_UNDEFINED;
  if (!buffer && !barrier_layout(c->barrier_layout, layout)) return refuse("resource", "a layout that we do not know", INVALID);
  static_assert(sizeof(ClearValue) == sizeof(D3D12_CLEAR_VALUE) && sizeof(DXGI_FORMAT) == sizeof(uint32_t));
  auto *color = buffer ? nullptr : reinterpret_cast<const D3D12_CLEAR_VALUE *>(clear);
  auto *casts = reinterpret_cast<const DXGI_FORMAT *>(c->cast_formats);
  ID3D12Heap *in = nullptr;
  uint64_t offset = 0;
  if (!h) {
    in = c->reuse.resource->heap, offset = c->reuse.offset;
    if (!in) return refuse("resource", "its place is not in a heap", INVALID);
    if (!buffer) desc.Alignment = small_alignment(offset, c->samples);
  }
  Result result = OK;
  if (h) {
    D3D12_HEAP_DESC all = {};
    all.SizeInBytes = h->size, all.Alignment = h->alignment;
    all.Properties = {D3D12_HEAP_TYPE_CUSTOM, PAGES[h->cpu_page], h->pool == POOL_0 ? D3D12_MEMORY_POOL_L0 : D3D12_MEMORY_POOL_L1, h->creation_node, h->visible_nodes};
    // Observed: the runtime gives a heap a buffer as large as itself, and says nothing of its state. A buffer of a
    // program's that has none either becomes a heap as well, which does no harm.
    if (buffer && !c->barrier_layout && c->width == h->size) {
      all.Flags = D3D12_HEAP_FLAGS((h->flags & HAS_BUFFERS ? 0 : D3D12_HEAP_FLAG_DENY_BUFFERS) | (h->flags & HAS_OTHER_IMAGES ? 0 : D3D12_HEAP_FLAG_DENY_NON_RT_DS_TEXTURES) |
                                   (h->flags & HAS_TARGETS ? 0 : D3D12_HEAP_FLAG_DENY_RT_DS_TEXTURES));
      result = d->p->CreateHeap(&all, IID_ID3D12Heap, address(&heap->p));
      if (result < 0) return say("heap", result);
      in = r->heap = heap->p;
    } else {
      result = d->p->CreateCommittedResource3(&all.Properties, D3D12_HEAP_FLAG_NONE, &desc, layout, color, nullptr, c->cast_count, casts, IID_ID3D12Resource, address(&r->p));
    }
  }
  if (in) {
    ID3D12Device10 *more;
    result = d->p->QueryInterface(IID_ID3D12Device10, address(&more));
    if (result >= 0) result = more->CreatePlacedResource2(in, offset, &desc, layout, color, c->cast_count, casts, IID_ID3D12Resource, address(&r->p)), more->Release();
  }
  if (result < 0) {
    if (h && heap->p) heap->p->Release(), heap->p = nullptr;
    return say("resource", result);
  }
  r->dimension = c->type;
  uint32_t slices = c->type == D3D12_RESOURCE_DIMENSION_TEXTURE3D ? 1 : c->depth_or_slices;
  r->viewed_as = {c->samples > 1, slices > 1, slices > 6};
  if (h) heap->whole = r->p;
  return OK;
}
HeapAndResourceSizes heap_and_resource_sizes(Device *, const CreateHeap *, const CreateResource *, void *) { return {sizeof(Heap), sizeof(Resource)}; }
Result open_heap_and_resource(Device *d, const OpenHeap *o, Heap *heap, void *runtime, void *session, Resource *r) {
  if (heap) *heap = {nullptr, nullptr};
  if (!r || session) return refuse("opened resource", "a heap alone, or protected", NOT_IMPLEMENTED);
  *r = {nullptr, D3D12_RESOURCE_DIMENSION_TEXTURE2D, {}, nullptr, nullptr};
  Result result = open_surface(d->p, d->with, o, runtime, &r->surface);
  if (r->surface) r->p = r->surface->buffer;
  return result;
}
void destroy_heap_and_resource(Device *d, Heap *h, Resource *r) {
  if (r && r->surface) return close_surface(d->with, r->surface);
  if (r && r->p) r->p->Release();
  if (h && h->p) h->p->Release();
}
Result map_heap(Device *, Heap *h, void **out) { return h->whole ? say("map", h->whole->Map(0, nullptr, out)) : INVALID; }
void unmap_heap(Device *, Heap *h) {
  if (h->whole) h->whole->Unmap(0, nullptr);
}
uint64_t resource_address(Device *, Resource *r) { return r->p->GetGPUVirtualAddress(); }

// The runtime makes a heap as large as this says.
void fill_allocation(Device *d, const D3D12_RESOURCE_DESC1 &desc, uint32_t alignment, AllocationInfo *i) {
  D3D12_RESOURCE_ALLOCATION_INFO a;
  d->p->GetResourceAllocationInfo2(&a, 0, 1, &desc, nullptr);
  *i = {};
  i->size = a.SizeInBytes; // of what cannot be: all bits
  i->alignment = a.SizeInBytes == UINT64_MAX ? 1 : uint32_t(a.Alignment);
  if (alignment && i->alignment > alignment) i->size = UINT64_MAX;
  // There is no more data, and the layout is nobody's business.
  i->header_alignment = i->more_alignment = 1;
  i->layout = desc.Dimension == D3D12_RESOURCE_DIMENSION_BUFFER;
  memset(i->mips_change_swizzle, 0xff, sizeof i->mips_change_swizzle);
  memset(i->planes_change_swizzle, 0xff, sizeof i->planes_change_swizzle);
}
void resource_allocation_info(Device *d, const CreateResource *c, uint32_t, uint32_t alignment, uint32_t, AllocationInfo *i) {
  auto desc = resource_desc(*c);
  if (desc.Dimension != D3D12_RESOURCE_DIMENSION_BUFFER) desc.Alignment = small_alignment(alignment, c->samples);
  fill_allocation(d, desc, alignment, i);
}
void existing_resource_allocation_info(Device *d, Resource *r, AllocationInfo *i) {
  ID3D12Resource2 *more;
  *i = {};
  if (say("size of a resource", r->p->QueryInterface(IID_ID3D12Resource2, address(&more))) < 0) return;
  D3D12_RESOURCE_DESC1 desc;
  more->GetDesc1(&desc), more->Release();
  fill_allocation(d, desc, 0, i);
}
// For what the processor sees. Images are not laid out so that it could do anything with them.
void subresource_info(Device *, Resource *r, uint32_t, SubresourceInfo *i) {
  *i = {};
  if (r->dimension != D3D12_RESOURCE_DIMENSION_BUFFER) return;
  D3D12_RESOURCE_DESC desc;
  i->row_pitch = i->depth_pitch = r->p->GetDesc(&desc)->Width;
}
// The memory is Vulkan's: it is there as long as its resource is.
Result make_resident(Device *, MakeObjectsResident *m) { return m->wait_mask = 0, OK; }
Result evict(Device *, const void *) { return OK; }
// There is one GPU only.
uint32_t implicit_adapter_mask(Device *) { return 1; }
void query_node_map(Device *, uint32_t count, uint32_t *map) {
  for (uint32_t i = 0; i < count; i++) map[i] = i;
}
HeapAndResourceSizes opened_heap_and_resource_sizes(Device *, const void *, void *) { return {sizeof(Heap), sizeof(Resource)}; }

Result create_fence(Device *, Fence *, const void *) { return OK; }

void check_format_support(Device *d, uint32_t format, uint32_t *out) {
  // Observed: for each format and each of these, WARP's driver has the one where the API has the other.
  static constexpr struct { uint32_t api, ddi; } BITS[] = {
      {D3D12_FORMAT_SUPPORT1_SHADER_LOAD, 1},
      {D3D12_FORMAT_SUPPORT1_RENDER_TARGET, 2},
      {D3D12_FORMAT_SUPPORT1_BLENDABLE, 4},
      {D3D12_FORMAT_SUPPORT1_MULTISAMPLE_RENDERTARGET, 8},
      {D3D12_FORMAT_SUPPORT1_MULTISAMPLE_LOAD, 0x10},
      {D3D12_FORMAT_SUPPORT1_TEXTURE2D, 0xc0},
      {D3D12_FORMAT_SUPPORT1_IA_VERTEX_BUFFER, 0x100},
      {D3D12_FORMAT_SUPPORT1_TYPED_UNORDERED_ACCESS_VIEW, 0x200},
      {D3D12_FORMAT_SUPPORT1_BUFFER, 0x400},
      {D3D12_FORMAT_SUPPORT1_SHADER_SAMPLE, 0x4000},
      {D3D12_FORMAT_SUPPORT1_SHADER_GATHER, 0x4000},
  };
  constexpr uint32_t TYPED_LOAD = 0x20000, NOT_SUPPORTED = 0x80000000;
  D3D12_FEATURE_DATA_FORMAT_SUPPORT f = {DXGI_FORMAT(format), {}, {}};
  *out = 0;
  if (d->p->CheckFeatureSupport(D3D12_FEATURE_FORMAT_SUPPORT, &f, sizeof f) < 0) return void(*out = NOT_SUPPORTED);
  for (auto b : BITS)
    if (f.Support1 & b.api) *out |= b.ddi;
  if (f.Support2 & D3D12_FORMAT_SUPPORT2_UAV_TYPED_LOAD) *out |= TYPED_LOAD;
}
void check_multisample_quality_levels(Device *d, uint32_t format, uint32_t samples, uint32_t flags, uint32_t *levels) {
  D3D12_FEATURE_DATA_MULTISAMPLE_QUALITY_LEVELS m = {DXGI_FORMAT(format), samples, {}, 0};
  *levels = 0;
  // Some formats only read what was drawn with the one for depth, and are no targets. Observed: if there are
  // levels for one of these, the runtime takes the driver for broken, as if there are none for a format
  // without a type whose family has them.
  D3D12_FEATURE_DATA_FORMAT_SUPPORT f = {DXGI_FORMAT(format), {}, {}};
  constexpr uint32_t LOAD = D3D12_FORMAT_SUPPORT1_MULTISAMPLE_LOAD, TARGET = D3D12_FORMAT_SUPPORT1_MULTISAMPLE_RENDERTARGET;
  if (d->p->CheckFeatureSupport(D3D12_FEATURE_FORMAT_SUPPORT, &f, sizeof f) < 0 || (f.Support1 & (LOAD | TARGET)) == LOAD) return;
  // flags: for tiled resources
  if (!flags && d->p->CheckFeatureSupport(D3D12_FEATURE_MULTISAMPLE_QUALITY_LEVELS, &m, sizeof m) >= 0) *levels = m.NumQualityLevels;
}

// --- Descriptors. Their places are vkd3d-proton's own, so the runtime counts in them as a program does.

Result create_descriptor_heap(Device *d, const CreateDescriptorHeap *c, DescriptorHeap *h) {
  h->p = nullptr;
  D3D12_DESCRIPTOR_HEAP_DESC desc = {D3D12_DESCRIPTOR_HEAP_TYPE(c->type), c->count,
                                     c->flags & SHADER_VISIBLE ? D3D12_DESCRIPTOR_HEAP_FLAG_SHADER_VISIBLE : D3D12_DESCRIPTOR_HEAP_FLAG_NONE, 0};
  return say("descriptor heap", d->p->CreateDescriptorHeap(&desc, IID_ID3D12DescriptorHeap, address(&h->p)));
}
uint32_t descriptor_size(Device *d, uint32_t type) { return d->p->GetDescriptorHandleIncrementSize(D3D12_DESCRIPTOR_HEAP_TYPE(type)); }
size_t cpu_descriptor_start(Device *, DescriptorHeap *h) {
  D3D12_CPU_DESCRIPTOR_HANDLE start;
  return h->p->GetCPUDescriptorHandleForHeapStart(&start)->ptr;
}
uint64_t gpu_descriptor_start(Device *, DescriptorHeap *h) {
  D3D12_GPU_DESCRIPTOR_HANDLE start;
  return h->p->GetGPUDescriptorHandleForHeapStart(&start)->ptr;
}
Result create_query_heap(Device *d, const CreateQueryHeap *c, QueryHeap *h) {
  h->p = nullptr;
  D3D12_QUERY_HEAP_DESC desc = {D3D12_QUERY_HEAP_TYPE(c->type), c->count, 0};
  return say("heap of queries", d->p->CreateQueryHeap(&desc, IID_ID3D12QueryHeap, address(&h->p)));
}
Result create_command_signature(Device *d, const CreateCommandSignature *c, CommandSignature *s) {
  static_assert(sizeof(IndirectArgument) == sizeof(D3D12_INDIRECT_ARGUMENT_DESC));
  s->p = nullptr;
  D3D12_COMMAND_SIGNATURE_DESC desc = {c->stride, c->count, reinterpret_cast<const D3D12_INDIRECT_ARGUMENT_DESC *>(c->arguments), 0};
  return say("indirect arguments", d->p->CreateCommandSignature(&desc, c->root ? c->root->p : nullptr, IID_ID3D12CommandSignature, address(&s->p)));
}
// Creating a view cannot fail in the interface, and a program would use what is not there.
void no_view(Device *d, const char *what) { d->fail(refuse(what, "of a kind that is not written yet", NOT_IMPLEMENTED)); }
bool can_view(const Resource *r) { return !r || !r->surface; }
void create_shader_resource_view(Device *d, const CreateShaderResourceView *c, size_t descriptor) {
  D3D12_SHADER_RESOURCE_VIEW_DESC v;
  if (!can_view(c->resource) || !shader_resource_desc(*c, Resource::viewed(c->resource), v)) return no_view(d, "view for shaders");
  d->p->CreateShaderResourceView(Resource::of(c->resource), &v, {descriptor});
}
void create_unordered_access_view(Device *d, const CreateUnorderedAccessView *c, size_t descriptor) {
  D3D12_UNORDERED_ACCESS_VIEW_DESC v;
  if (!can_view(c->resource) || !unordered_access_desc(*c, Resource::viewed(c->resource), v)) return no_view(d, "view to write to");
  d->p->CreateUnorderedAccessView(Resource::of(c->resource), c->type == BUFFER ? Resource::of(c->buffer.counter) : nullptr, &v, {descriptor});
}
void create_render_target_view(Device *d, const CreateRenderTargetView *c, size_t descriptor) {
  D3D12_RENDER_TARGET_VIEW_DESC v;
  if (!can_view(c->resource) || !render_target_desc(*c, Resource::viewed(c->resource), v)) return no_view(d, "render target");
  d->p->CreateRenderTargetView(Resource::of(c->resource), &v, {descriptor});
}
void create_depth_stencil_view(Device *d, const CreateDepthStencilView *c, size_t descriptor) {
  D3D12_DEPTH_STENCIL_VIEW_DESC v;
  if (!can_view(c->resource) || !depth_stencil_desc(*c, Resource::viewed(c->resource), v)) return no_view(d, "view for depth");
  d->p->CreateDepthStencilView(Resource::of(c->resource), &v, {descriptor});
}
void create_constant_buffer_view(Device *d, const ConstantBufferView *c, size_t descriptor) {
  static_assert(sizeof(ConstantBufferView) == sizeof(D3D12_CONSTANT_BUFFER_VIEW_DESC));
  d->p->CreateConstantBufferView(reinterpret_cast<const D3D12_CONSTANT_BUFFER_VIEW_DESC *>(c), {descriptor});
}
void create_sampler(Device *d, const CreateSampler *c, size_t descriptor) {
  static_assert(sizeof(Sampler) == sizeof(D3D12_SAMPLER_DESC2));
  d->p->CreateSampler2(reinterpret_cast<const D3D12_SAMPLER_DESC2 *>(c->sampler), {descriptor});
}
void copy_descriptors(Device *d, uint32_t to_count, const size_t *to, const uint32_t *to_sizes, uint32_t from_count, const size_t *from,
                      const uint32_t *from_sizes, uint32_t type) {
  static_assert(sizeof(size_t) == sizeof(D3D12_CPU_DESCRIPTOR_HANDLE) && sizeof(uint32_t) == sizeof(UINT));
  d->p->CopyDescriptors(to_count, reinterpret_cast<const D3D12_CPU_DESCRIPTOR_HANDLE *>(to), to_sizes, from_count,
                        reinterpret_cast<const D3D12_CPU_DESCRIPTOR_HANDLE *>(from), from_sizes, D3D12_DESCRIPTOR_HEAP_TYPE(type));
}
void copy_descriptors_simple(Device *d, uint32_t count, size_t to, size_t from, uint32_t type) {
  d->p->CopyDescriptorsSimple(count, {to}, {from}, D3D12_DESCRIPTOR_HEAP_TYPE(type));
}

// --- Queues, pools and lists

D3D12_COMMAND_LIST_TYPE list_type(uint32_t queue_flags) {
  return queue_flags & QUEUE_3D ? D3D12_COMMAND_LIST_TYPE_DIRECT : queue_flags & QUEUE_COMPUTE ? D3D12_COMMAND_LIST_TYPE_COMPUTE : D3D12_COMMAND_LIST_TYPE_COPY;
}

void destroy_command_queue(Device *, CommandQueue *q) {
  if (q->order) stop_order(q->order);
  if (q->p) q->p->Release();
  *q = {nullptr, nullptr}; // also if the runtime comes for one that could not be made
}
Result create_command_queue(Device *d, const CreateCommandQueue *c, CommandQueue *q, void *runtime) {
  *q = {nullptr, nullptr};
  D3D12_COMMAND_QUEUE_DESC desc = {};
  desc.Type = list_type(c->queue_flags);
  Result r = say("queue", d->p->CreateCommandQueue(&desc, IID_ID3D12CommandQueue, address(&q->p)));
  if (r >= 0) r = say("order of a queue", guarded([&] { return start_order(d->with, runtime, d->p, q->p, &q->order); }));
  return r < 0 ? destroy_command_queue(d, q), r : r;
}
void execute(CommandQueue *q, uint32_t count, CommandList *const *lists) {
  constexpr uint32_t AT_ONCE = 32;
  ID3D12CommandList *all[AT_ONCE];
  if (q->order) before_work(q->order);
  for (uint32_t done = 0; done < count;) {
    uint32_t n = 0;
    while (n < AT_ONCE && done < count) all[n++] = lists[done++]->p;
    q->p->ExecuteCommandLists(n, all);
  }
  if (!q->order) return;
  for (uint32_t i = 0; i < count; i++)
    if (lists[i]->shown) copy_after(q->order, lists[i]->shown);
  after_work(q->order);
}

Result create_command_pool(Device *, const CreateCommandPool *, CommandPool *p) { return p->p = nullptr, OK; }
void reset_command_pool(Device *d, CommandPool *p) {
  Result r = p->p ? say("command pool", p->p->Reset()) : OK;
  if (r < 0) d->fail(r);
}
// Its queues do not matter. Observed: one for all of them records a list that only copies.
Result create_command_recorder(Device *, const CreateCommandRecorder *, CommandRecorder *r) { return *r = {nullptr}, OK; }
void set_command_pool(Device *, CommandRecorder *r, CommandPool *p) { r->pool = p; }

Result create_command_list(Device *d, const CreateCommandList *c, CommandList *l, void *runtime) {
  *l = {nullptr, d, runtime, OK, nullptr, c->type == CreateCommandList::BUNDLE};
  D3D12_COMMAND_LIST_TYPE type = l->bundle ? D3D12_COMMAND_LIST_TYPE_BUNDLE : list_type(c->queue_flags);
  Result r = say("command list", d->p->CreateCommandList1(0, type, D3D12_COMMAND_LIST_FLAG_NONE, IID_ID3D12GraphicsCommandList7, address(&l->p)));
  if (r >= 0) d->with.callbacks->set_command_list_table(runtime, d->list_table);
  return r;
}
// A list goes on after a mistake, and the runtime hears of the first.
void fail(CommandList *l, const char *what, const char *why, Result r) {
  if (l->failed < 0) return;
  refuse(what, why, r);
  l->failed = r;
  l->device->with.callbacks->set_command_list_error(l->runtime, answer(r));
}
void reset(CommandList *l, const ResetCommandList *c) {
  l->failed = OK, l->shown = nullptr;
  CommandPool *pool = c->recorder ? c->recorder->pool : nullptr;
  Result r = pool ? OK : INVALID;
  if (pool && !pool->p) r = l->device->p->CreateCommandAllocator(l->p->GetType(), IID_ID3D12CommandAllocator, address(&pool->p));
  if (r >= 0) r = l->p->Reset(pool->p, nullptr);
  if (r < 0) fail(l, "command list", "cannot start", r);
}
void close(CommandList *l) {
  Result r = l->p->Close();
  if (r < 0) fail(l, "command list", "cannot be closed", r);
}

// --- Recording

void draw(CommandList *l, uint32_t vertices, uint32_t instances, uint32_t first_vertex, uint32_t first_instance) {
  l->p->DrawInstanced(vertices, instances, first_vertex, first_instance);
}
void draw_indexed(CommandList *l, uint32_t indices, uint32_t instances, uint32_t first_index, int32_t add, uint32_t first_instance) {
  l->p->DrawIndexedInstanced(indices, instances, first_index, add, first_instance);
}
void dispatch(CommandList *l, uint32_t x, uint32_t y, uint32_t z) { l->p->Dispatch(x, y, z); }
template <auto F, class T>
void clear_unordered(CommandList *l, uint64_t seen, size_t descriptor, Resource *r, const T *values, uint32_t count, const Rect *rects) {
  (l->p->*F)({seen}, {descriptor}, r->p, values, count, reinterpret_cast<const D3D12_RECT *>(rects));
}
void clear_depth_stencil(CommandList *l, size_t descriptor, uint32_t flags, float depth, uint32_t stencil, uint32_t count, const Rect *rects) {
  l->p->ClearDepthStencilView({descriptor}, D3D12_CLEAR_FLAGS(flags), depth, uint8_t(stencil), count, reinterpret_cast<const D3D12_RECT *>(rects));
}
void clear_render_target(CommandList *l, size_t descriptor, const float *color, uint32_t count, const Rect *rects) {
  l->p->ClearRenderTargetView({descriptor}, color, count, reinterpret_cast<const D3D12_RECT *>(rects));
}

D3D12_TEXTURE_COPY_LOCATION place(const Placement *p, const Arrangement *a) {
  D3D12_TEXTURE_COPY_LOCATION l = {};
  l.pResource = p->resource->p;
  if (const Surface *s = p->resource->surface) return l.Type = D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT, l.PlacedFootprint = {0, s->rows}, l;
  if (a->layout == ROWS && a->footprint) {
    const Footprint &f = *a->footprint;
    l.Type = D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT;
    l.PlacedFootprint = {p->offset, {DXGI_FORMAT(f.format), f.width, f.height, f.depth, f.row_pitch}};
  } else {
    l.Type = D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX;
    l.SubresourceIndex = p->subresource;
  }
  return l;
}
void write_to(CommandList *l, Resource *to) {
  if (!to->surface || !to->surface->instead) return;
  if (l->shown && l->shown != to->surface) return fail(l, "surface", "more than one in a list", NOT_IMPLEMENTED);
  l->shown = to->surface;
}
void copy_texture_region(CommandList *l, const Placement *to, const Arrangement *to_as, uint32_t x, uint32_t y, uint32_t z, const Placement *from,
                         const Arrangement *from_as, const Box *box) {
  D3D12_TEXTURE_COPY_LOCATION t = place(to, to_as), f = place(from, from_as);
  static_assert(sizeof(Box) == sizeof(D3D12_BOX));
  write_to(l, to->resource);
  l->p->CopyTextureRegion(&t, x, y, z, &f, reinterpret_cast<const D3D12_BOX *>(box));
}

// Observed: the runtime starts each list with none of it, also a bundle. There the one that runs it would lose its own.
void set_topology(CommandList *l, uint32_t t) {
  if (t || !l->bundle) l->p->IASetPrimitiveTopology(D3D12_PRIMITIVE_TOPOLOGY(t));
}
void set_viewports(CommandList *l, uint32_t count, const Viewport *v) {
  static_assert(sizeof(Viewport) == sizeof(D3D12_VIEWPORT));
  l->p->RSSetViewports(count, reinterpret_cast<const D3D12_VIEWPORT *>(v));
}
void set_scissors(CommandList *l, uint32_t count, const Rect *r) {
  static_assert(sizeof(Rect) == sizeof(D3D12_RECT));
  l->p->RSSetScissorRects(count, reinterpret_cast<const D3D12_RECT *>(r));
}
void set_pipeline_state(CommandList *l, PipelineState *s) {
  // The runtime starts a list without one by setting none.
  if (s) l->p->SetPipelineState(s->p);
}
void set_graphics_root_signature(CommandList *l, RootSignature *r) { l->p->SetGraphicsRootSignature(r ? r->p : nullptr); }
void set_graphics_constants(CommandList *l, uint32_t parameter, uint32_t count, const void *data, uint32_t offset) {
  l->p->SetGraphicsRoot32BitConstants(parameter, count, data, offset);
}
void set_compute_root_signature(CommandList *l, RootSignature *r) { l->p->SetComputeRootSignature(r ? r->p : nullptr); }
void set_compute_constants(CommandList *l, uint32_t parameter, uint32_t count, const void *data, uint32_t offset) {
  l->p->SetComputeRoot32BitConstants(parameter, count, data, offset);
}
template <auto F> void set_constant(CommandList *l, uint32_t parameter, uint32_t value, uint32_t offset) { (l->p->*F)(parameter, value, offset); }
template <auto F> void set_table(CommandList *l, uint32_t parameter, uint64_t descriptor) { (l->p->*F)(parameter, {descriptor}); }
template <auto F> void set_root_view(CommandList *l, uint32_t parameter, uint64_t address) { (l->p->*F)(parameter, address); }
void set_vertex_buffers(CommandList *l, uint32_t first, uint32_t count, const VertexBufferView *v) {
  static_assert(sizeof(VertexBufferView) == sizeof(D3D12_VERTEX_BUFFER_VIEW));
  l->p->IASetVertexBuffers(first, count, reinterpret_cast<const D3D12_VERTEX_BUFFER_VIEW *>(v));
}
void set_render_targets(CommandList *l, uint32_t count, const size_t *descriptors, uint32_t in_a_row, const size_t *depth_stencil) {
  static_assert(sizeof(size_t) == sizeof(D3D12_CPU_DESCRIPTOR_HANDLE));
  l->p->OMSetRenderTargets(count, reinterpret_cast<const D3D12_CPU_DESCRIPTOR_HANDLE *>(descriptors), BOOL(in_a_row),
                           reinterpret_cast<const D3D12_CPU_DESCRIPTOR_HANDLE *>(depth_stencil));
}

void copy_resource(CommandList *l, Resource *to, Resource *from) {
  if (!to->surface && !from->surface) return l->p->CopyResource(to->p, from->p);
  Placement t = {to, {0}}, f = {from, {0}};
  Arrangement as = {};
  copy_texture_region(l, &t, &as, 0, 0, 0, &f, &as, nullptr);
}
void copy_buffer_region(CommandList *l, const Placement *to, const Placement *from, uint64_t size) {
  l->p->CopyBufferRegion(to->resource->p, to->offset, from->resource->p, from->offset, size);
}
void resolve(CommandList *l, Resource *to, uint32_t to_subresource, Resource *from, uint32_t from_subresource, uint32_t format) {
  l->p->ResolveSubresource(to->p, to_subresource, from->p, from_subresource, DXGI_FORMAT(format));
}
void resolve_region(CommandList *l, Resource *to, uint32_t to_subresource, uint32_t x, uint32_t y, Resource *from, uint32_t from_subresource,
                    const Rect *rect, uint32_t format, uint32_t mode) {
  // The API does not promise to leave the rectangle alone.
  D3D12_RECT part;
  if (rect) part = {rect->left, rect->top, rect->right, rect->bottom};
  l->p->ResolveSubresourceRegion(to->p, to_subresource, x, y, from->p, from_subresource, rect ? &part : nullptr, DXGI_FORMAT(format), D3D12_RESOLVE_MODE(mode));
}
void discard(CommandList *l, Resource *r, const void *region) { l->p->DiscardResource(r->p, static_cast<const D3D12_DISCARD_REGION *>(region)); }
void write_immediate(CommandList *l, uint32_t count, const void *what, const void *modes) {
  l->p->WriteBufferImmediate(count, static_cast<const D3D12_WRITEBUFFERIMMEDIATE_PARAMETER *>(what), static_cast<const D3D12_WRITEBUFFERIMMEDIATE_MODE *>(modes));
}
void set_index_buffer(CommandList *l, const IndexBufferView *v) {
  static_assert(sizeof(IndexBufferView) == sizeof(D3D12_INDEX_BUFFER_VIEW));
  l->p->IASetIndexBuffer(reinterpret_cast<const D3D12_INDEX_BUFFER_VIEW *>(v));
}
void set_stream_targets(CommandList *l, uint32_t first, uint32_t count, const StreamBufferView *v) {
  static_assert(sizeof(StreamBufferView) == sizeof(D3D12_STREAM_OUTPUT_BUFFER_VIEW));
  l->p->SOSetTargets(first, count, reinterpret_cast<const D3D12_STREAM_OUTPUT_BUFFER_VIEW *>(v));
}
void set_descriptor_heaps(CommandList *l, uint32_t count, DescriptorHeap *const *heaps) {
  ID3D12DescriptorHeap *all[2]; // one for views and one for samplers
  if (count > 2) return fail(l, "descriptor heaps", "too many", INVALID);
  for (uint32_t i = 0; i < count; i++) all[i] = heaps[i]->p;
  l->p->SetDescriptorHeaps(count, all);
}
void set_blend_factor(CommandList *l, const float *factor) { l->p->OMSetBlendFactor(factor); }
void set_stencil_ref(CommandList *l, uint32_t value) { l->p->OMSetStencilRef(value); }
void set_two_stencil_refs(CommandList *l, uint32_t front, uint32_t back) {
  if (front == back) return l->p->OMSetStencilRef(front);
  ID3D12GraphicsCommandList8 *more;
  Result r = l->p->QueryInterface(IID_ID3D12GraphicsCommandList8, address(&more));
  if (r < 0) return fail(l, "stencil", "two references", r);
  more->OMSetFrontAndBackStencilRef(front, back), more->Release();
}
void set_depth_bounds(CommandList *l, float min, float max) { l->p->OMSetDepthBounds(min, max); }
// The runtime starts each list with these. The adapter says that it has neither.
void set_shading_rate(CommandList *l, uint32_t rate, const uint32_t *) {
  if (rate) fail(l, "shading rate", "is not written yet", NOT_IMPLEMENTED);
}
void execute_bundle(CommandList *l, CommandList *bundle) { l->p->ExecuteBundle(bundle->p); }
void execute_indirect(CommandList *l, CommandSignature *s, uint32_t most, const Placement *arguments, const Placement *count) {
  bool counted = count && count->resource;
  l->p->ExecuteIndirect(s->p, most, arguments->resource->p, arguments->offset, counted ? count->resource->p : nullptr, counted ? count->offset : 0);
}
void begin_query(CommandList *l, QueryHeap *h, uint32_t type, uint32_t index) { l->p->BeginQuery(h->p, D3D12_QUERY_TYPE(type), index); }
void end_query(CommandList *l, QueryHeap *h, uint32_t type, uint32_t index) { l->p->EndQuery(h->p, D3D12_QUERY_TYPE(type), index); }
void resolve_query_data(CommandList *l, QueryHeap *h, uint32_t type, uint32_t first, uint32_t count, Resource *to, uint64_t offset) {
  l->p->ResolveQueryData(h->p, D3D12_QUERY_TYPE(type), first, count, to->p, offset);
}
void set_predication(CommandList *l, Resource *r, uint64_t offset, uint32_t operation) {
  // vkd3d-proton 3.2 may work out a condition in a dispatch under the one before, which leaves it out if that is false.
  // So there is none for a moment.
  if (r) l->p->SetPredication(nullptr, 0, D3D12_PREDICATION_OP_EQUAL_ZERO);
  l->p->SetPredication(r ? r->p : nullptr, offset, D3D12_PREDICATION_OP(operation));
}
// Of the list before. A list starts without.
void clear_root_arguments(CommandList *) {}
// For who looks at a recording.
void set_marker(CommandList *) {}

// The adapter says that it has no ray tracing, and Vulkan does not know of it then.
D3D12_BARRIER_SYNC sync(uint32_t s) { return D3D12_BARRIER_SYNC(s & ~SYNC_RAY_TRACING); }
D3D12_BARRIER_ACCESS access(uint32_t a) {
  return D3D12_BARRIER_ACCESS(a == uint32_t(D3D12_BARRIER_ACCESS_NO_ACCESS) ? a : a & ~ACCESS_RAY_TRACING);
}
void barrier(CommandList *l, uint32_t count, const Barrier *b) {
  constexpr uint32_t AT_ONCE = 16;
  D3D12_TEXTURE_BARRIER textures[AT_ONCE];
  D3D12_BUFFER_BARRIER buffers[AT_ONCE];
  D3D12_GLOBAL_BARRIER globals[AT_ONCE];
  while (count) {
    // Those of one call come at the same time, so they may be sorted.
    D3D12_BARRIER_GROUP groups[3] = {};
    groups[0].Type = D3D12_BARRIER_TYPE_TEXTURE, groups[0].pTextureBarriers = textures;
    groups[1].Type = D3D12_BARRIER_TYPE_BUFFER, groups[1].pBufferBarriers = buffers;
    groups[2].Type = D3D12_BARRIER_TYPE_GLOBAL, groups[2].pGlobalBarriers = globals;
    uint32_t now = count < AT_ONCE ? count : AT_ONCE;
    for (const Barrier *end = b + now; b < end; b++) {
      switch (b->type) {
      case Barrier::TEXTURE: {
        const TextureBarrier &t = b->texture;
        if (t.resource->surface) { // a buffer, which has no layout
          buffers[groups[1].NumBarriers++] = {sync(t.sync_before), sync(t.sync_after), access(t.access_before), access(t.access_after), t.resource->p, 0, UINT64_MAX};
          break;
        }
        D3D12_TEXTURE_BARRIER &o = textures[groups[0].NumBarriers++];
        o = {sync(t.sync_before), sync(t.sync_after), access(t.access_before), access(t.access_after), {}, {}, t.resource->p,
             {t.mip_or_index, t.mips, t.first_slice, t.slices, t.first_plane, t.planes}, D3D12_TEXTURE_BARRIER_FLAGS(t.flags)};
        if (!barrier_layout(t.layout_before, o.LayoutBefore) || !barrier_layout(t.layout_after, o.LayoutAfter))
          return fail(l, "barrier", "a layout that we do not know", INVALID);
        break;
      }
      case Barrier::BUFFER: {
        const BufferBarrier &t = b->buffer;
        buffers[groups[1].NumBarriers++] = {sync(t.sync_before), sync(t.sync_after), access(t.access_before), access(t.access_after), t.resource->p, 0, UINT64_MAX};
        break;
      }
      case Barrier::GLOBAL: {
        const BufferBarrier &t = b->buffer;
        globals[groups[2].NumBarriers++] = {sync(t.sync_before), sync(t.sync_after), access(t.access_before), access(t.access_after)};
        break;
      }
      default: return fail(l, "barrier", "of a kind that is not written yet", NOT_IMPLEMENTED);
      }
    }
    count -= now;
    l->p->Barrier(3, groups);
  }
}

// --- What is not written yet. Each of these says so once.

void was_called(std::atomic_flag &said, const char *name) {
  if (!said.test_and_set()) log("%s is not written yet", name);
}
template <size_t I> void missing_list_call(CommandList *l) {
  static std::atomic_flag said;
  was_called(said, LIST_NAMES[I]);
  fail(l, LIST_NAMES[I], "is not written yet", NOT_IMPLEMENTED);
}
// Works for every kind of result but a structure, as the caller knows what it asked for.
template <size_t I> size_t missing_device_call(Device *d) {
  constexpr Missing KIND = missing_kind(DEVICE_NAMES[I]);
  static std::atomic_flag said;
  was_called(said, DEVICE_NAMES[I]);
  if (KIND == Missing::WITHOUT_RESULT) d->fail(NOT_IMPLEMENTED);
  return KIND == Missing::SIZE ? sizeof(void *) : KIND == Missing::NUMBER ? 0 : size_t(answer(NOT_IMPLEMENTED));
}
// A structure comes back in memory of the caller's, whose address is the first argument and the result.
template <size_t I> void *missing_structure(void *result) {
  static std::atomic_flag said;
  was_called(said, DEVICE_NAMES[I]);
  return result;
}
template <size_t I> void missing_queue_call(CommandQueue *) {
  static std::atomic_flag said;
  was_called(said, QUEUE_NAMES[I]);
}
template <size_t I> Result missing_call_27() {
  static std::atomic_flag said;
  was_called(said, NAMES_27[I]);
  return answer(NOT_IMPLEMENTED);
}
template <size_t I> void *missing(DeviceTable *) {
  if constexpr (missing_kind(DEVICE_NAMES[I]) == Missing::STRUCTURE) return reinterpret_cast<void *>(missing_structure<I>);
  else return reinterpret_cast<void *>(missing_device_call<I>);
}
template <size_t I> void *missing(CommandListTable *) { return reinterpret_cast<void *>(missing_list_call<I>); }
template <size_t I> void *missing(CommandQueueTable *) { return reinterpret_cast<void *>(missing_queue_call<I>); }
template <size_t I> void *missing(TableOf27 *) { return reinterpret_cast<void *>(missing_call_27<I>); }

template <class T> T fill_missing(T t) {
  void *all[sizeof t / sizeof(void *)];
  memcpy(all, &t, sizeof t);
  [&]<size_t... I>(std::index_sequence<I...>) { ((all[I] = all[I] ? all[I] : missing<I>(&t)), ...); }(std::make_index_sequence<sizeof t / sizeof(void *)>());
  memcpy(&t, all, sizeof t);
  return t;
}

DeviceTable make_device_table() {
  DeviceTable t = {};
  t.element_layout_size = size_of<ElementLayout>;
  t.create_element_layout = create_element_layout;
  t.destroy_element_layout = nothing_to_destroy;
  t.blend_state_size = size_of<BlendState>;
  t.create_blend_state = create_blend_state;
  t.destroy_blend_state = nothing_to_destroy;
  t.depth_stencil_state_size = size_of<DepthStencilState>;
  t.create_depth_stencil_state = create_depth_stencil_state;
  t.destroy_depth_stencil_state = nothing_to_destroy;
  t.rasterizer_state_size = size_of<RasterizerState>;
  t.create_rasterizer_state = create_rasterizer_state;
  t.destroy_rasterizer_state = nothing_to_destroy;
  t.shader_size = size_of<Shader>;
  t.create_vertex_shader = create_shader<Stage::VERTEX>;
  t.create_pixel_shader = create_shader<Stage::PIXEL>;
  t.create_geometry_shader = create_shader<Stage::GEOMETRY>;
  t.create_compute_shader = create_shader<Stage::COMPUTE>;
  t.shader_with_streams_size = size_of<Shader>;
  t.create_shader_with_streams = create_shader_with_streams;
  t.tessellation_shader_size = size_of<Shader>;
  t.create_hull_shader = create_shader<Stage::HULL>;
  t.create_domain_shader = create_shader<Stage::DOMAIN_>;
  t.destroy_shader = destroy_shader;
  t.command_queue_size = size_of<CommandQueue>;
  t.create_command_queue = Answered<create_command_queue>::call;
  t.destroy_command_queue = destroy_command_queue;
  t.command_pool_size = size_of<CommandPool>;
  t.create_command_pool = create_command_pool;
  t.destroy_command_pool = release;
  t.reset_command_pool = reset_command_pool;
  t.pipeline_state_size = size_of<PipelineState>;
  t.create_pipeline_state = Answered<create_pipeline_state>::call;
  t.destroy_pipeline_state = release;
  t.command_list_size = size_of<CommandList>;
  t.create_command_list = Answered<create_command_list>::call;
  t.destroy_command_list = release;
  t.descriptor_heap_size = size_of<DescriptorHeap>;
  t.create_descriptor_heap = Answered<create_descriptor_heap>::call;
  t.destroy_descriptor_heap = release;
  t.descriptor_size = descriptor_size;
  t.cpu_descriptor_start = cpu_descriptor_start;
  t.gpu_descriptor_start = gpu_descriptor_start;
  t.create_shader_resource_view = create_shader_resource_view;
  t.create_constant_buffer_view = create_constant_buffer_view;
  t.create_sampler = create_sampler;
  t.create_unordered_access_view = create_unordered_access_view;
  t.create_render_target_view = create_render_target_view;
  t.create_depth_stencil_view = create_depth_stencil_view;
  t.copy_descriptors = copy_descriptors;
  t.copy_descriptors_simple = copy_descriptors_simple;
  t.root_signature_size = size_of<RootSignature>;
  t.create_root_signature = Answered<create_root_signature>::call;
  t.destroy_root_signature = release;
  t.map_heap = Answered<map_heap>::call;
  t.unmap_heap = unmap_heap;
  t.heap_and_resource_sizes = heap_and_resource_sizes;
  t.create_heap_and_resource = Answered<create_heap_and_resource>::call;
  t.destroy_heap_and_resource = destroy_heap_and_resource;
  t.resource_address = resource_address;
  t.command_recorder_size = size_of<CommandRecorder>;
  t.create_command_recorder = create_command_recorder;
  t.destroy_command_recorder = nothing_to_destroy;
  t.set_command_pool = set_command_pool;
  t.check_format_support = check_format_support;
  t.check_multisample_quality_levels = check_multisample_quality_levels;
  t.fence_size = [](Device *, const void *) { return sizeof(void *); };
  t.create_fence = create_fence;
  t.destroy_fence = nothing_to_destroy;
  t.make_resident = make_resident;
  t.evict = evict;
  t.open_heap_and_resource = Answered<open_heap_and_resource>::call;
  t.opened_heap_and_resource_sizes = opened_heap_and_resource_sizes;
  t.resource_allocation_info = resource_allocation_info;
  t.subresource_info = subresource_info;
  t.existing_resource_allocation_info = existing_resource_allocation_info;
  t.implicit_adapter_mask = implicit_adapter_mask;
  t.query_node_map = query_node_map;
  t.query_heap_size = size_of<QueryHeap>;
  t.create_query_heap = Answered<create_query_heap>::call;
  t.destroy_query_heap = release;
  t.command_signature_size = size_of<CommandSignature>;
  t.create_command_signature = Answered<create_command_signature>::call;
  t.destroy_command_signature = release;
  return fill_missing(t);
}

CommandListTable make_command_list_table() {
  CommandListTable t = {};
  t.close = close;
  t.reset = reset;
  t.draw = draw;
  t.draw_indexed = draw_indexed;
  t.dispatch = dispatch;
  t.clear_unordered_uint = clear_unordered<&ID3D12GraphicsCommandList::ClearUnorderedAccessViewUint, uint32_t>;
  t.clear_unordered_float = clear_unordered<&ID3D12GraphicsCommandList::ClearUnorderedAccessViewFloat, float>;
  t.clear_render_target = clear_render_target;
  t.clear_depth_stencil = clear_depth_stencil;
  t.copy_texture_region = copy_texture_region;
  t.copy_resource = copy_resource;
  t.copy_buffer_region = copy_buffer_region;
  t.resolve = resolve;
  t.resolve_region = resolve_region;
  t.discard = discard;
  t.write_immediate = write_immediate;
  t.set_topology = set_topology;
  t.set_viewports = set_viewports;
  t.set_scissors = set_scissors;
  t.set_pipeline_state = set_pipeline_state;
  t.set_graphics_root_signature = set_graphics_root_signature;
  t.set_graphics_constants = set_graphics_constants;
  using List = ID3D12GraphicsCommandList;
  t.set_compute_root_signature = set_compute_root_signature;
  t.set_compute_constants = set_compute_constants;
  t.set_compute_table = set_table<&List::SetComputeRootDescriptorTable>;
  t.set_graphics_table = set_table<&List::SetGraphicsRootDescriptorTable>;
  t.set_compute_constant = set_constant<&List::SetComputeRoot32BitConstant>;
  t.set_graphics_constant = set_constant<&List::SetGraphicsRoot32BitConstant>;
  t.set_compute_constant_buffer = set_root_view<&List::SetComputeRootConstantBufferView>;
  t.set_graphics_constant_buffer = set_root_view<&List::SetGraphicsRootConstantBufferView>;
  t.set_compute_shader_resource = set_root_view<&List::SetComputeRootShaderResourceView>;
  t.set_graphics_shader_resource = set_root_view<&List::SetGraphicsRootShaderResourceView>;
  t.set_compute_unordered_access = set_root_view<&List::SetComputeRootUnorderedAccessView>;
  t.set_graphics_unordered_access = set_root_view<&List::SetGraphicsRootUnorderedAccessView>;
  t.set_vertex_buffers = set_vertex_buffers;
  t.set_render_targets = set_render_targets;
  t.barrier = barrier;
  t.set_index_buffer = set_index_buffer;
  t.set_stream_targets = set_stream_targets;
  t.set_descriptor_heaps = set_descriptor_heaps;
  t.set_blend_factor = set_blend_factor;
  t.set_stencil_ref = set_stencil_ref;
  t.set_two_stencil_refs = set_two_stencil_refs;
  t.set_depth_bounds = set_depth_bounds;
  t.set_shading_rate = set_shading_rate;
  t.execute_bundle = execute_bundle;
  t.execute_indirect = execute_indirect;
  t.begin_query = begin_query;
  t.end_query = end_query;
  t.resolve_query_data = resolve_query_data;
  t.set_predication = set_predication;
  t.clear_root_arguments = clear_root_arguments;
  t.set_marker = reinterpret_cast<void *>(set_marker);
  return fill_missing(t);
}

} // namespace

const DeviceTable device_table = make_device_table();
const CommandListTable command_list_table = make_command_list_table();
const CommandQueueTable command_queue_table = fill_missing(CommandQueueTable{execute, {}});
const TableOf27 table_27 = fill_missing(TableOf27{[]() -> Result { return OK; }, {}});

size_t device_size() { return sizeof(Device); }
Result create_device(ID3D12Device *api, const CreateDevice &c) {
  *c.device = {nullptr, c, nullptr};
  return say("device", api->QueryInterface(IID_ID3D12Device12, address(&c.device->p)));
}
void set_list_table(Device *d, void *runtime_table) { d->list_table = runtime_table; }
void destroy_device(Device *d) {
  if (d->p) d->p->Release();
}
