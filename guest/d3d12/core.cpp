#include "core.h"

#include <stdio.h>

#include <new>

#include "parts.h"

using namespace ddi;

// What is in the memory of the runtime's handles. One object of vkd3d-proton's each, so a call costs one
// load more than calling vkd3d-proton.
struct ddi::Device {
  ID3D12Device10 *p;
  const Callbacks *callbacks;
  void *runtime;
};
struct ddi::PipelineState {
  ID3D12PipelineState *p;
};
struct ddi::Resource {
  ID3D12Resource *p;
  uint32_t dimension;
  bool multisampled;
};
struct ddi::Heap {
  ID3D12Resource *whole; // the resource that it was made with
};
struct ddi::DescriptorHeap {
  ID3D12DescriptorHeap *p;
};
struct ddi::CommandQueue {
  ID3D12CommandQueue *p;
};
struct ddi::CommandPool {
  ID3D12CommandAllocator *p; // null until a recorder uses it: only that says for which queues
};
struct ddi::CommandRecorder {
  D3D12_COMMAND_LIST_TYPE type;
  CommandPool *pool;
};
struct ddi::CommandList {
  ID3D12GraphicsCommandList7 *p;
  Device *device;
  void *runtime;
  Result failed; // the first thing that did, since the last reset
};

ID3D12CommandQueue *queue_of(CommandQueue *q) { return q->p; }

namespace {

template <class... A> void log(const char *format, A... a) {
  if (!host.log) return;
  char line[256];
  snprintf(line, sizeof line, format, a...);
  host.log(line);
}

Result say(const char *what, Result r) {
  if (r < 0) log("%s: error %08x", what, unsigned(r));
  return r;
}
Result refuse(const char *what, const char *why, Result r) { return log("%s: %s: error %08x", what, why, unsigned(r)), r; }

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
  case FROM_PIXEL_RESOURCE: return out = D3D12_BARRIER_LAYOUT_SHADER_RESOURCE, true;
  }
  out = D3D12_BARRIER_LAYOUT(layout);
  return layout <= D3D12_BARRIER_LAYOUT_VIDEO_QUEUE_COMMON || layout == uint32_t(D3D12_BARRIER_LAYOUT_UNDEFINED);
}

Result create_heap_and_resource(Device *d, const CreateHeap *h, Heap *heap, void *, const CreateResource *c, const ClearValue *clear,
                                void *session, Resource *r) {
  if (h) heap->whole = nullptr;
  if (c) r->p = nullptr;
  if (!h || !c) return refuse("memory", "a heap or a resource alone is not written yet", NOT_IMPLEMENTED);
  if (session || c->row_major) return refuse("resource", "protected, or with an arrangement of its own", NOT_IMPLEMENTED);
  if (c->flags & ~(RENDER_TARGET | DEPTH_STENCIL | READ_BY_SHADERS | UNORDERED)) return refuse("resource", "flags that we do not know", NOT_IMPLEMENTED);
  if (h->pool > POOL_1 || h->cpu_page > WRITE_BACK) return refuse("heap", "a kind of memory that we do not know", INVALID);
  if (c->cast_count && !c->cast_formats) return refuse("resource", "formats are missing", INVALID);
  constexpr D3D12_CPU_PAGE_PROPERTY PAGES[] = {D3D12_CPU_PAGE_PROPERTY_NOT_AVAILABLE, D3D12_CPU_PAGE_PROPERTY_WRITE_COMBINE,
                                               D3D12_CPU_PAGE_PROPERTY_WRITE_BACK};
  D3D12_HEAP_PROPERTIES memory = {D3D12_HEAP_TYPE_CUSTOM, PAGES[h->cpu_page], h->pool == POOL_0 ? D3D12_MEMORY_POOL_L0 : D3D12_MEMORY_POOL_L1,
                                  h->creation_node, h->visible_nodes};
  bool buffer = c->type == D3D12_RESOURCE_DIMENSION_BUFFER;
  D3D12_RESOURCE_DESC1 desc = {};
  desc.Dimension = D3D12_RESOURCE_DIMENSION(c->type);
  desc.Width = c->width;
  desc.Height = c->height;
  desc.DepthOrArraySize = c->depth_or_slices;
  desc.MipLevels = c->mips;
  desc.Format = DXGI_FORMAT(c->format);
  desc.SampleDesc = {c->samples, c->sample_quality};
  desc.Layout = buffer ? D3D12_TEXTURE_LAYOUT_ROW_MAJOR : D3D12_TEXTURE_LAYOUT_UNKNOWN;
  desc.Flags = D3D12_RESOURCE_FLAGS((c->flags & RENDER_TARGET ? D3D12_RESOURCE_FLAG_ALLOW_RENDER_TARGET : 0) |
                                    (c->flags & DEPTH_STENCIL ? D3D12_RESOURCE_FLAG_ALLOW_DEPTH_STENCIL : 0) |
                                    (c->flags & UNORDERED ? D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS : 0) |
                                    ((c->flags & (DEPTH_STENCIL | READ_BY_SHADERS)) == DEPTH_STENCIL ? D3D12_RESOURCE_FLAG_DENY_SHADER_RESOURCE : 0));
  // A buffer has no layout, but the interface gives it one from the state that the program named.
  D3D12_BARRIER_LAYOUT layout = D3D12_BARRIER_LAYOUT_UNDEFINED;
  if (!buffer && !barrier_layout(c->barrier_layout, layout)) return refuse("resource", "a layout that we do not know", INVALID);
  static_assert(sizeof(ClearValue) == sizeof(D3D12_CLEAR_VALUE) && sizeof(DXGI_FORMAT) == sizeof(uint32_t));
  Result result = d->p->CreateCommittedResource3(&memory, D3D12_HEAP_FLAG_NONE, &desc, layout, buffer ? nullptr : reinterpret_cast<const D3D12_CLEAR_VALUE *>(clear),
                                                 nullptr, c->cast_count, reinterpret_cast<const DXGI_FORMAT *>(c->cast_formats), IID_ID3D12Resource, address(&r->p));
  if (result < 0) return say("resource", result);
  r->dimension = c->type;
  r->multisampled = c->samples > 1;
  heap->whole = r->p;
  return OK;
}
HeapAndResourceSizes heap_and_resource_sizes(Device *, const CreateHeap *, const CreateResource *, void *) { return {sizeof(Heap), sizeof(Resource)}; }
void destroy_heap_and_resource(Device *, Heap *, Resource *r) {
  if (r && r->p) r->p->Release();
}
Result map_heap(Device *, Heap *h, void **out) { return h->whole ? say("map", h->whole->Map(0, nullptr, out)) : INVALID; }
void unmap_heap(Device *, Heap *h) {
  if (h->whole) h->whole->Unmap(0, nullptr);
}
uint64_t resource_address(Device *, Resource *r) { return r->p->GetGPUVirtualAddress(); }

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
void create_render_target_view(Device *d, const CreateRenderTargetView *c, size_t descriptor) {
  D3D12_RENDER_TARGET_VIEW_DESC v = {};
  v.Format = DXGI_FORMAT(c->format);
  if (c->type != D3D12_RESOURCE_DIMENSION_TEXTURE2D) return void(refuse("render target", "only two dimensions are written", NOT_IMPLEMENTED));
  if (c->resource && c->resource->multisampled) {
    v.ViewDimension = D3D12_RTV_DIMENSION_TEXTURE2DMSARRAY;
    v.Texture2DMSArray = {c->first_slice, c->slices};
  } else {
    v.ViewDimension = D3D12_RTV_DIMENSION_TEXTURE2DARRAY;
    v.Texture2DArray = {c->mip, c->first_slice, c->slices, c->plane};
  }
  d->p->CreateRenderTargetView(c->resource ? c->resource->p : nullptr, &v, {descriptor});
}

// --- Queues, pools and lists

D3D12_COMMAND_LIST_TYPE list_type(uint32_t queue_flags) {
  return queue_flags & QUEUE_3D ? D3D12_COMMAND_LIST_TYPE_DIRECT : queue_flags & QUEUE_COMPUTE ? D3D12_COMMAND_LIST_TYPE_COMPUTE : D3D12_COMMAND_LIST_TYPE_COPY;
}

Result create_command_queue(Device *d, const CreateCommandQueue *c, CommandQueue *q, void *) {
  q->p = nullptr;
  D3D12_COMMAND_QUEUE_DESC desc = {};
  desc.Type = list_type(c->queue_flags);
  return say("queue", d->p->CreateCommandQueue(&desc, IID_ID3D12CommandQueue, address(&q->p)));
}
void execute(CommandQueue *q, uint32_t count, CommandList *const *lists) {
  constexpr uint32_t AT_ONCE = 32;
  ID3D12CommandList *all[AT_ONCE];
  for (uint32_t done = 0; done < count;) {
    uint32_t n = 0;
    while (n < AT_ONCE && done < count) all[n++] = lists[done++]->p;
    q->p->ExecuteCommandLists(n, all);
  }
}

Result create_command_pool(Device *, const CreateCommandPool *, CommandPool *p) { return p->p = nullptr, OK; }
void reset_command_pool(Device *d, CommandPool *p) {
  Result r = p->p ? say("command pool", p->p->Reset()) : OK;
  if (r < 0) d->callbacks->set_error(d->runtime, r);
}
Result create_command_recorder(Device *, const CreateCommandRecorder *c, CommandRecorder *r) {
  *r = {list_type(c->queue_flags), nullptr};
  return OK;
}
void set_command_pool(Device *d, CommandRecorder *r, CommandPool *p) {
  r->pool = p;
  if (!p || p->p) return;
  Result result = say("command pool", d->p->CreateCommandAllocator(r->type, IID_ID3D12CommandAllocator, address(&p->p)));
  if (result < 0) d->callbacks->set_error(d->runtime, result);
}

Result create_command_list(Device *d, const CreateCommandList *c, CommandList *l, void *runtime) {
  *l = {nullptr, d, runtime, OK};
  return say("command list", d->p->CreateCommandList1(0, list_type(c->queue_flags), D3D12_COMMAND_LIST_FLAG_NONE, IID_ID3D12GraphicsCommandList7, address(&l->p)));
}
// A list goes on after a mistake, and the runtime hears of the first.
void fail(CommandList *l, const char *what, const char *why, Result r) {
  refuse(what, why, r);
  if (l->failed < 0) return;
  l->failed = r;
  l->device->callbacks->set_command_list_error(l->runtime, r);
}
void reset(CommandList *l, const ResetCommandList *c) {
  l->failed = OK;
  CommandPool *pool = c->recorder ? c->recorder->pool : nullptr;
  Result r = pool && pool->p ? l->p->Reset(pool->p, nullptr) : INVALID;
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
void clear_render_target(CommandList *l, size_t descriptor, const float *color, uint32_t count, const Rect *rects) {
  l->p->ClearRenderTargetView({descriptor}, color, count, reinterpret_cast<const D3D12_RECT *>(rects));
}

D3D12_TEXTURE_COPY_LOCATION place(const Placement *p, const Arrangement *a) {
  D3D12_TEXTURE_COPY_LOCATION l = {};
  l.pResource = p->resource->p;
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
void copy_texture_region(CommandList *l, const Placement *to, const Arrangement *to_as, uint32_t x, uint32_t y, uint32_t z, const Placement *from,
                         const Arrangement *from_as, const Box *box) {
  D3D12_TEXTURE_COPY_LOCATION t = place(to, to_as), f = place(from, from_as);
  static_assert(sizeof(Box) == sizeof(D3D12_BOX));
  l->p->CopyTextureRegion(&t, x, y, z, &f, reinterpret_cast<const D3D12_BOX *>(box));
}

void set_topology(CommandList *l, uint32_t t) { l->p->IASetPrimitiveTopology(D3D12_PRIMITIVE_TOPOLOGY(t)); }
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
void set_vertex_buffers(CommandList *l, uint32_t first, uint32_t count, const VertexBufferView *v) {
  static_assert(sizeof(VertexBufferView) == sizeof(D3D12_VERTEX_BUFFER_VIEW));
  l->p->IASetVertexBuffers(first, count, reinterpret_cast<const D3D12_VERTEX_BUFFER_VIEW *>(v));
}
void set_render_targets(CommandList *l, uint32_t count, const size_t *descriptors, uint32_t in_a_row, const size_t *depth_stencil) {
  static_assert(sizeof(size_t) == sizeof(D3D12_CPU_DESCRIPTOR_HANDLE));
  l->p->OMSetRenderTargets(count, reinterpret_cast<const D3D12_CPU_DESCRIPTOR_HANDLE *>(descriptors), BOOL(in_a_row),
                           reinterpret_cast<const D3D12_CPU_DESCRIPTOR_HANDLE *>(depth_stencil));
}

void barrier(CommandList *l, uint32_t count, const Barrier *b) {
  constexpr uint32_t AT_ONCE = 16;
  D3D12_TEXTURE_BARRIER textures[AT_ONCE];
  uint32_t n = 0;
  auto flush = [&] {
    if (!n) return;
    D3D12_BARRIER_GROUP group = {};
    group.Type = D3D12_BARRIER_TYPE_TEXTURE;
    group.NumBarriers = n;
    group.pTextureBarriers = textures;
    l->p->Barrier(1, &group);
    n = 0;
  };
  for (uint32_t i = 0; i < count; i++) {
    if (b[i].type != Barrier::TEXTURE) return fail(l, "barrier", "only those of images are written", NOT_IMPLEMENTED);
    const TextureBarrier &t = b[i].texture;
    D3D12_TEXTURE_BARRIER &o = textures[n];
    if (!barrier_layout(t.layout_before, o.LayoutBefore) || !barrier_layout(t.layout_after, o.LayoutAfter))
      return fail(l, "barrier", "a layout that we do not know", INVALID);
    o.SyncBefore = D3D12_BARRIER_SYNC(t.sync_before);
    o.SyncAfter = D3D12_BARRIER_SYNC(t.sync_after);
    o.AccessBefore = D3D12_BARRIER_ACCESS(t.access_before);
    o.AccessAfter = D3D12_BARRIER_ACCESS(t.access_after);
    o.pResource = t.resource->p;
    o.Subresources = {t.mip_or_index, t.mips, t.first_slice, t.slices, t.first_plane, t.planes};
    o.Flags = D3D12_TEXTURE_BARRIER_FLAGS(t.flags);
    if (++n == AT_ONCE) flush();
  }
  flush();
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
  t.create_command_queue = create_command_queue;
  t.destroy_command_queue = release;
  t.command_pool_size = size_of<CommandPool>;
  t.create_command_pool = create_command_pool;
  t.destroy_command_pool = release;
  t.reset_command_pool = reset_command_pool;
  t.pipeline_state_size = size_of<PipelineState>;
  t.create_pipeline_state = create_pipeline_state;
  t.destroy_pipeline_state = release;
  t.command_list_size = size_of<CommandList>;
  t.create_command_list = create_command_list;
  t.destroy_command_list = release;
  t.descriptor_heap_size = size_of<DescriptorHeap>;
  t.create_descriptor_heap = create_descriptor_heap;
  t.destroy_descriptor_heap = release;
  t.descriptor_size = descriptor_size;
  t.cpu_descriptor_start = cpu_descriptor_start;
  t.gpu_descriptor_start = gpu_descriptor_start;
  t.create_render_target_view = create_render_target_view;
  t.root_signature_size = size_of<RootSignature>;
  t.create_root_signature = create_root_signature;
  t.destroy_root_signature = release;
  t.map_heap = map_heap;
  t.unmap_heap = unmap_heap;
  t.heap_and_resource_sizes = heap_and_resource_sizes;
  t.create_heap_and_resource = create_heap_and_resource;
  t.destroy_heap_and_resource = destroy_heap_and_resource;
  t.resource_address = resource_address;
  t.command_recorder_size = size_of<CommandRecorder>;
  t.create_command_recorder = create_command_recorder;
  t.destroy_command_recorder = nothing_to_destroy;
  t.set_command_pool = set_command_pool;
  return t;
}

CommandListTable make_command_list_table() {
  CommandListTable t = {};
  t.close = close;
  t.reset = reset;
  t.draw = draw;
  t.clear_render_target = clear_render_target;
  t.copy_texture_region = copy_texture_region;
  t.set_topology = set_topology;
  t.set_viewports = set_viewports;
  t.set_scissors = set_scissors;
  t.set_pipeline_state = set_pipeline_state;
  t.set_graphics_root_signature = set_graphics_root_signature;
  t.set_graphics_constants = set_graphics_constants;
  t.set_vertex_buffers = set_vertex_buffers;
  t.set_render_targets = set_render_targets;
  t.barrier = barrier;
  return t;
}

} // namespace

const DeviceTable device_table = make_device_table();
const CommandListTable command_list_table = make_command_list_table();
const CommandQueueTable command_queue_table = {execute, {}};

size_t device_size() { return sizeof(Device); }
Result create_device(Device *d, const Callbacks *callbacks, void *runtime_device) {
  *d = {nullptr, callbacks, runtime_device};
  ID3D12Device *plain = nullptr;
  Result r = host.create(&plain);
  if (r >= 0) {
    r = plain->QueryInterface(IID_ID3D12Device10, address(&d->p));
    plain->Release();
  }
  return say("device", r);
}
void destroy_device(Device *d) {
  if (d->p) d->p->Release();
}
