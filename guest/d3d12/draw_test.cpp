// Draws on this system twice: through vkd3d-proton's Direct3D, and through the tables of the driver, as
// the runtime would. Both must give the same pictures. Then pipelines that must not come to be.
// "draw_test bench" measures what the way through the tables costs, and
// "draw_test damage [COUNT [SEED [code]]]" makes COUNT pipelines out of damaged parts.
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <functional>
#include <mutex>
#include <thread>

#include "container_reader.h"
#include "core.h"
#include "create.h"
#include "lose.h"
#include "runtime.h"
#include "surface.h"
#include "scenes.h"

System host;

#define DO(x) did(#x, x)
static void did(const char *what, ddi::Result r) {
  if (r < 0) printf("FAILED: %s: %08x\n", what, unsigned(r)), exit(1);
}

constexpr uint32_t SIZE = 64, PITCH = 256, FORMAT = DXGI_FORMAT_R8G8B8A8_UNORM;
constexpr float BLUE[] = {0, 0, 1, 1};
struct Vertex {
  float place[2];
  float color[4];
};
constexpr Vertex VERTICES[] = {{{-0.25f, 0.9f}, {1, 0, 0, 0.5f}}, {{0.9f, -0.75f}, {0, 1, 0, 1}}, {{-0.9f, -0.5f}, {0.5f, 0, 1, 0.75f}}};
struct Constants {
  float tint[4] = {1, 0.75f, 0.5f, 0.75f};
  uint32_t steps = 3;
};
struct Scene {
  const char *name;
  bool geometry, tessellation, lines;
};
constexpr Scene SCENES[] = {{"triangle", false, false, false}, {"geometry shader", true, false, false}, {"tessellation", false, true, false},
                            {"all stages, lines", true, true, true}};
using Picture = std::vector<uint32_t>;

static bool may_be_lost;
static HRESULT device_here(ID3D12Device **out) {
  static void *library = dlopen("libvulkan.so.1", RTLD_NOW);
  if (!library) puts(dlerror()), exit(1);
  lose::real = reinterpret_cast<PFN_vkGetInstanceProcAddr>(dlsym(library, "vkGetInstanceProcAddr"));
  return new_device(may_be_lost ? lose::of_instance : lose::real, out);
}
static void wait(ID3D12Device *d, ID3D12CommandQueue *q) {
  ID3D12Fence *f;
  DO(d->CreateFence(0, D3D12_FENCE_FLAG_NONE, IID_ID3D12Fence, reinterpret_cast<void **>(&f)));
  DO(q->Signal(f, 1));
  DO(f->SetEventOnCompletion(1, nullptr)); // without an event it waits
  f->Release();
}
static Picture rows(const void *from) {
  Picture p(SIZE * SIZE);
  for (uint32_t y = 0; y < SIZE; y++) memcpy(&p[y * SIZE], static_cast<const char *>(from) + y * PITCH, SIZE * 4);
  return p;
}

// --- Through the API

// `more` may record after the draw.
static Picture with_api(const Scene &s, auto more) {
  ID3D12Device *d;
  DO(device_here(&d));
  std::vector<IUnknown *> all = {d};
  auto got = [&](auto *&p) { return reinterpret_cast<void **>(&p); };
  auto keep = [&](IUnknown *u) { all.push_back(u); };
  D3D12_HEAP_PROPERTIES memory = {D3D12_HEAP_TYPE_DEFAULT, {}, {}, 0, 0};
  D3D12_RESOURCE_DESC rd = {D3D12_RESOURCE_DIMENSION_TEXTURE2D, 0, SIZE, SIZE, 1, 1, DXGI_FORMAT(FORMAT), {1, 0}, {}, D3D12_RESOURCE_FLAG_ALLOW_RENDER_TARGET};
  ID3D12Resource *target, *vertices, *back;
  DO(d->CreateCommittedResource(&memory, D3D12_HEAP_FLAG_NONE, &rd, D3D12_RESOURCE_STATE_RENDER_TARGET, nullptr, IID_ID3D12Resource, got(target))), keep(target);
  rd = {D3D12_RESOURCE_DIMENSION_BUFFER, 0, 65536, 1, 1, 1, DXGI_FORMAT_UNKNOWN, {1, 0}, D3D12_TEXTURE_LAYOUT_ROW_MAJOR, D3D12_RESOURCE_FLAG_NONE};
  memory.Type = D3D12_HEAP_TYPE_UPLOAD;
  DO(d->CreateCommittedResource(&memory, D3D12_HEAP_FLAG_NONE, &rd, D3D12_RESOURCE_STATE_GENERIC_READ, nullptr, IID_ID3D12Resource, got(vertices))), keep(vertices);
  memory.Type = D3D12_HEAP_TYPE_READBACK;
  DO(d->CreateCommittedResource(&memory, D3D12_HEAP_FLAG_NONE, &rd, D3D12_RESOURCE_STATE_COPY_DEST, nullptr, IID_ID3D12Resource, got(back))), keep(back);
  void *data;
  DO(vertices->Map(0, nullptr, &data)), memcpy(data, VERTICES, sizeof VERTICES), vertices->Unmap(0, nullptr);
  D3D12_DESCRIPTOR_HEAP_DESC hd = {D3D12_DESCRIPTOR_HEAP_TYPE_RTV, 1, D3D12_DESCRIPTOR_HEAP_FLAG_NONE, 0};
  ID3D12DescriptorHeap *heap;
  DO(d->CreateDescriptorHeap(&hd, IID_ID3D12DescriptorHeap, got(heap))), keep(heap);
  D3D12_CPU_DESCRIPTOR_HANDLE view;
  heap->GetCPUDescriptorHandleForHeapStart(&view);
  d->CreateRenderTargetView(target, nullptr, view);

  D3D12_ROOT_PARAMETER constants = {};
  constants.ParameterType = D3D12_ROOT_PARAMETER_TYPE_32BIT_CONSTANTS;
  constants.Constants.Num32BitValues = sizeof(Constants) / 4;
  D3D12_ROOT_SIGNATURE_DESC root = {1, &constants, 0, nullptr, D3D12_ROOT_SIGNATURE_FLAG_ALLOW_INPUT_ASSEMBLER_INPUT_LAYOUT};
  ID3DBlob *blob;
  DO(vkd3d_serialize_root_signature(&root, D3D_ROOT_SIGNATURE_VERSION_1, &blob, nullptr)), keep(blob);
  ID3D12RootSignature *signature;
  DO(d->CreateRootSignature(0, blob->GetBufferPointer(), blob->GetBufferSize(), IID_ID3D12RootSignature, got(signature))), keep(signature);
  D3D12_INPUT_ELEMENT_DESC elements[] = {{"POSITION", 0, DXGI_FORMAT_R32G32_FLOAT, 0, 0, {}, 0}, {"COLOR", 3, DXGI_FORMAT_R32G32B32A32_FLOAT, 0, 8, {}, 0}};
  D3D12_GRAPHICS_PIPELINE_STATE_DESC p = {};
  p.pRootSignature = signature;
  p.VS = {vertex_shader, sizeof vertex_shader};
  p.PS = {pixel_shader, sizeof pixel_shader};
  if (s.geometry) p.GS = {geometry_shader, sizeof geometry_shader};
  if (s.tessellation) p.HS = {hull_shader, sizeof hull_shader}, p.DS = {domains_shader, sizeof domains_shader};
  p.BlendState.RenderTarget[0] = {TRUE, FALSE, D3D12_BLEND_SRC_ALPHA, D3D12_BLEND_INV_SRC_ALPHA, D3D12_BLEND_OP_ADD, D3D12_BLEND_ONE, D3D12_BLEND_ZERO, D3D12_BLEND_OP_ADD, D3D12_LOGIC_OP_NOOP, 15};
  p.SampleMask = ~0u;
  p.RasterizerState.FillMode = s.lines ? D3D12_FILL_MODE_WIREFRAME : D3D12_FILL_MODE_SOLID;
  p.RasterizerState.CullMode = D3D12_CULL_MODE_NONE;
  p.InputLayout = {elements, 2};
  p.PrimitiveTopologyType = s.tessellation ? D3D12_PRIMITIVE_TOPOLOGY_TYPE_PATCH : D3D12_PRIMITIVE_TOPOLOGY_TYPE_TRIANGLE;
  p.NumRenderTargets = 1;
  p.RTVFormats[0] = DXGI_FORMAT(FORMAT);
  p.SampleDesc.Count = 1;
  ID3D12PipelineState *pipeline;
  DO(d->CreateGraphicsPipelineState(&p, IID_ID3D12PipelineState, got(pipeline))), keep(pipeline);

  D3D12_COMMAND_QUEUE_DESC qd = {};
  ID3D12CommandQueue *q;
  DO(d->CreateCommandQueue(&qd, IID_ID3D12CommandQueue, got(q))), keep(q);
  ID3D12CommandAllocator *a;
  DO(d->CreateCommandAllocator(D3D12_COMMAND_LIST_TYPE_DIRECT, IID_ID3D12CommandAllocator, got(a))), keep(a);
  ID3D12GraphicsCommandList *l;
  DO(d->CreateCommandList(0, D3D12_COMMAND_LIST_TYPE_DIRECT, a, pipeline, IID_ID3D12GraphicsCommandList, got(l))), keep(l);
  D3D12_VIEWPORT viewport = {0, 0, SIZE, SIZE, 0, 1};
  D3D12_RECT all_of_it = {0, 0, SIZE, SIZE};
  D3D12_VERTEX_BUFFER_VIEW buffer = {vertices->GetGPUVirtualAddress(), sizeof VERTICES, sizeof(Vertex)};
  Constants k;
  l->SetGraphicsRootSignature(signature);
  l->OMSetRenderTargets(1, &view, FALSE, nullptr);
  l->ClearRenderTargetView(view, BLUE, 0, nullptr);
  l->RSSetViewports(1, &viewport);
  l->RSSetScissorRects(1, &all_of_it);
  l->IASetPrimitiveTopology(s.tessellation ? D3D_PRIMITIVE_TOPOLOGY_3_CONTROL_POINT_PATCHLIST : D3D_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
  l->IASetVertexBuffers(0, 1, &buffer);
  l->SetGraphicsRoot32BitConstants(0, sizeof k / 4, &k, 0);
  l->DrawInstanced(3, 1, 0, 0);
  more(l, buffer);
  D3D12_RESOURCE_BARRIER b = {};
  b.Transition = {target, 0, D3D12_RESOURCE_STATE_RENDER_TARGET, D3D12_RESOURCE_STATE_COPY_SOURCE};
  l->ResourceBarrier(1, &b);
  D3D12_TEXTURE_COPY_LOCATION from = {}, to = {};
  from.pResource = target;
  to.pResource = back;
  to.Type = D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT;
  to.PlacedFootprint.Footprint = {DXGI_FORMAT(FORMAT), SIZE, SIZE, 1, PITCH};
  l->CopyTextureRegion(&to, 0, 0, 0, &from, nullptr);
  DO(l->Close());
  ID3D12CommandList *lists[] = {l};
  q->ExecuteCommandLists(1, lists);
  wait(d, q);
  DO(back->Map(0, nullptr, &data));
  Picture picture = rows(data);
  while (!all.empty()) all.back()->Release(), all.pop_back();
  return picture;
}

// --- Through the tables of the driver

struct Driver {
  ddi::AdapterTable a;
  ddi::Adapter *adapter;
  ddi::DeviceTable t;
  ddi::CommandListTable c;
  ddi::CommandListTable second;
  ddi::CommandQueueTable u;
  static inline void (*on_error)(ddi::Result);
  ddi::DeviceSize size;
  ddi::CreateDevice with;
  static inline void *table_of_list; // what the driver said of the last one
  ddi::Device *d;
  std::vector<std::function<void()>> all;

  static inline void (*on_deallocate)(void *resource);
  Driver(const ddi::KernelCallbacks *kernel = nullptr, decltype(ddi::Callbacks::create_context_virtual) context = nullptr) {
    host.create = [](ID3D12Device **out) -> ddi::Result { return device_here(out); };
    host.log = [](const char *line) { puts(line); };
    static ddi::Callbacks callbacks = {[](void *, ddi::Result r) { if (on_error) return on_error(r); printf("FAILED: the driver reports %08x\n", unsigned(r)), exit(1); },
                                             [](void *, ddi::Result r) { printf("FAILED: the list reports %08x\n", unsigned(r)), exit(1); },
                                             [](void *, void *table) { table_of_list = table; }, nullptr, nullptr, {}, nullptr, {}};
    callbacks.create_context_virtual = context;
    callbacks.deallocate = [](void *, const ddi::Deallocate12 *d) { return on_deallocate(d->resource), ddi::OK; };
    ddi::OpenAdapter o = {nullptr, nullptr, nullptr, &a};
    DO(open_adapter(&o));
    adapter = o.adapter;
    uint32_t count = 0;
    uint64_t version = 0;
    DO(a.supported_versions(adapter, &count, nullptr));
    DO(a.supported_versions(adapter, &count, &version));
    size = {uint32_t(version >> 32), uint32_t(version)};
    d = memory<ddi::Device>(a.device_size(adapter, &size));
    with = {nullptr, size.interface_, size.version, kernel, d, &callbacks, 0};
    DO(a.create_device(adapter, &with));
    DO(a.fill_table(adapter, ddi::DEVICE_TABLE, &t, sizeof t, 0, nullptr));
    DO(a.fill_table(adapter, ddi::COMMAND_LIST_TABLE, &c, sizeof c, 0, &c));
    DO(a.fill_table(adapter, ddi::COMMAND_LIST_TABLE, &second, sizeof second, 1, &second));
    DO(a.fill_table(adapter, ddi::COMMAND_QUEUE_TABLE, &u, sizeof u, 0, nullptr));
  }
  ~Driver() {
    while (!all.empty()) all.back()(), all.pop_back();
    a.destroy_device(d), free(d);
    a.close(adapter);
  }
  // Not zero, as the runtime's is not either.
  template <class T> static T *memory(size_t size) { return static_cast<T *>(memset(malloc(size), 0xcc, size)); }
  void destroy(auto *t, auto f) { all.push_back([=, this] { f(d, t), free(t); }); }
  // What the interface makes with a size, a creation with or without a result, and a destruction.
  template <class T, class Desc, class R, class... More>
  T *make(const Desc &desc, size_t (*size)(ddi::Device *, const Desc *), R (*create)(ddi::Device *, const Desc *, T *, More...), void (*end)(ddi::Device *, T *)) {
    T *t = memory<T>(size(d, &desc));
    if constexpr (std::is_void_v<R>) create(d, &desc, t);
    else if constexpr (sizeof...(More)) DO(create(d, &desc, t, nullptr));
    else DO(create(d, &desc, t));
    return destroy(t, end), t;
  }
  ddi::Shader *shader(const Apart &a, ddi::RootSignature *root, void (*create)(ddi::Device *, const ddi::CreateShader *, ddi::Shader *)) {
    return make(a.arguments(root), t.shader_size, create, t.destroy_shader);
  }
  struct Memory {
    ddi::Heap *heap;
    ddi::Resource *resource;
  };
  Memory resource(const ddi::CreateResource &r, uint32_t cpu_page, const ddi::ClearValue *clear = nullptr) {
    ddi::AllocationInfo i;
    uint32_t alignment = r.samples > 1 ? 4 << 20 : 65536; // observed
    t.resource_allocation_info(d, &r, 1, alignment, 1, &i);
    if (!i.size || i.size > 4 << 20 || i.alignment > alignment) printf("FAILED: a resource of %llu bytes\n", static_cast<unsigned long long>(i.size)), exit(1);
    ddi::CreateHeap h = {i.size, alignment, ddi::POOL_0, cpu_page, 0x26, 1, 1};
    auto size = t.heap_and_resource_sizes(d, &h, &r, nullptr);
    Memory m = {memory<ddi::Heap>(size.heap), memory<ddi::Resource>(size.resource)};
    DO(t.create_heap_and_resource(d, &h, m.heap, nullptr, &r, clear, nullptr, m.resource));
    all.push_back([=, this] { t.destroy_heap_and_resource(d, m.heap, m.resource), free(m.heap), free(m.resource); });
    return m;
  }

  // In a heap that is there, at a multiple of `alignment`.
  ddi::Resource *placed(const ddi::CreateResource &r, uint32_t alignment) {
    ddi::AllocationInfo i;
    t.resource_allocation_info(d, &r, 1, alignment, 1, &i);
    if (!i.size || i.size > 65536 || i.alignment > alignment) printf("FAILED: a placed resource of %llu bytes\n", static_cast<unsigned long long>(i.size)), exit(1);
    auto *m = memory<ddi::Resource>(t.heap_and_resource_sizes(d, nullptr, &r, nullptr).resource);
    DO(t.create_heap_and_resource(d, nullptr, nullptr, nullptr, &r, nullptr, nullptr, m));
    all.push_back([=, this] { t.destroy_heap_and_resource(d, nullptr, m), free(m); });
    return m;
  }

  ddi::RootSignature *root() {
    ddi::RootParameter p = {};
    p.type = ddi::RootParameter::CONSTANTS;
    p.constants = {0, 0, sizeof(Constants) / 4};
    ddi::RootSignatureDesc desc = {1, &p, 0, nullptr, 1};
    return make(ddi::CreateRootSignature{ddi::ROOT_SIGNATURE_1_2, &desc, 1}, t.root_signature_size, t.create_root_signature, t.destroy_root_signature);
  }
  // All but the shaders.
  ddi::CreatePipelineState parts(ddi::RootSignature *root, bool patches, bool lines) {
    ddi::Blend blend = {};
    for (auto &b : blend.targets) b = {1, 0, 5, 6, 1, 2, 1, 1, 4, 15};
    ddi::Rasterizer raster = {lines ? 2u : 3u, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, {}};
    ddi::DepthStencil depth = {};
    ddi::InputElement elements[] = {{0, 0, DXGI_FORMAT_R32G32_FLOAT, 0, 0, 0}, {0, 8, DXGI_FORMAT_R32G32B32A32_FLOAT, 0, 0, 1}};
    ddi::CreatePipelineState p = {};
    p.root = root;
    p.blend = make(blend, t.blend_state_size, t.create_blend_state, t.destroy_blend_state);
    p.sample_mask = ~0u;
    p.rasterizer = make(raster, t.rasterizer_state_size, t.create_rasterizer_state, t.destroy_rasterizer_state);
    p.depth_stencil = make(depth, t.depth_stencil_state_size, t.create_depth_stencil_state, t.destroy_depth_stencil_state);
    p.layout = make(ddi::CreateElementLayout{elements, 2}, t.element_layout_size, t.create_element_layout, t.destroy_element_layout);
    p.topology = patches ? D3D12_PRIMITIVE_TOPOLOGY_TYPE_PATCH : D3D12_PRIMITIVE_TOPOLOGY_TYPE_TRIANGLE;
    p.target_count = 1;
    p.target_formats[0] = FORMAT;
    p.samples = 1;
    p.node_mask = 1;
    return p;
  }

  Picture draw(const Scene &s, auto more) {
    ddi::CreateResource image = {};
    image.type = D3D12_RESOURCE_DIMENSION_TEXTURE2D;
    image.width = image.height = SIZE;
    image.depth_or_slices = image.mips = 1;
    image.format = FORMAT;
    image.samples = image.layout = 1;
    image.flags = ddi::RENDER_TARGET | ddi::READ_BY_SHADERS;
    image.barrier_layout = D3D12_BARRIER_LAYOUT_RENDER_TARGET;
    ddi::CreateResource buffer = {};
    buffer.type = D3D12_RESOURCE_DIMENSION_BUFFER;
    buffer.width = 65536;
    buffer.height = buffer.depth_or_slices = buffer.mips = buffer.samples = buffer.layout = 1;
    buffer.flags = ddi::READ_BY_SHADERS | ddi::UNORDERED;
    buffer.barrier_layout = 31; // as the runtime does for one to upload from
    Memory target = resource(image, ddi::NOT_AVAILABLE), vertices = resource(buffer, ddi::WRITE_BACK);
    buffer.barrier_layout = ddi::FROM_COPY_DEST;
    Memory back = resource(buffer, ddi::WRITE_BACK);
    void *data;
    DO(t.map_heap(d, vertices.heap, &data)), memcpy(data, VERTICES, sizeof VERTICES), t.unmap_heap(d, vertices.heap);
    auto *heap = make(ddi::CreateDescriptorHeap{D3D12_DESCRIPTOR_HEAP_TYPE_RTV, 1, 1, 1}, t.descriptor_heap_size, t.create_descriptor_heap, t.destroy_descriptor_heap);
    size_t view = t.cpu_descriptor_start(d, heap);
    ddi::CreateRenderTargetView v = {target.resource, FORMAT, D3D12_RESOURCE_DIMENSION_TEXTURE2D, 0, 0, 1, 0};
    t.create_render_target_view(d, &v, view);

    ddi::RootSignature *signature = root();
    ddi::CreatePipelineState p = parts(signature, s.tessellation, s.lines);
    p.vertex = shader(vertex_shader, signature, t.create_vertex_shader);
    p.pixel = shader(pixel_shader, signature, t.create_pixel_shader);
    if (s.geometry) p.geometry = shader(geometry_shader, signature, t.create_geometry_shader);
    if (s.tessellation) p.hull = shader(hull_shader, signature, t.create_hull_shader), p.domain = shader(domains_shader, signature, t.create_domain_shader);
    auto *pipeline = make(p, t.pipeline_state_size, t.create_pipeline_state, t.destroy_pipeline_state);

    constexpr uint32_t ALL = ddi::QUEUE_3D | ddi::QUEUE_COMPUTE | ddi::QUEUE_COPY;
    auto *q = make(ddi::CreateCommandQueue{ALL, 1, 0, nullptr}, t.command_queue_size, t.create_command_queue, t.destroy_command_queue);
    auto *pool = make(ddi::CreateCommandPool{0}, t.command_pool_size, t.create_command_pool, t.destroy_command_pool);
    auto *recorder = make(ddi::CreateCommandRecorder{ALL, 0}, t.command_recorder_size, t.create_command_recorder, t.destroy_command_recorder);
    auto *l = make(ddi::CreateCommandList{ddi::CreateCommandList::DIRECT, ALL, 0, 0, 1}, t.command_list_size, t.create_command_list, t.destroy_command_list);
    if (table_of_list != &c) printf("FAILED: a list has the table %p\n", table_of_list), exit(1);
    t.set_command_pool(d, recorder, pool);
    ddi::ResetCommandList with = {recorder};
    c.reset(l, &with);
    defaults(l);
    ddi::Viewport viewport = {0, 0, SIZE, SIZE, 0, 1};
    ddi::Rect all_of_it = {0, 0, SIZE, SIZE};
    ddi::VertexBufferView vb = {t.resource_address(d, vertices.resource), sizeof VERTICES, sizeof(Vertex)};
    Constants k;
    c.set_graphics_root_signature(l, signature);
    c.set_pipeline_state(l, pipeline);
    c.set_render_targets(l, 1, &view, 0, nullptr);
    c.clear_render_target(l, view, BLUE, 0, nullptr);
    c.set_viewports(l, 1, &viewport);
    c.set_scissors(l, 1, &all_of_it);
    c.set_topology(l, s.tessellation ? D3D_PRIMITIVE_TOPOLOGY_3_CONTROL_POINT_PATCHLIST : D3D_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
    c.set_vertex_buffers(l, 0, 1, &vb);
    c.set_graphics_constants(l, 0, sizeof k / 4, &k, 0);
    c.draw(l, 3, 1, 0, 0);
    more(l, vb);
    ddi::Barrier b = {};
    b.type = ddi::Barrier::TEXTURE;
    b.texture = {0x40, 0x200, 8, 0x800, 2, ddi::FROM_COPY_SOURCE, target.resource, 0, 0, 0, 0, 0, 0, 0};
    c.barrier(l, 1, &b);
    ddi::Footprint footprint = {FORMAT, SIZE, SIZE, 1, PITCH, SIZE * PITCH};
    ddi::Placement to = {back.resource, {0}}, from = {target.resource, {0}};
    ddi::Arrangement to_as = {ddi::ROWS, &footprint}, from_as = {0x40, nullptr};
    c.copy_texture_region(l, &to, &to_as, 0, 0, 0, &from, &from_as, nullptr);
    c.close(l);
    u.execute(q, 1, &l);
    wait(q);
    DO(t.map_heap(d, back.heap, &data));
    Picture picture = rows(data);
    t.unmap_heap(d, back.heap);
    return picture;
  }

  void wait(ddi::CommandQueue *q) {
    ID3D12Device *api;
    DO(queue_of(q)->GetDevice(IID_ID3D12Device, reinterpret_cast<void **>(&api)));
    ::wait(api, queue_of(q)), api->Release();
  }

  // As the runtime starts a list that the program has not said anything about.
  void defaults(ddi::CommandList *l) {
    const ddi::VertexBufferView vertices[32] = {};
    const ddi::StreamBufferView streams[4] = {};
    const float ones[] = {1, 1, 1, 1};
    const uint32_t combiners[2] = {};
    c.set_pipeline_state(l, nullptr);
    c.set_topology(l, 0);
    c.set_descriptor_heaps(l, 0, nullptr);
    c.set_vertex_buffers(l, 0, 32, vertices);
    c.set_index_buffer(l, nullptr);
    c.set_stream_targets(l, 0, 4, streams);
    c.set_render_targets(l, 0, nullptr, 1, nullptr);
    c.set_viewports(l, 0, nullptr);
    c.set_scissors(l, 0, nullptr);
    c.set_blend_factor(l, ones);
    c.set_two_stencil_refs(l, 0, 0);
    c.set_depth_bounds(l, 0, 1);
    c.set_shading_rate(l, 0, combiners);
    c.set_predication(l, nullptr, 0, 0);
    c.clear_root_arguments(l);
  }

  // Makes a pipeline that may fail, and gives what came of it.
  ddi::Result attempt(const ddi::CreatePipelineState &p) {
    auto *s = memory<ddi::PipelineState>(t.pipeline_state_size(d, &p));
    ddi::Result r = t.create_pipeline_state(d, &p, s);
    t.destroy_pipeline_state(d, s), free(s);
    return r;
  }
};

// A kernel for two contexts and some fences: each context does its work in order, when it can.
struct Kernel {
  struct Work {
    uint32_t fence;
    uint64_t value;
    bool signal;
  };
  std::mutex lock;
  std::condition_variable moved;
  uint64_t fences[32] = {};
  uint32_t used = 1; // 1 is the program's
  std::deque<Work> contexts[8]; // two for each queue
  bool idle() { return std::all_of(std::begin(contexts), std::end(contexts), [](auto &c) { return c.empty(); }); }
  uint32_t context_count = 0;

  static Kernel &the() { return *current; }
  static inline Kernel *current;
  void move() { // with the lock
    for (bool again = true; again;) {
      again = false;
      for (auto &c : contexts)
        while (!c.empty() && (c.front().signal || fences[c.front().fence] >= c.front().value)) {
          if (c.front().signal) __atomic_store_n(&fences[c.front().fence], c.front().value, __ATOMIC_SEQ_CST);
          c.pop_front(), again = true;
        }
    }
    moved.notify_all();
  }
  ddi::Result add(const ddi::ContextFences *f, bool signal) {
    std::lock_guard l(lock);
    contexts[reinterpret_cast<size_t>(f->context) - 1].push_back({*f->fences, *f->values, signal});
    return move(), ddi::OK;
  }
  // What the program signals or waits for comes when all contexts are there, or to all.
  void wait_in_all(uint64_t value) {
    std::lock_guard l(lock);
    for (auto &c : contexts) c.push_back({1, value, false});
    move();
  }
  void signal(uint32_t fence, uint64_t value) {
    std::lock_guard l(lock);
    __atomic_store_n(&fences[fence], value, __ATOMIC_SEQ_CST);
    move();
  }

  Kernel() { current = this; }
  static ddi::KernelCallbacks table() {
    ddi::KernelCallbacks k = {};
    k.create_fence = [](void *, ddi::CreateFence *c) {
      std::lock_guard l(the().lock);
      c->fence = ++the().used, c->value = &the().fences[c->fence];
      return ddi::OK;
    };
    k.destroy_fence = [](void *, ddi::DestroyFence *) { return ddi::OK; };
    k.signal_from_cpu = [](void *, ddi::SignalFromCpu *s) { return the().signal(*s->fences, *s->values), ddi::OK; };
    k.wait_from_cpu = [](void *, ddi::WaitFromCpu *w) {
      std::unique_lock l(the().lock);
      the().moved.wait(l, [&] { return the().fences[*w->fences] >= *w->values; });
      return ddi::OK;
    };
    k.signal_from_gpu = [](void *, ddi::ContextFences *f) { return the().add(f, true); };
    k.wait_from_gpu = [](void *, ddi::ContextFences *f) { return the().add(f, false); };
    return k;
  }
  static ddi::Result context(void *, ddi::CreateContextVirtual *c) {
    c->context = reinterpret_cast<void *>(size_t(++the().context_count));
    return ddi::OK;
  }
};

// What a program lets a queue wait for holds the work that comes after, and only for as long.
static int order() {
  using namespace std::chrono_literals;
  Kernel kernel;
  auto table = kernel.table();
  Driver x(&table, kernel.context);
  constexpr uint32_t ALL = 7;
  const auto &t = x.t;
  auto *q = x.memory<ddi::CommandQueue>(64);
  ddi::CreateCommandQueue c = {ALL, 1, 0, nullptr};
  DO(t.create_command_queue(x.d, &c, q, nullptr));
  ID3D12Device *api;
  ID3D12Fence *f;
  DO(queue_of(q)->GetDevice(IID_ID3D12Device, reinterpret_cast<void **>(&api)));
  DO(api->CreateFence(0, D3D12_FENCE_FLAG_NONE, IID_ID3D12Fence, reinterpret_cast<void **>(&f)));
  auto idle = [&] { return kernel.idle(); };
  auto soon = [&](auto what) {
    std::unique_lock l(kernel.lock);
    return kernel.moved.wait_for(l, 1s, what);
  };
  int failed = 0;
  auto expect = [&](const char *what, bool so) { if (!so) failed++, printf("order: %s: FAILED\n", what); };
  x.u.execute(q, 0, nullptr);
  expect("work without anything before it ends", soon(idle));
  kernel.wait_in_all(1);
  x.u.execute(q, 0, nullptr), x.u.execute(q, 0, nullptr);
  DO(queue_of(q)->Signal(f, 1));
  std::this_thread::sleep_for(100ms);
  expect("work waits for what the program awaits", f->GetCompletedValue() == 0 && !soon(idle));
  kernel.signal(1, 1);
  expect("then it goes on", soon(idle));
  DO(f->SetEventOnCompletion(1, nullptr));
  kernel.wait_in_all(2); // which never comes
  x.u.execute(q, 0, nullptr);
  auto start = std::chrono::steady_clock::now();
  t.destroy_command_queue(x.d, q), free(q);
  auto took = std::chrono::steady_clock::now() - start;
  expect("a queue ends without what never comes", took > 1s && took < 4s);
  f->Release(), api->Release();
  printf("order: %s\n", failed ? "FAILED" : "ok");
  return failed;
}

// A picture for the screen, in memory that the kernel gives, as dxgi has it made: a list for copying alone, which a
// recorder for all queues records, from an image in the common layout.
static int surfaces() {
  constexpr uint32_t ALL = 7, W = 50, H = 30, ROW = 256, BYTES = ROW * 32, ROOM = 2 * 4096, GUARD = 0xabababab;
  static uint32_t *memory;
  static int locks, allocations;
  memory = static_cast<uint32_t *>(aligned_alloc(4096, ROOM));
  Kernel kernel;
  auto table = kernel.table();
  table.lock2 = [](void *, ddi::Lock2 *l) { return locks++, l->data = memory, ddi::OK; };
  table.unlock2 = [](void *, ddi::Unlock2 *) { return locks--, ddi::OK; };
  Driver::on_deallocate = [](void *resource) { allocations -= resource == &allocations; };
  int failed = 0;
  auto expect = [&](const char *what, bool so) { if (!so) failed++, printf("surfaces: %s: FAILED\n", what); };
  for (bool processor : {false, true}) {
    surfaces_by_processor = processor;
    Driver x(&table, kernel.context);
    const auto &t = x.t;
    auto open = [&](ddi::Told told, uint32_t size, ddi::Heap *heap, ddi::Resource *r) {
      ddi::OpenedAllocation a = {7, &told, size};
      ddi::OpenHeap o = {1, &a, 9, nullptr, 0};
      return allocations++, t.open_heap_and_resource(x.d, &o, heap, &allocations, nullptr, r);
    };
    auto size = t.opened_heap_and_resource_sizes(x.d, nullptr, nullptr);
    auto *heap = x.memory<ddi::Heap>(size.heap);
    auto *surface = x.memory<ddi::Resource>(size.resource);
    for (ddi::Told wrong : {ddi::Told{ROW / 4 + 1, H, ROW, BYTES, 21}, {W, 33, ROW, BYTES, 21}, {W, H, 0, BYTES, 21}, {W, H, ROW + 2, BYTES, 21}, {0, H, ROW, BYTES, 21}, {W, H, ROW, BYTES, 99}})
      expect("a size that makes no sense", open(wrong, sizeof wrong, heap, surface) < 0), allocations--;
    expect("something else", open({W, H, ROW, BYTES, 21}, 48, heap, surface) < 0), allocations--;
    std::fill_n(memory, ROOM / 4, GUARD);
    DO(open({W, H, ROW, BYTES, 21}, sizeof(ddi::Told), heap, surface));
    expect("opening changes nothing", std::all_of(memory, memory + ROOM / 4, [](uint32_t v) { return v == GUARD; }));
    {
      DriverWay<Driver> w(x);
      auto *image = w.resource(D3D12_HEAP_TYPE_DEFAULT, {D3D12_RESOURCE_DIMENSION_TEXTURE2D, 0, W, H, 1, 1, DXGI_FORMAT_B8G8R8A8_UNORM, {1, 0}, {}, D3D12_RESOURCE_FLAG_ALLOW_RENDER_TARGET}, D3D12_RESOURCE_STATE_RENDER_TARGET);
      auto view = w.cpu(w.heap(D3D12_DESCRIPTOR_HEAP_TYPE_RTV, 1, false), D3D12_DESCRIPTOR_HEAP_TYPE_RTV, 0);
      D3D12_RENDER_TARGET_VIEW_DESC v = {DXGI_FORMAT_B8G8R8A8_UNORM, D3D12_RTV_DIMENSION_TEXTURE2D, {}};
      w.d->CreateRenderTargetView(image, &v, view);
      constexpr float RED[] = {1, 0, 0, 1}, GREEN[] = {0, 1, 0, 1};
      D3D12_RECT part = {W - 3, H - 2, W, H};
      w.l->ClearRenderTargetView(view, RED, 0, nullptr);
      w.l->ClearRenderTargetView(view, GREEN, 1, &part);
      D3D12_RESOURCE_BARRIER b = scenes::change(image, D3D12_RESOURCE_STATE_RENDER_TARGET, D3D12_RESOURCE_STATE_COMMON);
      w.l->ResourceBarrier(1, &b);
      w.run();
      auto *q = x.make(ddi::CreateCommandQueue{ddi::QUEUE_COPY, 1, 0, nullptr}, t.command_queue_size, t.create_command_queue, t.destroy_command_queue);
      auto *pool = x.make(ddi::CreateCommandPool{0}, t.command_pool_size, t.create_command_pool, t.destroy_command_pool);
      auto *recorder = x.make(ddi::CreateCommandRecorder{ALL, 0}, t.command_recorder_size, t.create_command_recorder, t.destroy_command_recorder);
      auto *l = x.make(ddi::CreateCommandList{ddi::CreateCommandList::DIRECT, ddi::QUEUE_COPY, 0, 0, 1}, t.command_list_size, t.create_command_list, t.destroy_command_list);
      t.set_command_pool(x.d, recorder, pool);
      ddi::ResetCommandList with = {recorder};
      x.c.reset(l, &with);
      ddi::Barrier before = {};
      before.type = ddi::Barrier::TEXTURE, before.texture = {1, 0x200, 0, 0x400, 0, 0, surface, ~0u, 0, 0, 0, 0, 0, 0};
      x.c.barrier(l, 1, &before);
      x.c.copy_resource(l, surface, w.of(image)->resource);
      x.c.close(l);
      x.u.execute(q, 1, &l);
      std::unique_lock lock(kernel.lock);
      expect("the end", kernel.moved.wait_for(lock, std::chrono::seconds(5), [&] { return kernel.idle(); }));
    }
    bool right = true;
    for (uint32_t y = 0; y < ROOM / ROW; y++)
      for (uint32_t i = 0; i < ROW / 4; i++) {
        uint32_t c = y < H && i < W ? (y >= H - 2 && i >= W - 3 ? 0xff00ff00 : 0xffff0000) : GUARD;
        // Without the import the processor copies all rows whole, with what is beside the picture.
        right &= memory[y * ROW / 4 + i] == c || (processor && c == GUARD && y < 32);
      }
    expect(processor ? "the picture, by the processor" : "the picture", right);
    t.destroy_heap_and_resource(x.d, heap, surface), free(heap), free(surface);
    expect("nothing is left", !locks && !allocations);
  }
  surfaces_by_processor = false, free(memory);
  printf("surfaces: %s\n", failed ? "FAILED" : "ok");
  return failed;
}

// Work that waits and work that comes end when the GPU is gone. The runtime hears of it once for each queue.
static int lost() {
  using namespace std::chrono_literals;
  Kernel kernel;
  auto table = kernel.table();
  static std::atomic<int> told;
  static ddi::Result reason;
  may_be_lost = true;
  int failed = 0;
  auto expect = [&](const char *what, bool so) { if (!so) failed++, printf("lost: %s: FAILED\n", what); };
  {
    Driver x(&table, kernel.context);
    Driver::on_error = [](ddi::Result r) { reason = r, told++; };
    auto *q = x.memory<ddi::CommandQueue>(64);
    ddi::CreateCommandQueue c = {7, 1, 0, nullptr};
    DO(x.t.create_command_queue(x.d, &c, q, nullptr));
    auto soon = [&] {
      std::unique_lock l(kernel.lock);
      return kernel.moved.wait_for(l, 3s, [&] { return kernel.idle(); });
    };
    x.u.execute(q, 0, nullptr);
    expect("the first work ends", soon() && !told);
    kernel.wait_in_all(1);
    x.u.execute(q, 0, nullptr);
    lose::now = true;
    kernel.signal(1, 1);
    expect("work that is there ends", soon());
    for (int i = 0; i < 3; i++) x.u.execute(q, 0, nullptr);
    expect("work that comes ends", soon());
    expect("the runtime hears of it once", told == 1 && reason == ddi::DEVICE_REMOVED);
    x.t.destroy_command_queue(x.d, q), free(q);
    lose::now = false;
    // The program makes another device, on the same adapter.
    auto *d = x.memory<ddi::Device>(x.a.device_size(x.adapter, &x.size));
    auto again = x.with;
    again.device = d;
    expect("another device comes", x.a.create_device(x.adapter, &again) == ddi::OK);
    q = x.memory<ddi::CommandQueue>(64);
    DO(x.t.create_command_queue(d, &c, q, nullptr));
    x.u.execute(q, 0, nullptr);
    expect("the other works", soon() && told == 1);
    x.t.destroy_command_queue(d, q), free(q), x.a.destroy_device(d), free(d);
  }
  Driver::on_error = nullptr, may_be_lost = false;
  printf("lost: %s\n", failed ? "FAILED" : "ok");
  return failed;
}

static int questions() {
  int failed = 0;
  Driver x;
  auto expect = [&](const char *what, bool so) { if (!so) failed++, printf("questions: %s: FAILED\n", what); };
  auto ask = [&](uint32_t kind, auto &answer) {
    ddi::GetCaps c = {kind, nullptr, &answer, sizeof answer};
    return x.a.get_caps(x.adapter, &c);
  };
  uint32_t level = 0, wrong[3], count = 0;
  ddi::Options o;
  ddi::ShaderCaps s;
  ddi::MemoryCaps m;
  expect("level", ask(ddi::PIPELINE, level) == ddi::OK && (level == 10 || level == 11));
  expect("options", ask(ddi::OPTIONS, o) == ddi::OK && o.binding_tier && o.heap_tier && o.barriers == 1 && !o.tiled_tier && !o.ray_tracing_tier && !o.mesh_tier);
  expect("shaders", ask(ddi::SHADER, s) == ddi::OK && s.fewest_lanes <= s.most_lanes);
  expect("memory", ask(ddi::MEMORY, m) == ddi::OK);
  expect("a wrong size", ask(ddi::PIPELINE, wrong) == ddi::INVALID);
  expect("an unknown question", ask(9999, level) == ddi::UNKNOWN);
  ddi::ShaderModels models = {&count, nullptr};
  expect("number of shader models", ask(ddi::SHADER_MODELS, models) == ddi::OK && count > 1);
  std::vector<uint32_t> all(count);
  models.models = all.data();
  expect("shader models", ask(ddi::SHADER_MODELS, models) == ddi::OK && count == all.size() && all.back() == 0x50015 && all[count - 2] == 0x60005 && all[0] >= all[1]);
  // Without these answers the runtime makes no device.
  bool old = count < 2 || all[0] < 0x60065;
  expect("64 bit atomics", !old || !(s.atomic64_typed || s.atomic64_shared || s.atomic64_heap));
  ddi::LargeHeaps heaps = {};
  expect("large heaps", ask(ddi::LARGE_HEAPS, heaps) == ddi::OK && heaps.sample_counts_without_targets == 0x1f && heaps.samplers >= 4000 && heaps.samplers_with_static >= 2048 && heaps.views >= 1000000);
  for (uint32_t layout : {1, 2, 3}) {
    uint32_t info[] = {layout, 0, 1};
    ddi::RowLayouts rows = {};
    ddi::GetCaps c = {ddi::ROW_LAYOUTS, info, &rows, sizeof rows};
    ddi::Result r = x.a.get_caps(x.adapter, &c);
    expect("row layouts", layout == ddi::ROWS ? r == ddi::OK && rows.first.offset == 512 && rows.first.row_pitch == 256 : r == ddi::UNKNOWN);
  }
  uint32_t support = 0, quality = 0;
  x.t.check_format_support(x.d, FORMAT, &support);
  expect("a format to draw in", (support & 0x40c7) == 0x40c7 && !(support & 0x80000000));
  x.t.check_format_support(x.d, 9999, &support);
  expect("no format", support == 0x80000000);
  x.t.check_multisample_quality_levels(x.d, FORMAT, 4, 0, &quality);
  expect("4 samples", quality > 0);
  x.t.check_multisample_quality_levels(x.d, FORMAT, 3, 0, &quality);
  expect("3 samples", !quality);
  x.t.check_multisample_quality_levels(x.d, DXGI_FORMAT_R32_FLOAT_X8X24_TYPELESS, 4, 0, &quality);
  expect("samples of what only reads depth", !quality);
  printf("questions: %s\n", failed ? "FAILED" : "ok");
  return failed;
}

static int pictures() {
  int failed = 0;
  Driver driver;
  for (const Scene &s : SCENES) {
    Picture api = with_api(s, [](auto...) {}), own = driver.draw(s, [](auto...) {});
    size_t differ = 0, drawn = 0;
    for (size_t i = 0; i < api.size(); i++) differ += api[i] != own[i], drawn += own[i] != 0xffff0000;
    bool good = !differ && drawn > 100 && own[0] == 0xffff0000;
    printf("%s: %zu pixels drawn, %zu differ%s\n", s.name, drawn, differ, good ? "" : ": FAILED");
    failed += !good;
  }
  ID3D12Device *d;
  DO(device_here(&d));
  auto compare = [&](const char *name, auto scene) {
    scenes::ApiWay api(d, [](const D3D12_ROOT_SIGNATURE_DESC *desc, ID3DBlob **blob) { return vkd3d_serialize_root_signature(desc, D3D_ROOT_SIGNATURE_VERSION_1, blob, nullptr); });
    Driver one;
    DriverWay<Driver> own(one);
    auto theirs = scene(api), ours = scene(own);
    auto x = scenes::difference(theirs, ours);
    if (const char *directory = getenv("WKGPU_PICTURES")) scenes::save(ours, directory, name, "own");
    bool good = !x.differ && x.drawn > 1000;
    printf("%s: %zu pixels drawn, %zu differ%s\n", name, x.drawn, x.differ, good ? "" : ": FAILED");
    failed += !good;
  };
  compare("views", [](auto &w) { return scenes::views(w); });
  compare("cubes", [](auto &w) { return scenes::cubes(w); });
  compare("depth", [](auto &w) { return scenes::depth(w); });
  compare("indexed", [](auto &w) { return scenes::indexed(w); });
  compare("copies", [](auto &w) { return scenes::copies(w, true); });
  compare("queries", [](auto &w) { return scenes::queries(w, std::is_same_v<decltype(w), scenes::ApiWay &>); });
  compare("placed", [](auto &w) { return scenes::placed(w); });
  compare("bundles", [](auto &w) { return scenes::bundles(w); });
  compare("indirect", [](auto &w) { return scenes::indirect(w); });
  compare("compute", [](auto &w) { return scenes::compute(w); });
  d->Release();
  return failed;
}

static void bench() {
  Driver driver;
  const ddi::CommandListTable &c = driver.c;
  const Scene &s = SCENES[0];
  // Both lists are open at once, so that they can take turns.
  with_api(s, [&](ID3D12GraphicsCommandList *l, D3D12_VERTEX_BUFFER_VIEW buffer) {
    driver.draw(s, [&](ddi::CommandList *m, ddi::VertexBufferView vb) {
      auto run = [](const char *what, auto with_api, auto with_driver) {
        constexpr int ROUNDS = 201, CALLS = 500;
        auto time = [&](auto f) {
          auto start = std::chrono::steady_clock::now();
          for (int i = 0; i < CALLS; i++) f(i);
          return std::chrono::duration<double, std::nano>(std::chrono::steady_clock::now() - start).count() / CALLS;
        };
        std::vector<double> api, own, more;
        for (int i = 0; i < ROUNDS; i++) {
          double a = 0, b;
          if (i % 2) a = time(with_api);
          b = time(with_driver);
          if (i % 2 == 0) a = time(with_api);
          api.push_back(a), own.push_back(b), more.push_back(b - a);
        }
        auto middle = [](std::vector<double> &v) { return std::sort(v.begin(), v.end()), v[v.size() / 2]; };
        printf("%-20s vkd3d-proton %6.1f ns, driver %6.1f ns, difference %5.1f\n", what, middle(api), middle(own), middle(more));
      };
      Constants k;
      D3D12_VIEWPORT viewport = {0, 0, SIZE, SIZE, 0, 1};
      ddi::Viewport same = {0, 0, SIZE, SIZE, 0, 1};
      auto value = [&](int i) { return k.tint[0] = float(i), &k; };
      run("draw", [&](int) { l->DrawInstanced(3, 1, 0, 0); }, [&](int) { c.draw(m, 3, 1, 0, 0); });
      run("constants", [&](int i) { l->SetGraphicsRoot32BitConstants(0, 5, value(i), 0); }, [&](int i) { c.set_graphics_constants(m, 0, 5, value(i), 0); });
      run("constants and draw", [&](int i) { l->SetGraphicsRoot32BitConstants(0, 5, value(i), 0), l->DrawInstanced(3, 1, 0, 0); },
          [&](int i) { c.set_graphics_constants(m, 0, 5, value(i), 0), c.draw(m, 3, 1, 0, 0); });
      run("vertex buffer", [&](int) { l->IASetVertexBuffers(0, 1, &buffer); }, [&](int) { c.set_vertex_buffers(m, 0, 1, &vb); });
      run("viewport", [&](int) { l->RSSetViewports(1, &viewport); }, [&](int) { c.set_viewports(m, 1, &same); });
    });
  });
}

// What has to be refused, and that the device goes on after it.
static int refusals() {
  int failed = 0;
  Driver x;
  host.log = nullptr;
  ddi::RootSignature *root = x.root();
  ddi::CreatePipelineState good = x.parts(root, false, false);
  good.vertex = x.shader(vertex_shader, root, x.t.create_vertex_shader);
  good.pixel = x.shader(pixel_shader, root, x.t.create_pixel_shader);
  auto expect = [&](const char *what, ddi::Result wanted, auto change) {
    ddi::CreatePipelineState p = good;
    change(p);
    ddi::Result r = x.attempt(p);
    if (r != wanted) failed++, printf("%s: %08x and not %08x: FAILED\n", what, unsigned(r), unsigned(wanted));
  };
  Apart short_(vertex_shader), strange(vertex_shader);
  short_.code[1] = 9;
  strange.code[5] = 0xfffffff0;
  ddi::InputElement far_ = {0, 0, DXGI_FORMAT_R32G32_FLOAT, 0, 0, 99};
  auto *bad_layout = x.make(ddi::CreateElementLayout{&far_, 1}, x.t.element_layout_size, x.t.create_element_layout, x.t.destroy_element_layout);
  auto *bad_length = x.shader(short_, root, x.t.create_vertex_shader), *bad_size = x.shader(strange, root, x.t.create_vertex_shader);
  ddi::CreateShaderWithStreams streams = {};
  auto *with_streams = x.make(streams, x.t.shader_with_streams_size, x.t.create_shader_with_streams, x.t.destroy_shader);
  expect("good", ddi::OK, [](auto &) {});
  expect("a shader that is cut off", ddi::OUT_OF_MEMORY, [&](auto &p) { p.vertex = bad_length; });
  expect("a shader with a wrong size", ddi::OUT_OF_MEMORY, [&](auto &p) { p.vertex = bad_size; });
  expect("shaders in the wrong places", ddi::OUT_OF_MEMORY, [&](auto &p) { std::swap(p.vertex, p.pixel); });
  expect("no vertex shader", ddi::OUT_OF_MEMORY, [&](auto &p) { p.vertex = nullptr; });
  expect("no root signature", ddi::OUT_OF_MEMORY, [&](auto &p) { p.root = nullptr; });
  expect("no blend state", ddi::OUT_OF_MEMORY, [&](auto &p) { p.blend = nullptr; });
  expect("a layout with a wrong register", ddi::OUT_OF_MEMORY, [&](auto &p) { p.layout = bad_layout; });
  expect("no layout for its vertices", ddi::OUT_OF_MEMORY, [&](auto &p) { p.layout = nullptr; });
  expect("nine targets", ddi::OUT_OF_MEMORY, [&](auto &p) { p.target_count = 9; });
  expect("64 samples", ddi::OUT_OF_MEMORY, [&](auto &p) { p.samples = 64; });
  expect("3 samples", ddi::OUT_OF_MEMORY, [&](auto &p) { p.samples = 3; });
  expect("4 samples", ddi::OK, [&](auto &p) { p.samples = 4; });
  ddi::Rasterizer forced = {3, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, {}};
  forced.forced_samples = 4;
  auto *more = x.make(forced, x.t.rasterizer_state_size, x.t.create_rasterizer_state, x.t.destroy_rasterizer_state);
  expect("4 samples without targets", ddi::OUT_OF_MEMORY, [&](auto &p) { p.samples = 4, p.target_count = 0; });
  expect("4 forced samples", ddi::OUT_OF_MEMORY, [&](auto &p) { p.rasterizer = more, p.target_count = 0; });
  for (uint32_t count : {2048, 4000}) {
    ddi::CreateDescriptorHeap c = {};
    c.type = D3D12_DESCRIPTOR_HEAP_TYPE_SAMPLER, c.count = count, c.flags = ddi::SHADER_VISIBLE;
    auto *h = x.memory<ddi::DescriptorHeap>(x.t.descriptor_heap_size(x.d, &c));
    bool made = x.t.create_descriptor_heap(x.d, &c, h) >= 0;
    if (made != (count == 2048)) failed++, printf("a heap of %u samplers: %d: FAILED\n", count, made);
    x.t.destroy_descriptor_heap(x.d, h), free(h);
  }
  expect("stream output", ddi::OUT_OF_MEMORY, [&](auto &p) { p.geometry = with_streams; });
  expect("good again", ddi::OK, [](auto &) {});
  {
    DriverWay<Driver> way(x);
    printf("indirect arguments that change a constant: %s\n", scenes::changes(way) ? "ok" : "refused");
  }
  // One for compute has two parts only. It reads constants and writes to a descriptor of a table.
  ddi::Range range = {D3D12_DESCRIPTOR_RANGE_TYPE_UAV, 1, 0, 0, 0, 0};
  ddi::RootParameter both[2] = {};
  both[0].table = {1, &range};
  both[1].type = ddi::RootParameter::CONSTANTS, both[1].constants = {0, 0, sizeof(Constants) / 4};
  ddi::RootSignatureDesc desc = {2, both, 0, nullptr, 0};
  ddi::CreatePipelineState compute = {};
  compute.root = x.make(ddi::CreateRootSignature{ddi::ROOT_SIGNATURE_1_2, &desc, 1}, x.t.root_signature_size, x.t.create_root_signature, x.t.destroy_root_signature);
  compute.compute = x.shader(compute_shader, compute.root, x.t.create_compute_shader);
  expect("compute", ddi::OK, [&](auto &p) { p = compute; });
  expect("a pixel shader to compute", ddi::OUT_OF_MEMORY, [&](auto &p) { compute.compute = p.pixel, p = compute; });
  printf("refusals: %s\n", failed ? "FAILED" : "ok");
  return failed;
}

// Makes pipelines of which some numbers are not as they should be. Each must be made or refused, and the
// process go on. With "code" it is the bitcode that is damaged, and there the library does not hold:
// vkd3d-proton's reader of it trusts it. In the guest the runtime compares the checksum of a container
// before it calls the driver, so a shader that is damaged by accident does not come so far.
static int damage(uint32_t count, uint32_t seed, bool code) {
  Driver x;
  host.log = nullptr;
  auto &t = x.t;
  uint32_t made = 0, refused = 0;
  srand(seed);
  auto any = [] {
    constexpr uint32_t VALUES[] = {0, 1, 2, 3, 15, 16, 31, 32, 33, 64, 255, 256, 0xffff, 0x10000, 0x7fffffff, 0x80000000, 0xfffffff0, 0xffffffff};
    return rand() % 4 ? uint32_t(rand() % 24) : VALUES[rand() % (sizeof VALUES / 4)];
  };
  // Changes one word of something that has no pointers in these bytes.
  auto change = [&](void *what, size_t bytes) {
    uint32_t v = any();
    memcpy(static_cast<char *>(what) + rand() % (bytes / 4) * 4, &v, 4);
  };
  for (uint32_t i = 0; i < count; i++) {
    printf("%u\r", i), fflush(stdout); // which one it was, if the process ends here
    size_t before = x.all.size();
    if (!code) {
      ddi::Range ranges[] = {{0, 5, 3, 7, 2, 11}, {1, 6, 4, 8, 3, 21}}; // kinds, numbers, registers, spaces, flags, offsets
      ddi::RootParameter q[3] = {};
      q[0].type = ddi::RootParameter::TABLE, q[0].table = {2, ranges};
      q[1].type = ddi::RootParameter::CONSTANTS, q[1].constants = {13, 14, 15};
      q[2].type = ddi::RootParameter::CONSTANT_BUFFER, q[2].descriptor = {17, 18, 8};
      ddi::StaticSampler s = {0x55, {1, 2, 3}, 1.5f, 6, 2, 2, 2.5f, 9.5f, 41, 42, 4, 0};
      ddi::RootSignatureDesc desc = {3, q, 1, &s, 1};
      int what = rand() % 4;
      what == 0 ? change(ranges, sizeof ranges) : what == 1 ? change(&q[1].constants, sizeof q[1].constants) : what == 2 ? change(&s, sizeof s) : change(&desc.flags, 4);
      ddi::CreateRootSignature c = {ddi::ROOT_SIGNATURE_1_2, &desc, 1};
      auto *r = x.memory<ddi::RootSignature>(t.root_signature_size(x.d, &c));
      ++(t.create_root_signature(x.d, &c, r) < 0 ? refused : made);
      t.destroy_root_signature(x.d, r), free(r);
    }
    ddi::RootSignature *root = x.root();
    ddi::CreatePipelineState p = x.parts(root, false, false);
    Apart vertex(vertex_shader), pixel(pixel_shader);
    for (int k = rand() % 2; k >= 0; k--) {
      Apart &a = rand() % 2 ? vertex : pixel;
      auto &entries = a.entries[rand() % 2];
      if (code) reinterpret_cast<unsigned char *>(&a.code[6])[4 + rand() % (a.code[5] - 4)] ^= 1 << rand() % 8;
      else if (int what = rand() % 7; what == 0) change(a.code.get(), 24);
      else if (what == 1 && !entries.empty()) change(&entries[rand() % entries.size()], sizeof entries[0]);
      else if (what == 2) change(&p.strip_cut, 15 * 4);
      else if (what == 3) {
        ddi::Blend b = {};
        for (auto &one : b.targets) one = {1, 0, 5, 6, 1, 2, 1, 1, 4, 15};
        change(&b, sizeof b), p.blend = x.make(b, t.blend_state_size, t.create_blend_state, t.destroy_blend_state);
      } else if (what == 4) {
        ddi::Rasterizer r = {3, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, {}};
        change(&r, sizeof r), p.rasterizer = x.make(r, t.rasterizer_state_size, t.create_rasterizer_state, t.destroy_rasterizer_state);
      } else if (what == 5) {
        ddi::InputElement e[] = {{0, 0, DXGI_FORMAT_R32G32_FLOAT, 0, 0, 0}, {0, 8, DXGI_FORMAT_R32G32B32A32_FLOAT, 0, 0, 1}};
        change(e, sizeof e), p.layout = x.make(ddi::CreateElementLayout{e, 2}, t.element_layout_size, t.create_element_layout, t.destroy_element_layout);
      } else {
        ddi::DepthStencil d = {};
        change(&d, sizeof d), p.depth_stencil = x.make(d, t.depth_stencil_state_size, t.create_depth_stencil_state, t.destroy_depth_stencil_state);
      }
    }
    p.vertex = x.shader(vertex, root, t.create_vertex_shader);
    p.pixel = x.shader(pixel, root, t.create_pixel_shader);
    ++(x.attempt(p) < 0 ? refused : made);
    while (x.all.size() > before) x.all.back()(), x.all.pop_back();
  }
  printf("damage: %u refused, %u made\n", refused, made);
  return 0;
}

int main(int n, char **v) {
  if (n > 1 && !strcmp(v[1], "damage")) return damage(n > 2 ? atoi(v[2]) : 200, n > 3 ? atoi(v[3]) : 1, n > 4);
  if (n > 1 && !strcmp(v[1], "bench")) return bench(), 0;
  int failed = pictures() + refusals() + questions() + order() + surfaces() + lost();
  puts(failed ? "draw_test: FAILED" : "draw_test: ok");
  return failed != 0;
}
