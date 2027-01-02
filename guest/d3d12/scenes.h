// Scenes for the tests. A way to draw them has the list `l` and the device `d`, which take the calls that the
// API has, and makes and reads what the scenes need. `ApiWay` is the API itself: in the guest Microsoft's
// with our driver or WARP, and on Linux vkd3d-proton's. The other is in runtime.h.
#pragma once
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <algorithm>
#include <initializer_list>
#include <vector>

#include "shaders.h"

namespace scenes {

using Picture = std::vector<uint32_t>;
constexpr uint32_t SIDE = 64, PITCH = 256, GREY = 0xff404040;
constexpr DXGI_FORMAT FORMAT = DXGI_FORMAT_R8G8B8A8_UNORM;

inline void must(const char *what, HRESULT r) {
  if (r < 0) printf("FAILED: %s: %08x\n", what, unsigned(r)), fflush(stdout), exit(1);
}

struct ApiWay {
  using Serialize = HRESULT (*)(const D3D12_ROOT_SIGNATURE_DESC *, ID3DBlob **);
  ID3D12Device *d;
  ID3D12GraphicsCommandList2 *l;
  Serialize serialize;
  ID3D12CommandQueue *q;
  ID3D12CommandAllocator *a;
  ID3D12Fence *f;
  uint64_t n = 0;
  std::vector<IUnknown *> all;

  template <class T> T *made(const char *what, const IID &id, auto create) {
    T *t;
    must(what, create(id, reinterpret_cast<void **>(&t)));
    all.push_back(t);
    return t;
  }
  ApiWay(ID3D12Device *device, Serialize s) : d(device), serialize(s) {
    D3D12_COMMAND_QUEUE_DESC desc = {};
    q = made<ID3D12CommandQueue>("queue", IID_ID3D12CommandQueue, [&](auto... o) { return d->CreateCommandQueue(&desc, o...); });
    a = made<ID3D12CommandAllocator>("allocator", IID_ID3D12CommandAllocator, [&](auto... o) { return d->CreateCommandAllocator(D3D12_COMMAND_LIST_TYPE_DIRECT, o...); });
    l = made<ID3D12GraphicsCommandList2>("list", IID_ID3D12GraphicsCommandList2, [&](auto... o) { return d->CreateCommandList(0, D3D12_COMMAND_LIST_TYPE_DIRECT, a, nullptr, o...); });
    f = made<ID3D12Fence>("fence", IID_ID3D12Fence, [&](auto... o) { return d->CreateFence(0, D3D12_FENCE_FLAG_NONE, o...); });
  }
  ApiWay(const ApiWay &) = delete;
  ~ApiWay() {
    while (!all.empty()) all.back()->Release(), all.pop_back();
  }
  ID3D12Resource *resource(D3D12_HEAP_TYPE where, const D3D12_RESOURCE_DESC &desc, D3D12_RESOURCE_STATES state, const D3D12_CLEAR_VALUE *clear = nullptr) {
    D3D12_HEAP_PROPERTIES memory = {where, {}, {}, 0, 0};
    return made<ID3D12Resource>("resource", IID_ID3D12Resource, [&](auto... o) { return d->CreateCommittedResource(&memory, D3D12_HEAP_FLAG_NONE, &desc, state, clear, o...); });
  }
  ID3D12Heap *memory(D3D12_HEAP_TYPE where, uint64_t size) {
    D3D12_HEAP_DESC desc = {size, {where, {}, {}, 0, 0}, 0, D3D12_HEAP_FLAG_NONE};
    return made<ID3D12Heap>("heap", IID_ID3D12Heap, [&](auto... o) { return d->CreateHeap(&desc, o...); });
  }
  ID3D12Resource *placed(ID3D12Heap *in, uint64_t at, const D3D12_RESOURCE_DESC &desc, D3D12_RESOURCE_STATES state) {
    return made<ID3D12Resource>("placed resource", IID_ID3D12Resource, [&](auto... o) { return d->CreatePlacedResource(in, at, &desc, state, nullptr, o...); });
  }
  void *map(ID3D12Resource *r) {
    void *p;
    return must("map", r->Map(0, nullptr, &p)), p;
  }
  void unmap(ID3D12Resource *r) { r->Unmap(0, nullptr); }
  uint64_t address(ID3D12Resource *r) { return r->GetGPUVirtualAddress(); }
  ID3D12DescriptorHeap *heap(D3D12_DESCRIPTOR_HEAP_TYPE type, uint32_t count, bool visible) {
    D3D12_DESCRIPTOR_HEAP_DESC desc = {type, count, visible ? D3D12_DESCRIPTOR_HEAP_FLAG_SHADER_VISIBLE : D3D12_DESCRIPTOR_HEAP_FLAG_NONE, 0};
    return made<ID3D12DescriptorHeap>("descriptor heap", IID_ID3D12DescriptorHeap, [&](auto... o) { return d->CreateDescriptorHeap(&desc, o...); });
  }
  ID3D12QueryHeap *queries(D3D12_QUERY_HEAP_TYPE type, uint32_t count) {
    D3D12_QUERY_HEAP_DESC desc = {type, count, 0};
    return made<ID3D12QueryHeap>("heap of queries", IID_ID3D12QueryHeap, [&](auto... o) { return d->CreateQueryHeap(&desc, o...); });
  }
  ID3D12CommandSignature *signature(uint32_t stride, const D3D12_INDIRECT_ARGUMENT_DESC &argument) {
    D3D12_COMMAND_SIGNATURE_DESC desc = {stride, 1, &argument, 0};
    return made<ID3D12CommandSignature>("indirect arguments", IID_ID3D12CommandSignature, [&](auto... o) { return d->CreateCommandSignature(&desc, nullptr, o...); });
  }
  // Null if they are refused: they may need what this GPU has not.
  ID3D12CommandSignature *changing(uint32_t stride, uint32_t count, const D3D12_INDIRECT_ARGUMENT_DESC *arguments, ID3D12RootSignature *root) {
    D3D12_COMMAND_SIGNATURE_DESC desc = {stride, count, arguments, 0};
    ID3D12CommandSignature *s = nullptr;
    if (d->CreateCommandSignature(&desc, root, IID_ID3D12CommandSignature, reinterpret_cast<void **>(&s)) < 0) return nullptr;
    all.push_back(s);
    return s;
  }
  D3D12_CPU_DESCRIPTOR_HANDLE cpu(ID3D12DescriptorHeap *h, D3D12_DESCRIPTOR_HEAP_TYPE type, uint32_t i) {
    D3D12_CPU_DESCRIPTOR_HANDLE c;
    h->GetCPUDescriptorHandleForHeapStart(&c);
    return {c.ptr + i * d->GetDescriptorHandleIncrementSize(type)};
  }
  D3D12_GPU_DESCRIPTOR_HANDLE gpu(ID3D12DescriptorHeap *h, D3D12_DESCRIPTOR_HEAP_TYPE type, uint32_t i) {
    D3D12_GPU_DESCRIPTOR_HANDLE g;
    h->GetGPUDescriptorHandleForHeapStart(&g);
    return {g.ptr + i * d->GetDescriptorHandleIncrementSize(type)};
  }
  ID3D12RootSignature *root(const D3D12_ROOT_SIGNATURE_DESC &desc) {
    ID3DBlob *blob;
    must("serialize", serialize(&desc, &blob)), all.push_back(blob);
    return made<ID3D12RootSignature>("root signature", IID_ID3D12RootSignature, [&](auto... o) { return d->CreateRootSignature(0, blob->GetBufferPointer(), blob->GetBufferSize(), o...); });
  }
  ID3D12PipelineState *pipeline(const D3D12_GRAPHICS_PIPELINE_STATE_DESC &desc) {
    return made<ID3D12PipelineState>("pipeline", IID_ID3D12PipelineState, [&](auto... o) { return d->CreateGraphicsPipelineState(&desc, o...); });
  }
  ID3D12PipelineState *pipeline(const D3D12_COMPUTE_PIPELINE_STATE_DESC &desc) {
    return made<ID3D12PipelineState>("pipeline to compute", IID_ID3D12PipelineState, [&](auto... o) { return d->CreateComputePipelineState(&desc, o...); });
  }
  ID3D12GraphicsCommandList *bundle(auto record) {
    constexpr auto BUNDLE = D3D12_COMMAND_LIST_TYPE_BUNDLE;
    auto *memory = made<ID3D12CommandAllocator>("allocator", IID_ID3D12CommandAllocator, [&](auto... o) { return d->CreateCommandAllocator(BUNDLE, o...); });
    auto *b = made<ID3D12GraphicsCommandList>("bundle", IID_ID3D12GraphicsCommandList, [&](auto... o) { return d->CreateCommandList(0, BUNDLE, memory, nullptr, o...); });
    record(b);
    return must("close a bundle", b->Close()), b;
  }
  // Does what the list has, and waits until it is done. The list is closed then.
  void run() {
    must("close", l->Close());
    ID3D12CommandList *lists[] = {l};
    q->ExecuteCommandLists(1, lists);
    must("signal", q->Signal(f, ++n)), must("wait", f->SetEventOnCompletion(n, nullptr));
  }
};

inline D3D12_RESOURCE_DESC buffer_desc(uint64_t size, D3D12_RESOURCE_FLAGS flags = D3D12_RESOURCE_FLAG_NONE) {
  return {D3D12_RESOURCE_DIMENSION_BUFFER, 0, size, 1, 1, 1, DXGI_FORMAT_UNKNOWN, {1, 0}, D3D12_TEXTURE_LAYOUT_ROW_MAJOR, flags};
}
inline D3D12_RESOURCE_BARRIER change(ID3D12Resource *r, D3D12_RESOURCE_STATES from, D3D12_RESOURCE_STATES to) {
  D3D12_RESOURCE_BARRIER b = {};
  b.Transition = {r, D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES, from, to};
  return b;
}

// The work before is done with what it writes to, and null is all of it.
inline D3D12_RESOURCE_BARRIER written(ID3D12Resource *r) {
  D3D12_RESOURCE_BARRIER b = {};
  b.Type = D3D12_RESOURCE_BARRIER_TYPE_UAV, b.UAV.pResource = r;
  return b;
}

// What all scenes have: a target, and memory to give things to the GPU and to get them back.
template <class W> struct Stage {
  W &w;
  ID3D12Resource *target, *up, *back;
  D3D12_CPU_DESCRIPTOR_HANDLE target_view;
  char *memory;
  uint32_t used = 0;

  explicit Stage(W &way) : w(way) {
    target = w.resource(D3D12_HEAP_TYPE_DEFAULT, {D3D12_RESOURCE_DIMENSION_TEXTURE2D, 0, SIDE, SIDE, 1, 1, FORMAT, {1, 0}, {}, D3D12_RESOURCE_FLAG_ALLOW_RENDER_TARGET}, D3D12_RESOURCE_STATE_RENDER_TARGET);
    up = w.resource(D3D12_HEAP_TYPE_UPLOAD, buffer_desc(1 << 18), D3D12_RESOURCE_STATE_GENERIC_READ);
    back = w.resource(D3D12_HEAP_TYPE_READBACK, buffer_desc(65536), D3D12_RESOURCE_STATE_COPY_DEST);
    auto *views = w.heap(D3D12_DESCRIPTOR_HEAP_TYPE_RTV, 1, false);
    target_view = w.cpu(views, D3D12_DESCRIPTOR_HEAP_TYPE_RTV, 0);
    D3D12_RENDER_TARGET_VIEW_DESC v = {FORMAT, D3D12_RTV_DIMENSION_TEXTURE2D, {}};
    w.d->CreateRenderTargetView(target, &v, target_view);
    memory = static_cast<char *>(w.map(up));
  }
  // The offset of a copy of these bytes in `up`, where anything may begin.
  uint32_t put(const void *data, size_t size) {
    uint32_t at = used;
    memcpy(memory + at, data, size);
    used = uint32_t(at + size + 511) & ~511u;
    return at;
  }
  // Fills one part of an image in the state to be copied to. `texel` gives the color at a place.
  void fill(ID3D12Resource *image, uint32_t subresource, uint32_t width, uint32_t height, uint32_t depth, auto texel) {
    std::vector<uint32_t> rows(PITCH / 4 * height * depth);
    for (uint32_t z = 0; z < depth; z++)
      for (uint32_t y = 0; y < height; y++)
        for (uint32_t x = 0; x < width; x++) rows[(z * height + y) * PITCH / 4 + x] = texel(x, y, z);
    D3D12_TEXTURE_COPY_LOCATION from = {}, to = {};
    from.pResource = up, from.Type = D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT;
    from.PlacedFootprint = {put(rows.data(), rows.size() * 4), {FORMAT, width, height, depth, PITCH}};
    to.pResource = image, to.SubresourceIndex = subresource;
    w.l->CopyTextureRegion(&to, 0, 0, 0, &from, nullptr);
  }
  void barrier(std::initializer_list<D3D12_RESOURCE_BARRIER> all) { w.l->ResourceBarrier(UINT(all.size()), all.begin()); }

  D3D12_GRAPHICS_PIPELINE_STATE_DESC pipeline(ID3D12RootSignature *root, D3D12_SHADER_BYTECODE vertex, D3D12_SHADER_BYTECODE pixel) {
    D3D12_GRAPHICS_PIPELINE_STATE_DESC p = {};
    p.pRootSignature = root, p.VS = vertex, p.PS = pixel;
    for (auto &t : p.BlendState.RenderTarget)
      t = {FALSE, FALSE, D3D12_BLEND_ONE, D3D12_BLEND_ZERO, D3D12_BLEND_OP_ADD, D3D12_BLEND_ONE, D3D12_BLEND_ZERO, D3D12_BLEND_OP_ADD, D3D12_LOGIC_OP_NOOP, 15};
    p.SampleMask = ~0u;
    p.RasterizerState.FillMode = D3D12_FILL_MODE_SOLID;
    p.RasterizerState.CullMode = D3D12_CULL_MODE_NONE;
    p.PrimitiveTopologyType = D3D12_PRIMITIVE_TOPOLOGY_TYPE_TRIANGLE;
    p.NumRenderTargets = 1;
    p.RTVFormats[0] = FORMAT;
    p.SampleDesc.Count = 1;
    return p;
  }
  void begin_drawing() {
    constexpr float GREY_[] = {0.25f, 0.25f, 0.25f, 1};
    D3D12_VIEWPORT viewport = {0, 0, SIDE, SIDE, 0, 1};
    D3D12_RECT all_of_it = {0, 0, SIDE, SIDE};
    w.l->OMSetRenderTargets(1, &target_view, FALSE, nullptr);
    w.l->ClearRenderTargetView(target_view, GREY_, 0, nullptr);
    w.l->RSSetViewports(1, &viewport);
    w.l->RSSetScissorRects(1, &all_of_it);
    w.l->IASetPrimitiveTopology(D3D_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
  }
  Picture finish() { return finish(target, D3D12_RESOURCE_STATE_RENDER_TARGET); }
  Picture finish(ID3D12Resource *picture, D3D12_RESOURCE_STATES state) {
    barrier({change(picture, state, D3D12_RESOURCE_STATE_COPY_SOURCE)});
    D3D12_TEXTURE_COPY_LOCATION from = {}, to = {};
    from.pResource = picture;
    to.pResource = back, to.Type = D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT;
    to.PlacedFootprint.Footprint = {FORMAT, SIDE, SIDE, 1, PITCH};
    w.l->CopyTextureRegion(&to, 0, 0, 0, &from, nullptr);
    w.run();
    Picture p(SIDE * SIDE);
    auto *rows = static_cast<char *>(w.map(back));
    for (uint32_t y = 0; y < SIDE; y++) memcpy(&p[y * SIDE], rows + y * PITCH, SIDE * 4);
    w.unmap(back), w.unmap(up);
    return p;
  }
};
#define BYTES(s) D3D12_SHADER_BYTECODE{s, sizeof s}

// Sixteen squares, each reads another kind of view: through tables, whose descriptors were made elsewhere and
// copied, and straight from the root.
template <class W> Picture views(W &w) {
  Stage s(w);
  constexpr auto VIEWS = D3D12_DESCRIPTOR_HEAP_TYPE_CBV_SRV_UAV;
  constexpr auto SAMPLERS = D3D12_DESCRIPTOR_HEAP_TYPE_SAMPLER;
  auto image = [&](D3D12_RESOURCE_DIMENSION kind, uint32_t width, uint32_t height, uint32_t depth, uint32_t mips) {
    auto *r = w.resource(D3D12_HEAP_TYPE_DEFAULT, {kind, 0, width, height, UINT16(depth), UINT16(mips), FORMAT, {1, 0}, {}, {}}, D3D12_RESOURCE_STATE_COPY_DEST);
    bool volume = kind == D3D12_RESOURCE_DIMENSION_TEXTURE3D;
    for (uint32_t slice = 0; slice < (volume ? 1 : depth); slice++)
      for (uint32_t m = 0; m < mips; m++)
        s.fill(r, slice * mips + m, std::max(width >> m, 1u), std::max(height >> m, 1u), volume ? std::max(depth >> m, 1u) : 1, [&](uint32_t x, uint32_t y, uint32_t z) {
          return 0xff000000 | (x * 16 + m * 5) % 256 | (y * 16 + slice * 40) % 256 << 8 | ((x ^ y) % 2 * 64 + z * 30 + m * 60) % 256 << 16;
        });
    s.barrier({change(r, D3D12_RESOURCE_STATE_COPY_DEST, D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE)});
    return r;
  };
  auto *line = image(D3D12_RESOURCE_DIMENSION_TEXTURE1D, 16, 1, 3, 1);
  auto *flat = image(D3D12_RESOURCE_DIMENSION_TEXTURE2D, 16, 16, 1, 3);
  auto *array = image(D3D12_RESOURCE_DIMENSION_TEXTURE2D, 16, 16, 12, 2);
  auto *volume = image(D3D12_RESOURCE_DIMENSION_TEXTURE3D, 16, 16, 4, 2);

  enum { LINE, LINES, FLAT, ARRAY, VOLUME, FACES, FACES_ARRAY, TYPED, STRUCTURED, RAW, NOTHING, SWIZZLED, SRV_COUNT };
  // Made in another order than the shader has them, in two heaps.
  auto *made = w.heap(VIEWS, 32, false), *seen = w.heap(VIEWS, 64, true);
  auto *made_samplers = w.heap(SAMPLERS, 4, false), *seen_samplers = w.heap(SAMPLERS, 8, true);
  std::vector<D3D12_CPU_DESCRIPTOR_HANDLE> from;
  auto view = [&](uint32_t kind, ID3D12Resource *r, auto fill) {
    D3D12_SHADER_RESOURCE_VIEW_DESC v = {};
    v.Format = FORMAT;
    v.Shader4ComponentMapping = D3D12_DEFAULT_SHADER_4_COMPONENT_MAPPING;
    fill(v);
    w.d->CreateShaderResourceView(r, &v, w.cpu(made, VIEWS, 31 - kind));
  };
  float numbers[64];
  for (int i = 0; i < 64; i++) numbers[i] = float(i % 13) / 16;
  uint32_t bytes[64];
  for (uint32_t i = 0; i < 64; i++) bytes[i] = 0xff000000 | i * 0x030507;
  uint32_t numbers_at = s.put(numbers, sizeof numbers), bytes_at = s.put(bytes, sizeof bytes);
  view(LINE, line, [](auto &v) { v.ViewDimension = D3D12_SRV_DIMENSION_TEXTURE1DARRAY, v.Texture1DArray = {0, 1, 1, 1, 0}; });
  view(LINES, line, [](auto &v) { v.ViewDimension = D3D12_SRV_DIMENSION_TEXTURE1DARRAY, v.Texture1DArray = {0, 1, 0, 3, 0}; });
  view(FLAT, flat, [](auto &v) { v.ViewDimension = D3D12_SRV_DIMENSION_TEXTURE2D, v.Texture2D = {1, 2, 0, 0}; });
  view(ARRAY, array, [](auto &v) { v.ViewDimension = D3D12_SRV_DIMENSION_TEXTURE2DARRAY, v.Texture2DArray = {0, 2, 2, 5, 0, 0}; });
  view(VOLUME, volume, [](auto &v) { v.ViewDimension = D3D12_SRV_DIMENSION_TEXTURE3D, v.Texture3D = {0, 2, 0}; });
  view(FACES, array, [](auto &v) { v.ViewDimension = D3D12_SRV_DIMENSION_TEXTURECUBE, v.TextureCube = {0, 2, 0}; });
  view(FACES_ARRAY, array, [](auto &v) { v.ViewDimension = D3D12_SRV_DIMENSION_TEXTURECUBEARRAY, v.TextureCubeArray = {0, 2, 0, 2, 0}; });
  view(TYPED, s.up, [&](auto &v) { v.ViewDimension = D3D12_SRV_DIMENSION_BUFFER, v.Buffer = {bytes_at / 4 + 3, 32, 0, {}}; });
  view(STRUCTURED, s.up, [&](auto &v) { v.Format = DXGI_FORMAT_UNKNOWN, v.ViewDimension = D3D12_SRV_DIMENSION_BUFFER, v.Buffer = {numbers_at / 16 + 2, 8, 16, {}}; });
  view(RAW, s.up, [&](auto &v) { v.Format = DXGI_FORMAT_R32_TYPELESS, v.ViewDimension = D3D12_SRV_DIMENSION_BUFFER, v.Buffer = {bytes_at / 4 + 4, 32, 0, D3D12_BUFFER_SRV_FLAG_RAW}; });
  view(NOTHING, nullptr, [](auto &v) { v.ViewDimension = D3D12_SRV_DIMENSION_TEXTURE2D, v.Texture2D = {0, 1, 0, 0}; });
  view(SWIZZLED, flat, [](auto &v) {
    v.ViewDimension = D3D12_SRV_DIMENSION_TEXTURE2D, v.Texture2D = {0, 3, 0, 0};
    v.Shader4ComponentMapping = D3D12_ENCODE_SHADER_4_COMPONENT_MAPPING(2, 0, 1, 5); // b r g 1
  });
  // The shader sees them from the sixth descriptor on: the first half in one piece each, the rest as ranges.
  for (uint32_t i = 0; i < SRV_COUNT; i++) from.push_back(w.cpu(made, VIEWS, 31 - i));
  D3D12_CPU_DESCRIPTOR_HANDLE there = w.cpu(seen, VIEWS, 5);
  UINT count = 6;
  w.d->CopyDescriptors(1, &there, &count, 6, from.data(), nullptr, VIEWS);
  for (uint32_t i = 6; i < SRV_COUNT; i++) w.d->CopyDescriptorsSimple(1, w.cpu(seen, VIEWS, 5 + i), from[i], VIEWS);
  float tint[4] = {0.75f, 1, 0.5f, 1}, more[4] = {0.125f, 0, 0.0625f, 0};
  D3D12_CONSTANT_BUFFER_VIEW_DESC constants = {w.address(s.up) + s.put(tint, sizeof tint), 256};
  w.d->CreateConstantBufferView(&constants, w.cpu(seen, VIEWS, 5 + SRV_COUNT));
  D3D12_SAMPLER_DESC sampler = {D3D12_FILTER_MIN_MAG_MIP_POINT, D3D12_TEXTURE_ADDRESS_MODE_WRAP, D3D12_TEXTURE_ADDRESS_MODE_MIRROR, D3D12_TEXTURE_ADDRESS_MODE_CLAMP, 0, 1, D3D12_COMPARISON_FUNC_ALWAYS, {}, 0, 100};
  w.d->CreateSampler(&sampler, w.cpu(made_samplers, SAMPLERS, 0));
  sampler.AddressU = sampler.AddressV = D3D12_TEXTURE_ADDRESS_MODE_BORDER;
  sampler.BorderColor[0] = sampler.BorderColor[3] = 1;
  w.d->CreateSampler(&sampler, w.cpu(made_samplers, SAMPLERS, 1));
  w.d->CopyDescriptorsSimple(2, w.cpu(seen_samplers, SAMPLERS, 3), w.cpu(made_samplers, SAMPLERS, 0), SAMPLERS);

  D3D12_DESCRIPTOR_RANGE ranges[] = {{D3D12_DESCRIPTOR_RANGE_TYPE_SRV, SRV_COUNT, 0, 1, D3D12_DESCRIPTOR_RANGE_OFFSET_APPEND},
                                     {D3D12_DESCRIPTOR_RANGE_TYPE_CBV, 1, 1, 0, D3D12_DESCRIPTOR_RANGE_OFFSET_APPEND},
                                     {D3D12_DESCRIPTOR_RANGE_TYPE_SAMPLER, 2, 0, 0, 0}};
  D3D12_ROOT_PARAMETER p[5] = {};
  p[0].DescriptorTable = {2, ranges}, p[0].ShaderVisibility = D3D12_SHADER_VISIBILITY_PIXEL;
  p[1].DescriptorTable = {1, ranges + 2};
  p[2].ParameterType = D3D12_ROOT_PARAMETER_TYPE_CBV, p[2].Descriptor = {2, 0};
  p[3].ParameterType = D3D12_ROOT_PARAMETER_TYPE_SRV, p[3].Descriptor = {20, 0};
  p[4].ParameterType = D3D12_ROOT_PARAMETER_TYPE_32BIT_CONSTANTS, p[4].Constants = {3, 0, 2};
  auto *root = w.root({5, p, 0, nullptr, D3D12_ROOT_SIGNATURE_FLAG_NONE});
  auto *pipeline = w.pipeline(s.pipeline(root, BYTES(squares_shader), BYTES(views_shader)));

  ID3D12DescriptorHeap *heaps[] = {seen, seen_samplers};
  w.l->SetDescriptorHeaps(2, heaps);
  s.begin_drawing();
  w.l->SetGraphicsRootSignature(root);
  w.l->SetPipelineState(pipeline);
  w.l->SetGraphicsRootDescriptorTable(0, w.gpu(seen, VIEWS, 5));
  w.l->SetGraphicsRootDescriptorTable(1, w.gpu(seen_samplers, SAMPLERS, 3));
  w.l->SetGraphicsRootConstantBufferView(2, w.address(s.up) + s.put(more, sizeof more));
  w.l->SetGraphicsRootShaderResourceView(3, w.address(s.up) + numbers_at + 16);
  w.l->SetGraphicsRoot32BitConstant(4, 4, 0);
  w.l->SetGraphicsRoot32BitConstant(4, 3, 1);
  w.l->DrawInstanced(6, 16, 0, 0);
  return s.finish();
}

// One cube of an image with 6 and with 12 slices, each named as a cube and as an array of one, and read as both.
template <class W> Picture cubes(W &w) {
  Stage s(w);
  constexpr auto VIEWS = D3D12_DESCRIPTOR_HEAP_TYPE_CBV_SRV_UAV;
  auto *seen = w.heap(VIEWS, 4, true);
  for (uint32_t i = 0; i < 2; i++) {
    uint32_t slices = i ? 12 : 6;
    auto *r = w.resource(D3D12_HEAP_TYPE_DEFAULT, {D3D12_RESOURCE_DIMENSION_TEXTURE2D, 0, 16, 16, UINT16(slices), 1, FORMAT, {1, 0}, {}, {}}, D3D12_RESOURCE_STATE_COPY_DEST);
    for (uint32_t slice = 0; slice < slices; slice++)
      s.fill(r, slice, 16, 16, 1, [&](uint32_t x, uint32_t y, uint32_t) { return 0xff000000 | (x * 16 + i * 8) | y * 16 << 8 | slice * 20 << 16; });
    s.barrier({change(r, D3D12_RESOURCE_STATE_COPY_DEST, D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE)});
    D3D12_SHADER_RESOURCE_VIEW_DESC v = {};
    v.Format = FORMAT, v.Shader4ComponentMapping = D3D12_DEFAULT_SHADER_4_COMPONENT_MAPPING;
    v.ViewDimension = D3D12_SRV_DIMENSION_TEXTURECUBE, v.TextureCube = {0, 1, 0};
    w.d->CreateShaderResourceView(r, &v, w.cpu(seen, VIEWS, i * 2));
    v.ViewDimension = D3D12_SRV_DIMENSION_TEXTURECUBEARRAY, v.TextureCubeArray = {0, 1, 0, 1, 0};
    w.d->CreateShaderResourceView(r, &v, w.cpu(seen, VIEWS, i * 2 + 1));
  }
  D3D12_DESCRIPTOR_RANGE ranges[] = {{D3D12_DESCRIPTOR_RANGE_TYPE_SRV, 4, 0, 2, 0}, {D3D12_DESCRIPTOR_RANGE_TYPE_SRV, 4, 0, 3, 0}};
  D3D12_ROOT_PARAMETER p[1] = {};
  p[0].DescriptorTable = {2, ranges};
  D3D12_STATIC_SAMPLER_DESC sampler = {};
  sampler.AddressU = sampler.AddressV = sampler.AddressW = D3D12_TEXTURE_ADDRESS_MODE_WRAP;
  sampler.MaxLOD = 100;
  auto *root = w.root({1, p, 1, &sampler, D3D12_ROOT_SIGNATURE_FLAG_NONE});
  auto *pipeline = w.pipeline(s.pipeline(root, BYTES(squares_shader), BYTES(cubes_shader)));
  w.l->SetDescriptorHeaps(1, &seen);
  s.begin_drawing();
  w.l->SetGraphicsRootSignature(root);
  w.l->SetPipelineState(pipeline);
  w.l->SetGraphicsRootDescriptorTable(0, w.gpu(seen, VIEWS, 0));
  w.l->DrawInstanced(6, 16, 0, 0);
  return s.finish();
}

// Writes to images and buffers in every way, clears parts of them, and makes a picture of it all.
template <class W> Picture compute(W &w) {
  Stage s(w);
  constexpr auto VIEWS = D3D12_DESCRIPTOR_HEAP_TYPE_CBV_SRV_UAV;
  constexpr auto WRITTEN = D3D12_RESOURCE_STATE_UNORDERED_ACCESS, READ = D3D12_RESOURCE_STATE_NON_PIXEL_SHADER_RESOURCE;
  constexpr auto FLAG = D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS;
  auto image = [&](D3D12_RESOURCE_DIMENSION kind, uint32_t side, uint32_t depth, DXGI_FORMAT format) {
    return w.resource(D3D12_HEAP_TYPE_DEFAULT, {kind, 0, side, side, UINT16(depth), 1, format, {1, 0}, {}, FLAG}, WRITTEN);
  };
  auto buffer = [&](uint32_t size) { return w.resource(D3D12_HEAP_TYPE_DEFAULT, buffer_desc(size, FLAG), WRITTEN); };
  auto *slices = image(D3D12_RESOURCE_DIMENSION_TEXTURE2D, 16, 4, FORMAT), *volume = image(D3D12_RESOURCE_DIMENSION_TEXTURE3D, 16, 4, DXGI_FORMAT_R32_UINT);
  auto *picture = image(D3D12_RESOURCE_DIMENSION_TEXTURE2D, SIDE, 1, FORMAT);
  auto *typed = buffer(4096), *structured = buffer(8192), *counter = buffer(8192), *from_root = buffer(1024), *raw = buffer(2048);

  enum { SLICES, VOLUME, TYPED, STRUCTURED, PICTURE, RAW, READ_SLICES, READ_TYPED, READ_COUNTER, CONSTANTS, CLEAR_COUNTER, CLEAR_ROOT, CLEAR_SLICE, COUNT };
  // To clear takes a view in both: the one that shaders see, and one that the processor can read.
  auto *seen = w.heap(VIEWS, COUNT, true), *made = w.heap(VIEWS, COUNT, false);
  auto write = [&](uint32_t i, ID3D12Resource *r, ID3D12Resource *count, DXGI_FORMAT format, D3D12_UAV_DIMENSION kind, auto fill) {
    D3D12_UNORDERED_ACCESS_VIEW_DESC v = {};
    v.Format = format, v.ViewDimension = kind;
    fill(v);
    for (auto *h : {seen, made}) w.d->CreateUnorderedAccessView(r, count, &v, w.cpu(h, VIEWS, i));
  };
  auto read = [&](uint32_t i, ID3D12Resource *r, DXGI_FORMAT format, D3D12_SRV_DIMENSION kind, auto fill) {
    D3D12_SHADER_RESOURCE_VIEW_DESC v = {};
    v.Format = format, v.ViewDimension = kind, v.Shader4ComponentMapping = D3D12_DEFAULT_SHADER_4_COMPONENT_MAPPING;
    fill(v);
    w.d->CreateShaderResourceView(r, &v, w.cpu(seen, VIEWS, i));
  };
  constexpr auto BYTES_ = DXGI_FORMAT_R32_TYPELESS;
  constexpr auto OF_BYTES = D3D12_BUFFER_UAV_FLAG_RAW;
  constexpr auto BUFFER = D3D12_UAV_DIMENSION_BUFFER;
  write(SLICES, slices, nullptr, FORMAT, D3D12_UAV_DIMENSION_TEXTURE2DARRAY, [](auto &v) { v.Texture2DArray = {0, 1, 2, 0}; });
  write(VOLUME, volume, nullptr, DXGI_FORMAT_R32_UINT, D3D12_UAV_DIMENSION_TEXTURE3D, [](auto &v) { v.Texture3D = {0, 0, 4}; });
  write(TYPED, typed, nullptr, FORMAT, BUFFER, [](auto &v) { v.Buffer = {64, 256, 0, 0, {}}; });
  write(STRUCTURED, structured, counter, DXGI_FORMAT_UNKNOWN, BUFFER, [](auto &v) { v.Buffer = {16, 256, 16, 4096, {}}; });
  write(PICTURE, picture, nullptr, FORMAT, D3D12_UAV_DIMENSION_TEXTURE2D, [](auto &) {});
  write(RAW, raw, nullptr, BYTES_, BUFFER, [](auto &v) { v.Buffer = {64, 256, 0, 0, OF_BYTES}; });
  write(CLEAR_COUNTER, counter, nullptr, BYTES_, BUFFER, [](auto &v) { v.Buffer = {1024, 4, 0, 0, OF_BYTES}; });
  write(CLEAR_ROOT, from_root, nullptr, BYTES_, BUFFER, [](auto &v) { v.Buffer = {0, 256, 0, 0, OF_BYTES}; });
  write(CLEAR_SLICE, slices, nullptr, FORMAT, D3D12_UAV_DIMENSION_TEXTURE2DARRAY, [](auto &v) { v.Texture2DArray = {0, 3, 1, 0}; });
  read(READ_SLICES, slices, FORMAT, D3D12_SRV_DIMENSION_TEXTURE2DARRAY, [](auto &v) { v.Texture2DArray = {0, 1, 0, 4, 0, 0}; });
  read(READ_TYPED, typed, FORMAT, D3D12_SRV_DIMENSION_BUFFER, [](auto &v) { v.Buffer = {64, 256, 0, {}}; });
  read(READ_COUNTER, counter, BYTES_, D3D12_SRV_DIMENSION_BUFFER, [](auto &v) { v.Buffer = {1024, 4, 0, D3D12_BUFFER_SRV_FLAG_RAW}; });
  float tint[4] = {1, 0.75f, 0.5f, 1}, more[4] = {0.125f, 0.625f, 0.25f, 1}, numbers[16];
  for (int i = 0; i < 16; i++) numbers[i] = float(i * 5 % 16) / 16;
  D3D12_CONSTANT_BUFFER_VIEW_DESC constants = {w.address(s.up) + s.put(tint, sizeof tint), 256};
  w.d->CreateConstantBufferView(&constants, w.cpu(seen, VIEWS, CONSTANTS));

  D3D12_DESCRIPTOR_RANGE ranges[] = {{D3D12_DESCRIPTOR_RANGE_TYPE_UAV, 6, 0, 1, D3D12_DESCRIPTOR_RANGE_OFFSET_APPEND},
                                     {D3D12_DESCRIPTOR_RANGE_TYPE_SRV, 3, 0, 4, D3D12_DESCRIPTOR_RANGE_OFFSET_APPEND},
                                     {D3D12_DESCRIPTOR_RANGE_TYPE_CBV, 1, 1, 0, D3D12_DESCRIPTOR_RANGE_OFFSET_APPEND}};
  D3D12_ROOT_PARAMETER p[5] = {};
  p[0].DescriptorTable = {3, ranges};
  p[1].ParameterType = D3D12_ROOT_PARAMETER_TYPE_CBV, p[1].Descriptor = {2, 0};
  p[2].ParameterType = D3D12_ROOT_PARAMETER_TYPE_SRV, p[2].Descriptor = {20, 0};
  p[3].ParameterType = D3D12_ROOT_PARAMETER_TYPE_UAV, p[3].Descriptor = {0, 0};
  p[4].ParameterType = D3D12_ROOT_PARAMETER_TYPE_32BIT_CONSTANTS, p[4].Constants = {3, 0, 2};
  auto *root = w.root({5, p, 0, nullptr, D3D12_ROOT_SIGNATURE_FLAG_NONE});
  auto *writes = w.pipeline(D3D12_COMPUTE_PIPELINE_STATE_DESC{root, BYTES(writes_shader), 0, {}, {}});
  auto *gathers = w.pipeline(D3D12_COMPUTE_PIPELINE_STATE_DESC{root, BYTES(gathers_shader), 0, {}, {}});

  w.l->SetDescriptorHeaps(1, &seen);
  auto clear = [&](uint32_t i, ID3D12Resource *r, UINT value) {
    UINT values[4] = {value, 1, 2, 3};
    w.l->ClearUnorderedAccessViewUint(w.gpu(seen, VIEWS, i), w.cpu(made, VIEWS, i), r, values, 0, nullptr);
  };
  clear(CLEAR_COUNTER, counter, 5), clear(CLEAR_ROOT, from_root, 0xff204080), clear(RAW, raw, 0xffa05010);
  float background[4] = {0.5f, 0.25f, 0, 1}, color[4] = {0.25f, 1, 0.75f, 1};
  D3D12_RECT parts[] = {{2, 3, 7, 12}, {9, 1, 15, 6}};
  auto clear_slice = [&](const float *values, UINT count, const D3D12_RECT *r) {
    w.l->ClearUnorderedAccessViewFloat(w.gpu(seen, VIEWS, CLEAR_SLICE), w.cpu(made, VIEWS, CLEAR_SLICE), slices, values, count, r);
  };
  clear_slice(background, 0, nullptr);
  s.barrier({written(slices), written(nullptr)});
  clear_slice(color, 2, parts);
  s.barrier({written(counter), written(from_root), written(slices)});

  w.l->SetComputeRootSignature(root);
  w.l->SetComputeRootDescriptorTable(0, w.gpu(seen, VIEWS, 0));
  w.l->SetComputeRootConstantBufferView(1, w.address(s.up) + s.put(more, sizeof more));
  w.l->SetComputeRootShaderResourceView(2, w.address(s.up) + s.put(numbers, sizeof numbers));
  w.l->SetComputeRootUnorderedAccessView(3, w.address(from_root));
  UINT four_three[] = {4, 2};
  w.l->SetComputeRoot32BitConstants(4, 2, four_three, 0);
  w.l->SetComputeRoot32BitConstant(4, 3, 1);
  w.l->SetPipelineState(writes);
  w.l->Dispatch(4, 4, 1);
  s.barrier({change(slices, WRITTEN, READ), written(volume), change(typed, WRITTEN, READ), change(counter, WRITTEN, READ), written(structured), written(from_root)});
  w.l->SetPipelineState(gathers);
  w.l->Dispatch(8, 8, 1);
  return s.finish(picture, WRITTEN);
}

// Tests and writes depth and stencil, also without a target, and shows what was written while it is still tested.
template <class W> Picture depth(W &w) {
  Stage s(w);
  constexpr auto VIEWS = D3D12_DESCRIPTOR_HEAP_TYPE_CBV_SRV_UAV, DEPTHS = D3D12_DESCRIPTOR_HEAP_TYPE_DSV;
  constexpr auto WRITTEN = D3D12_RESOURCE_STATE_DEPTH_WRITE;
  const auto READ = D3D12_RESOURCE_STATE_DEPTH_READ | D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE;
  constexpr auto DEPTH = D3D12_CLEAR_FLAG_DEPTH, STENCIL = D3D12_CLEAR_FLAG_STENCIL;
  D3D12_CLEAR_VALUE first = {DXGI_FORMAT_D32_FLOAT_S8X24_UINT, {}}, first_of_slices = {DXGI_FORMAT_D32_FLOAT, {}};
  first.DepthStencil = {0.75f, 3}, first_of_slices.DepthStencil = {1, 0};
  auto image = [&](uint32_t side, uint32_t slices, DXGI_FORMAT format, const D3D12_CLEAR_VALUE &c) {
    return w.resource(D3D12_HEAP_TYPE_DEFAULT, {D3D12_RESOURCE_DIMENSION_TEXTURE2D, 0, side, side, UINT16(slices), 1, format, {1, 0}, {}, D3D12_RESOURCE_FLAG_ALLOW_DEPTH_STENCIL}, WRITTEN, &c);
  };
  auto *both = image(SIDE, 1, DXGI_FORMAT_R32G8X24_TYPELESS, first), *slices = image(SIDE / 2, 3, DXGI_FORMAT_R32_TYPELESS, first_of_slices);
  enum { BOTH, ONLY_READ, ALL_SLICES, LAST_SLICE, COUNT };
  auto *targets = w.heap(DEPTHS, COUNT, false), *seen = w.heap(VIEWS, 3, true);
  auto target = [&](uint32_t i) { return w.cpu(targets, DEPTHS, i); };
  D3D12_DEPTH_STENCIL_VIEW_DESC t = {DXGI_FORMAT_D32_FLOAT_S8X24_UINT, D3D12_DSV_DIMENSION_TEXTURE2D, {}, {}};
  w.d->CreateDepthStencilView(both, &t, target(BOTH));
  t.Flags = D3D12_DSV_FLAG_READ_ONLY_DEPTH | D3D12_DSV_FLAG_READ_ONLY_STENCIL;
  w.d->CreateDepthStencilView(both, &t, target(ONLY_READ));
  t = {DXGI_FORMAT_D32_FLOAT, D3D12_DSV_DIMENSION_TEXTURE2DARRAY, {}, {}};
  t.Texture2DArray = {0, 0, 3}, w.d->CreateDepthStencilView(slices, &t, target(ALL_SLICES));
  t.Texture2DArray = {0, 2, 1}, w.d->CreateDepthStencilView(slices, &t, target(LAST_SLICE));
  D3D12_SHADER_RESOURCE_VIEW_DESC v = {DXGI_FORMAT_R32_FLOAT_X8X24_TYPELESS, D3D12_SRV_DIMENSION_TEXTURE2D, D3D12_DEFAULT_SHADER_4_COMPONENT_MAPPING, {}};
  v.Texture2D = {0, 1, 0, 0}, w.d->CreateShaderResourceView(both, &v, w.cpu(seen, VIEWS, 0));
  v.Format = DXGI_FORMAT_X32_TYPELESS_G8X24_UINT, v.Texture2D.PlaneSlice = 1;
  w.d->CreateShaderResourceView(both, &v, w.cpu(seen, VIEWS, 1));
  v.Format = DXGI_FORMAT_R32_FLOAT, v.ViewDimension = D3D12_SRV_DIMENSION_TEXTURE2DARRAY, v.Texture2DArray = {0, 1, 0, 3, 0, 0};
  w.d->CreateShaderResourceView(slices, &v, w.cpu(seen, VIEWS, 2));

  D3D12_DESCRIPTOR_RANGE range = {D3D12_DESCRIPTOR_RANGE_TYPE_SRV, 3, 0, 5, 0};
  D3D12_ROOT_PARAMETER p = {};
  p.DescriptorTable = {1, &range};
  auto *root = w.root({1, &p, 0, nullptr, D3D12_ROOT_SIGNATURE_FLAG_NONE});
  auto slopes = s.pipeline(root, BYTES(slopes_shader), BYTES(colored_shader));
  slopes.DSVFormat = DXGI_FORMAT_D32_FLOAT_S8X24_UINT;
  slopes.DepthStencilState = {TRUE, D3D12_DEPTH_WRITE_MASK_ALL, D3D12_COMPARISON_FUNC_LESS, TRUE, 0xff, 0x0f,
                              {D3D12_STENCIL_OP_KEEP, D3D12_STENCIL_OP_INCR_SAT, D3D12_STENCIL_OP_INCR, D3D12_COMPARISON_FUNC_NOT_EQUAL},
                              {D3D12_STENCIL_OP_KEEP, D3D12_STENCIL_OP_KEEP, D3D12_STENCIL_OP_INVERT, D3D12_COMPARISON_FUNC_NOT_EQUAL}};
  auto *write = w.pipeline(slopes);
  auto only_depth = s.pipeline(root, BYTES(slopes_shader), {});
  only_depth.NumRenderTargets = 0, only_depth.RTVFormats[0] = DXGI_FORMAT_UNKNOWN;
  only_depth.DSVFormat = DXGI_FORMAT_D32_FLOAT;
  only_depth.DepthStencilState = {TRUE, D3D12_DEPTH_WRITE_MASK_ALL, D3D12_COMPARISON_FUNC_LESS_EQUAL, FALSE, 0, 0,
                                  {D3D12_STENCIL_OP_KEEP, D3D12_STENCIL_OP_KEEP, D3D12_STENCIL_OP_KEEP, D3D12_COMPARISON_FUNC_ALWAYS},
                                  {D3D12_STENCIL_OP_KEEP, D3D12_STENCIL_OP_KEEP, D3D12_STENCIL_OP_KEEP, D3D12_COMPARISON_FUNC_ALWAYS}};
  auto *shadow = w.pipeline(only_depth);
  auto show = s.pipeline(root, BYTES(whole_shader), BYTES(sees_depth_shader));
  show.DSVFormat = slopes.DSVFormat;
  show.DepthStencilState = {TRUE, D3D12_DEPTH_WRITE_MASK_ZERO, D3D12_COMPARISON_FUNC_LESS, TRUE, 0x0f, 0,
                            {D3D12_STENCIL_OP_KEEP, D3D12_STENCIL_OP_KEEP, D3D12_STENCIL_OP_KEEP, D3D12_COMPARISON_FUNC_LESS_EQUAL},
                            {D3D12_STENCIL_OP_KEEP, D3D12_STENCIL_OP_KEEP, D3D12_STENCIL_OP_KEEP, D3D12_COMPARISON_FUNC_LESS_EQUAL}};
  auto *read = w.pipeline(show);

  s.begin_drawing();
  D3D12_RECT nearer[] = {{20, 4, 40, 20}}, marked[] = {{4, 24, 30, 44}, {40, 40, 60, 60}}, corner[] = {{2, 2, 12, 20}};
  w.l->ClearDepthStencilView(target(BOTH), DEPTH | STENCIL, 0.75f, 3, 0, nullptr);
  w.l->ClearDepthStencilView(target(BOTH), DEPTH, 0.375f, 99, 1, nearer);
  w.l->ClearDepthStencilView(target(BOTH), STENCIL, 0.0625f, 7, 2, marked);
  w.l->ClearDepthStencilView(target(ALL_SLICES), DEPTH, 1, 0, 0, nullptr);
  w.l->ClearDepthStencilView(target(LAST_SLICE), DEPTH, 0.25f, 0, 1, corner);
  w.l->SetGraphicsRootSignature(root);
  auto at = target(BOTH);
  w.l->OMSetRenderTargets(1, &s.target_view, FALSE, &at);
  w.l->OMSetStencilRef(7);
  w.l->SetPipelineState(write);
  w.l->DrawInstanced(3, 16, 0, 0);

  D3D12_VIEWPORT half = {0, 0, SIDE / 2, SIDE / 2, 0.125f, 0.875f};
  at = target(LAST_SLICE);
  w.l->OMSetRenderTargets(0, nullptr, FALSE, &at);
  w.l->RSSetViewports(1, &half);
  w.l->SetPipelineState(shadow);
  w.l->DrawInstanced(3, 5, 0, 0);

  s.barrier({change(both, WRITTEN, READ), change(slices, WRITTEN, D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE)});
  D3D12_VIEWPORT all = {0, 0, SIDE, SIDE, 0, 1};
  D3D12_RECT right = {SIDE / 2, 0, SIDE, SIDE};
  at = target(ONLY_READ);
  w.l->OMSetRenderTargets(1, &s.target_view, FALSE, &at);
  w.l->RSSetViewports(1, &all);
  w.l->RSSetScissorRects(1, &right);
  w.l->SetDescriptorHeaps(1, &seen);
  w.l->SetGraphicsRootDescriptorTable(0, w.gpu(seen, VIEWS, 0));
  w.l->OMSetStencilRef(4);
  w.l->SetPipelineState(read);
  w.l->DrawInstanced(3, 1, 0, 0);
  return s.finish();
}

// Grids as lists and strips of triangles, with indices of both sizes, and buffers that move on with the instances.
template <class W> Picture indexed(W &w) {
  Stage s(w);
  constexpr uint32_t WIDE = 5; // points in a row
  struct Point {
    float place[2];
    uint32_t color;
  } points[WIDE * WIDE];
  for (uint32_t i = 0; i < WIDE * WIDE; i++) points[i] = {{float(i % WIDE) / 4, float(i / WIDE) / 4}, 0xff000000 | i * 9 | (255 - i * 7) << 8 | i * 37 % 256 << 16};
  float places[][3] = {{9, 9, 9}, {-0.95f, 0.05f, 0.6f}, {-0.3f, 0.1f, 0.55f}, {0.3f, 0.2f, 0.65f}, {-0.9f, -0.95f, 0.85f}, {0.05f, -0.9f, 0.8f}};
  float tints[][4] = {{9, 9, 9, 9}, {1, 0.75f, 0.5f, 1}, {0.5f, 1, 0.75f, 1}, {0.75f, 0.5f, 1, 1}, {1, 1, 0.25f, 1}, {0.25f, 1, 1, 1}};
  // A program may count from another point, also from before the first.
  constexpr int BEFORE = 5;
  std::vector<uint16_t> list(4, 9999), strip;
  std::vector<uint32_t> long_strip;
  for (uint32_t y = 0; y + 1 < WIDE; y++) {
    for (uint32_t x = 0; x < WIDE; x++) {
      uint32_t at = y * WIDE + x;
      if (x + 1 < WIDE && (x + y) % 4 != 3)
        for (uint32_t i : {at, at + WIDE, at + 1, at + 1, at + WIDE, at + WIDE + 1}) list.push_back(uint16_t(i + BEFORE));
      strip.push_back(uint16_t(at)), strip.push_back(uint16_t(at + WIDE));
      long_strip.push_back(at + 1000000), long_strip.push_back(at + WIDE + 1000000);
      if (x == y) strip.push_back(0xffff), long_strip.push_back(~0u);
    }
    strip.push_back(0xffff), long_strip.push_back(~0u);
  }
  uint64_t start = w.address(s.up);
  auto buffer = [&](const auto &data, size_t bytes, size_t stride) { return D3D12_VERTEX_BUFFER_VIEW{start + s.put(data, bytes), UINT(bytes), UINT(stride)}; };
  D3D12_VERTEX_BUFFER_VIEW buffers[] = {buffer(points, sizeof points, sizeof *points), buffer(places, sizeof places, sizeof *places), buffer(tints, sizeof tints, sizeof *tints)};
  auto indices = [&](const auto &data, DXGI_FORMAT format) {
    uint32_t bytes = uint32_t(data.size() * sizeof data[0]);
    return D3D12_INDEX_BUFFER_VIEW{start + s.put(data.data(), bytes), bytes, format};
  };
  auto of_list = indices(list, DXGI_FORMAT_R16_UINT), of_strip = indices(strip, DXGI_FORMAT_R16_UINT), of_long_strip = indices(long_strip, DXGI_FORMAT_R32_UINT);

  D3D12_INPUT_ELEMENT_DESC elements[] = {{"PLACE", 0, DXGI_FORMAT_R32G32_FLOAT, 0, 0, D3D12_INPUT_CLASSIFICATION_PER_VERTEX_DATA, 0},
                                         {"COLOR", 0, DXGI_FORMAT_R8G8B8A8_UNORM, 0, 8, D3D12_INPUT_CLASSIFICATION_PER_VERTEX_DATA, 0},
                                         {"EACH", 0, DXGI_FORMAT_R32G32B32_FLOAT, 1, 0, D3D12_INPUT_CLASSIFICATION_PER_INSTANCE_DATA, 1},
                                         {"TINT", 0, DXGI_FORMAT_R32G32B32A32_FLOAT, 2, 0, D3D12_INPUT_CLASSIFICATION_PER_INSTANCE_DATA, 2}};
  auto *root = w.root({0, nullptr, 0, nullptr, D3D12_ROOT_SIGNATURE_FLAG_ALLOW_INPUT_ASSEMBLER_INPUT_LAYOUT});
  auto desc = s.pipeline(root, BYTES(corners_shader), BYTES(mixed_shader));
  desc.InputLayout = {elements, 4};
  auto *whole = w.pipeline(desc);
  desc.IBStripCutValue = D3D12_INDEX_BUFFER_STRIP_CUT_VALUE_0xFFFF;
  auto *cut = w.pipeline(desc);
  desc.IBStripCutValue = D3D12_INDEX_BUFFER_STRIP_CUT_VALUE_0xFFFFFFFF;
  auto *long_cut = w.pipeline(desc);

  s.begin_drawing();
  w.l->SetGraphicsRootSignature(root);
  w.l->IASetVertexBuffers(0, 3, buffers);
  w.l->IASetIndexBuffer(&of_list);
  w.l->SetPipelineState(whole);
  w.l->DrawIndexedInstanced(UINT(list.size()) - 4, 3, 4, -BEFORE, 1);
  w.l->IASetPrimitiveTopology(D3D_PRIMITIVE_TOPOLOGY_TRIANGLESTRIP);
  w.l->IASetIndexBuffer(&of_strip);
  w.l->SetPipelineState(cut);
  w.l->DrawIndexedInstanced(UINT(strip.size()), 1, 0, 0, 4);
  w.l->IASetIndexBuffer(&of_long_strip);
  w.l->SetPipelineState(long_cut);
  w.l->DrawIndexedInstanced(UINT(long_strip.size()), 1, 0, -1000000, 5);
  return s.finish();
}

// Puts a picture together of copies alone: of images, parts of them, buffers, and what was drawn with several samples.
// `regions`: resolves a part too. Observed: the runtime refuses that if the driver has no sample positions of a
// program's own, and vkd3d-proton has none.
template <class W> Picture copies(W &w, bool regions) {
  Stage s(w);
  constexpr uint32_t HALF = SIDE / 2;
  constexpr auto TO = D3D12_RESOURCE_STATE_COPY_DEST, FROM = D3D12_RESOURCE_STATE_COPY_SOURCE, TARGET = D3D12_RESOURCE_STATE_RENDER_TARGET;
  constexpr auto RESOLVED = D3D12_RESOURCE_STATE_RESOLVE_DEST, RESOLVE = D3D12_RESOURCE_STATE_RESOLVE_SOURCE;
  auto image = [&](uint32_t side, uint32_t slices, uint32_t mips, uint32_t samples, D3D12_RESOURCE_STATES state) {
    auto flag = state == TO ? D3D12_RESOURCE_FLAG_NONE : D3D12_RESOURCE_FLAG_ALLOW_RENDER_TARGET;
    return w.resource(D3D12_HEAP_TYPE_DEFAULT, {D3D12_RESOURCE_DIMENSION_TEXTURE2D, 0, side, side, UINT16(slices), UINT16(mips), FORMAT, {samples, 0}, {}, flag}, state);
  };
  auto *first = image(16, 2, 2, 1, TO), *second = image(16, 2, 2, 1, TO);
  auto *drawn = image(HALF, 1, 1, 4, TARGET), *whole = image(HALF, 1, 1, 1, RESOLVED), *part = image(HALF, 1, 1, 1, TARGET);
  auto *bytes = w.resource(D3D12_HEAP_TYPE_DEFAULT, buffer_desc(8192), TO), *more_bytes = w.resource(D3D12_HEAP_TYPE_DEFAULT, buffer_desc(8192), TO);
  for (uint32_t i = 0; i < 4; i++)
    s.fill(first, i, 16 >> i % 2, 16 >> i % 2, 1, [&](uint32_t x, uint32_t y, uint32_t) { return 0xff000000 | x * 16 | y * 16 << 8 | i * 80 << 16; });
  s.barrier({change(first, TO, FROM)});
  w.l->CopyResource(second, first);
  s.barrier({change(second, TO, FROM)});

  auto *views = w.heap(D3D12_DESCRIPTOR_HEAP_TYPE_RTV, 2, false);
  auto drawn_view = w.cpu(views, D3D12_DESCRIPTOR_HEAP_TYPE_RTV, 0), part_view = w.cpu(views, D3D12_DESCRIPTOR_HEAP_TYPE_RTV, 1);
  D3D12_RENDER_TARGET_VIEW_DESC v = {FORMAT, D3D12_RTV_DIMENSION_TEXTURE2DMS, {}};
  w.d->CreateRenderTargetView(drawn, &v, drawn_view);
  v.ViewDimension = D3D12_RTV_DIMENSION_TEXTURE2D;
  w.d->CreateRenderTargetView(part, &v, part_view);
  auto *root = w.root({0, nullptr, 0, nullptr, D3D12_ROOT_SIGNATURE_FLAG_NONE});
  auto desc = s.pipeline(root, BYTES(slopes_shader), BYTES(colored_shader));
  desc.SampleDesc.Count = 4;
  auto *pipeline = w.pipeline(desc);
  s.begin_drawing();
  constexpr float BLUE[] = {0, 0, 0.5f, 1}, RED[] = {0.5f, 0, 0, 1};
  D3D12_VIEWPORT viewport = {0, 0, HALF, HALF, 0, 1};
  w.l->DiscardResource(drawn, nullptr);
  w.l->OMSetRenderTargets(1, &drawn_view, FALSE, nullptr);
  w.l->ClearRenderTargetView(drawn_view, BLUE, 0, nullptr);
  w.l->RSSetViewports(1, &viewport);
  w.l->SetGraphicsRootSignature(root);
  w.l->SetPipelineState(pipeline);
  w.l->DrawInstanced(3, 7, 0, 0);
  D3D12_RECT everything = {0, 0, HALF, HALF}, some = {4, 2, 20, 26};
  D3D12_DISCARD_REGION region = {1, &everything, 0, 1};
  w.l->DiscardResource(part, &region);
  w.l->ClearRenderTargetView(part_view, RED, 0, nullptr);
  s.barrier({change(drawn, TARGET, RESOLVE), change(part, TARGET, RESOLVED)});
  w.l->ResolveSubresource(whole, 0, drawn, 0, FORMAT);
  if (regions) w.l->ResolveSubresourceRegion(part, 0, 9, 5, drawn, 0, &some, FORMAT, D3D12_RESOLVE_MODE_AVERAGE);

  // Rows of an image in a buffer, which goes through two others, and is changed in two places.
  uint32_t rows[HALF / 2 * PITCH / 4];
  for (uint32_t i = 0; i < HALF / 2 * PITCH / 4; i++) rows[i] = 0xff000000 | (i % 64 * 8) % 256 | i / 64 * 16 << 8;
  w.l->CopyBufferRegion(bytes, 1024, s.up, s.put(rows, sizeof rows), sizeof rows);
  s.barrier({change(bytes, TO, FROM)});
  w.l->CopyResource(more_bytes, bytes);
  s.barrier({change(more_bytes, TO, FROM), change(more_bytes, FROM, TO)});
  D3D12_WRITEBUFFERIMMEDIATE_PARAMETER two[] = {{w.address(more_bytes) + 1024 + 5 * PITCH + 12, 0xffffffff}, {w.address(more_bytes) + 1024 + 6 * PITCH + 20, 0xff00ffff}};
  w.l->WriteBufferImmediate(2, two, nullptr);

  s.barrier({change(whole, RESOLVED, FROM), change(part, RESOLVED, FROM), change(more_bytes, TO, FROM), change(s.target, TARGET, TO)});
  D3D12_TEXTURE_COPY_LOCATION to = {}, from = {};
  to.pResource = s.target;
  auto copy = [&](ID3D12Resource *r, uint32_t subresource, uint32_t x, uint32_t y, const D3D12_BOX *box) {
    from.pResource = r, from.SubresourceIndex = subresource;
    w.l->CopyTextureRegion(&to, x, y, 0, &from, box);
  };
  copy(whole, 0, 0, 0, nullptr);
  copy(part, 0, HALF, 0, nullptr);
  D3D12_BOX inside = {3, 2, 0, 14, 11, 1};
  copy(second, 0, 0, HALF, nullptr), copy(second, 1, 16, HALF, nullptr), copy(second, 2, 1, HALF + 17, &inside), copy(second, 3, 16, HALF + 16, nullptr);
  from = {};
  from.pResource = more_bytes, from.Type = D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT, from.PlacedFootprint = {1024, {FORMAT, HALF, HALF / 2, 1, PITCH}};
  w.l->CopyTextureRegion(&to, HALF, HALF, 0, &from, nullptr);
  return s.finish(s.target, TO);
}

// Counts what is drawn, and draws or not as the counts say. The corner at the top left shows the numbers.
// `apart`: with no condition for a moment before each, which vkd3d-proton itself needs: see set_predication in core.cpp.
template <class W> Picture queries(W &w, bool apart) {
  Stage s(w);
  constexpr auto TO = D3D12_RESOURCE_STATE_COPY_DEST, FROM = D3D12_RESOURCE_STATE_COPY_SOURCE;
  constexpr uint32_t STATISTICS = 512; // where they are in the buffer
  auto *counts = w.queries(D3D12_QUERY_HEAP_TYPE_OCCLUSION, 6), *statistics = w.queries(D3D12_QUERY_HEAP_TYPE_PIPELINE_STATISTICS, 2);
  auto *numbers = w.resource(D3D12_HEAP_TYPE_DEFAULT, buffer_desc(1024), TO);
  auto *root = w.root({0, nullptr, 0, nullptr, D3D12_ROOT_SIGNATURE_FLAG_NONE});
  auto *pipeline = w.pipeline(s.pipeline(root, BYTES(slopes_shader), BYTES(colored_shader)));
  s.begin_drawing();
  w.l->SetGraphicsRootSignature(root);
  w.l->SetPipelineState(pipeline);
  // The first triangle covers all of `some`.
  D3D12_RECT some = {38, 26, 48, 36}, nothing = {0, 0, 0, 0}, all = {0, 0, SIDE, SIDE};
  auto count = [&](D3D12_QUERY_TYPE type, uint32_t i, const D3D12_RECT &where) {
    w.l->RSSetScissorRects(1, &where);
    w.l->BeginQuery(counts, type, i), w.l->DrawInstanced(3, 1, 0, 0), w.l->EndQuery(counts, type, i);
  };
  count(D3D12_QUERY_TYPE_OCCLUSION, 2, some), count(D3D12_QUERY_TYPE_OCCLUSION, 3, nothing);
  count(D3D12_QUERY_TYPE_BINARY_OCCLUSION, 4, some), count(D3D12_QUERY_TYPE_BINARY_OCCLUSION, 5, nothing);
  w.l->BeginQuery(statistics, D3D12_QUERY_TYPE_PIPELINE_STATISTICS, 1);
  w.l->DrawInstanced(3, 5, 0, 2), w.l->DrawInstanced(6, 1, 0, 0);
  w.l->EndQuery(statistics, D3D12_QUERY_TYPE_PIPELINE_STATISTICS, 1);
  w.l->ResolveQueryData(counts, D3D12_QUERY_TYPE_OCCLUSION, 2, 2, numbers, 0);
  w.l->ResolveQueryData(counts, D3D12_QUERY_TYPE_BINARY_OCCLUSION, 4, 2, numbers, 16);
  w.l->ResolveQueryData(statistics, D3D12_QUERY_TYPE_PIPELINE_STATISTICS, 1, 1, numbers, STATISTICS);

  s.barrier({change(numbers, TO, D3D12_RESOURCE_STATE_PREDICATION)});
  w.l->RSSetScissorRects(1, &all);
  // Two places for each count: the left one is not drawn if it is 0, the right one if it is not.
  for (uint32_t i = 0; i < 8; i++) {
    D3D12_VIEWPORT place = {float(i % 4 * 16), float(i / 4 * 32), 16, 32, 0, 1};
    w.l->RSSetViewports(1, &place);
    if (apart) w.l->SetPredication(nullptr, 0, D3D12_PREDICATION_OP_EQUAL_ZERO);
    w.l->SetPredication(numbers, i / 2 * 8, i % 2 ? D3D12_PREDICATION_OP_NOT_EQUAL_ZERO : D3D12_PREDICATION_OP_EQUAL_ZERO);
    w.l->DrawInstanced(3, 12, 0, i + 1);
  }
  w.l->SetPredication(nullptr, 0, D3D12_PREDICATION_OP_EQUAL_ZERO);
  D3D12_VIEWPORT middle = {8, 8, 48, 48, 0, 1};
  w.l->RSSetViewports(1, &middle);
  w.l->DrawInstanced(3, 2, 0, 1);

  s.barrier({change(numbers, D3D12_RESOURCE_STATE_PREDICATION, FROM), change(s.target, D3D12_RESOURCE_STATE_RENDER_TARGET, TO)});
  D3D12_TEXTURE_COPY_LOCATION to = {}, from = {};
  to.pResource = s.target, from.pResource = numbers, from.Type = D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT;
  from.PlacedFootprint = {0, {FORMAT, 8, 1, 1, PITCH}};
  w.l->CopyTextureRegion(&to, 0, 0, 0, &from, nullptr);
  from.PlacedFootprint = {STATISTICS, {FORMAT, 4, 1, 1, PITCH}}; // vertices and triangles; of the rest a GPU may do more or less
  w.l->CopyTextureRegion(&to, 0, 1, 0, &from, nullptr);
  Picture p = s.finish(s.target, TO);
  constexpr uint32_t COUNTS[] = {100, 0, 0, 0, 1, 0, 0, 0}, VERTICES[] = {21, 0, 7, 0};
  if (memcmp(&p[0], COUNTS, sizeof COUNTS) || memcmp(&p[SIDE], VERTICES, sizeof VERTICES))
    printf("FAILED: %u and %u drawn, %u and %u, %u vertices, %u triangles\n", p[0], p[2], p[4], p[6], p[SIDE], p[SIDE + 2]), fflush(stdout), exit(1);
  return p;
}

// Memory first, and then what is in it: two buffers side by side, two images one after the other at the same place,
// and two small ones where only small ones may be. A quarter of the picture for each.
template <class W> Picture placed(W &w) {
  Stage s(w);
  constexpr auto TO = D3D12_RESOURCE_STATE_COPY_DEST, FROM = D3D12_RESOURCE_STATE_COPY_SOURCE, TARGET = D3D12_RESOURCE_STATE_RENDER_TARGET;
  constexpr uint32_t HALF = SIDE / 2;
  auto image = [](uint32_t width, uint64_t alignment, D3D12_RESOURCE_FLAGS flags) {
    return D3D12_RESOURCE_DESC{D3D12_RESOURCE_DIMENSION_TEXTURE2D, alignment, width, HALF, 1, 1, FORMAT, {1, 0}, {}, flags};
  };
  auto *seen = w.memory(D3D12_HEAP_TYPE_UPLOAD, 4 * 65536), *hidden = w.memory(D3D12_HEAP_TYPE_DEFAULT, 8 * 65536);
  ID3D12Resource *buffers[2];
  uint32_t *bytes[2];
  for (uint32_t i = 0; i < 2; i++) {
    buffers[i] = w.placed(seen, (i + 1) * 65536, buffer_desc(65536), D3D12_RESOURCE_STATE_GENERIC_READ);
    bytes[i] = static_cast<uint32_t *>(w.map(buffers[i]));
  }
  for (uint32_t i = 0; i < 2; i++)
    for (uint32_t k = 0; k < 65536 / 4; k++) bytes[i][k] = 0xff000000 | (i ? k * 0x010305 : k * 0x070200 + 0x40) % 0x1000000;
  for (auto *b : buffers) w.unmap(b);
  auto *first = w.placed(hidden, 2 * 65536, image(HALF, 0, {}), TO);
  auto *second = w.placed(hidden, 2 * 65536, image(HALF, 0, D3D12_RESOURCE_FLAG_ALLOW_RENDER_TARGET), TARGET);
  ID3D12Resource *small[] = {w.placed(hidden, 65536 + 4096, image(HALF / 2, 4096, {}), TO), w.placed(hidden, 65536 + 2 * 4096, image(HALF / 2, 4096, {}), TO)};

  auto copy = [&](ID3D12Resource *to, uint32_t x, uint32_t y, ID3D12Resource *from, uint32_t width, bool rows) {
    D3D12_TEXTURE_COPY_LOCATION a = {}, b = {};
    a.pResource = to, b.pResource = from;
    if (rows) b.Type = D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT, b.PlacedFootprint = {0, {FORMAT, width, HALF, 1, PITCH}};
    w.l->CopyTextureRegion(&a, x, y, 0, &b, nullptr);
  };
  s.begin_drawing();
  s.barrier({change(s.target, TARGET, TO)});
  copy(first, 0, 0, buffers[0], HALF, true);
  for (uint32_t i = 0; i < 2; i++) copy(small[i], 0, 0, buffers[i], HALF / 2, true);
  s.barrier({change(first, TO, FROM), change(small[0], TO, FROM), change(small[1], TO, FROM)});
  copy(s.target, 0, 0, first, HALF, false);
  copy(s.target, HALF, 0, buffers[1], HALF, true);
  for (uint32_t i = 0; i < 2; i++) copy(s.target, HALF + i * HALF / 2, HALF, small[i], HALF / 2, false);

  D3D12_RESOURCE_BARRIER now_second = {};
  now_second.Type = D3D12_RESOURCE_BARRIER_TYPE_ALIASING;
  s.barrier({now_second});
  auto *views = w.heap(D3D12_DESCRIPTOR_HEAP_TYPE_RTV, 1, false);
  auto at = w.cpu(views, D3D12_DESCRIPTOR_HEAP_TYPE_RTV, 0);
  D3D12_RENDER_TARGET_VIEW_DESC view = {FORMAT, D3D12_RTV_DIMENSION_TEXTURE2D, {}};
  w.d->CreateRenderTargetView(second, &view, at);
  constexpr float BLUE[] = {0, 0.2f, 1, 1}, YELLOW[] = {1, 1, 0, 1};
  constexpr D3D12_RECT MIDDLE = {5, 9, 20, 27};
  w.l->ClearRenderTargetView(at, BLUE, 0, nullptr);
  w.l->ClearRenderTargetView(at, YELLOW, 1, &MIDDLE);
  s.barrier({change(second, TARGET, FROM)});
  copy(s.target, 0, HALF, second, HALF, false);
  return s.finish(s.target, TO);
}

// Lists in a list. They have vertices and a place from the one that runs them, which goes on with their indices.
template <class W> Picture bundles(W &w) {
  Stage s(w);
  struct Point {
    float place[2];
    uint32_t color;
  };
  constexpr Point points[] = {{{0, 0}, 0xff0000ff}, {{1, 0}, 0xff00ff00}, {{0, 1}, 0xffff0000}, {{1, 1}, 0xff00ffff}, {{0.5f, 0.5f}, 0xffffffff}};
  constexpr float places[][3] = {{-0.95f, -0.9f, 1.1f}, {-0.1f, -0.05f, 1}, {-0.85f, 0.1f, 0.8f}};
  constexpr float tints[][4] = {{1, 1, 1, 1}, {0.5f, 1, 1, 1}};
  constexpr uint16_t corners[] = {0, 1, 4, 2, 3, 4}, sides[] = {0, 2, 4, 1, 3, 4, 0, 2, 1};
  uint64_t start = w.address(s.up);
  auto vertices = [&](const auto &data) { return D3D12_VERTEX_BUFFER_VIEW{start + s.put(data, sizeof data), UINT(sizeof data), UINT(sizeof data[0])}; };
  auto indices = [&](const auto &data) { return D3D12_INDEX_BUFFER_VIEW{start + s.put(data, sizeof data), UINT(sizeof data), DXGI_FORMAT_R16_UINT}; };
  D3D12_VERTEX_BUFFER_VIEW buffers[] = {vertices(points), vertices(places), vertices(tints)};
  auto of_corners = indices(corners), of_sides = indices(sides);
  D3D12_INPUT_ELEMENT_DESC elements[] = {{"PLACE", 0, DXGI_FORMAT_R32G32_FLOAT, 0, 0, D3D12_INPUT_CLASSIFICATION_PER_VERTEX_DATA, 0},
                                         {"COLOR", 0, DXGI_FORMAT_R8G8B8A8_UNORM, 0, 8, D3D12_INPUT_CLASSIFICATION_PER_VERTEX_DATA, 0},
                                         {"EACH", 0, DXGI_FORMAT_R32G32B32_FLOAT, 1, 0, D3D12_INPUT_CLASSIFICATION_PER_INSTANCE_DATA, 1},
                                         {"TINT", 0, DXGI_FORMAT_R32G32B32A32_FLOAT, 2, 0, D3D12_INPUT_CLASSIFICATION_PER_INSTANCE_DATA, 2}};
  auto *root = w.root({0, nullptr, 0, nullptr, D3D12_ROOT_SIGNATURE_FLAG_ALLOW_INPUT_ASSEMBLER_INPUT_LAYOUT});
  auto desc = s.pipeline(root, BYTES(corners_shader), BYTES(mixed_shader));
  desc.InputLayout = {elements, 4};
  auto *pipeline = w.pipeline(desc);
  auto *slopes = w.pipeline(s.pipeline(root, BYTES(slopes_shader), BYTES(colored_shader)));

  auto *first = w.bundle([&](auto *b) {
    b->SetGraphicsRootSignature(root);
    b->SetPipelineState(pipeline);
    b->IASetPrimitiveTopology(D3D_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
    b->IASetIndexBuffer(&of_corners);
    b->DrawIndexedInstanced(6, 2, 0, 0, 0);
    b->IASetIndexBuffer(&of_sides);
  });
  auto *second = w.bundle([&](auto *b) {
    b->SetGraphicsRootSignature(root);
    b->SetPipelineState(slopes);
    b->IASetPrimitiveTopology(D3D_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
    b->DrawInstanced(3, 4, 0, 0);
  });
  s.begin_drawing();
  w.l->SetGraphicsRootSignature(root);
  w.l->IASetVertexBuffers(0, 3, buffers);
  auto place = [&](float x, float y) {
    D3D12_VIEWPORT v = {x, y, SIDE / 2, SIDE / 2, 0, 1};
    w.l->RSSetViewports(1, &v);
  };
  place(0, 0), w.l->ExecuteBundle(first);
  place(SIDE / 2, 0), w.l->ExecuteBundle(second);
  place(SIDE / 2, SIDE / 2), w.l->ExecuteBundle(first);
  w.l->SetPipelineState(pipeline);
  w.l->IASetPrimitiveTopology(D3D_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
  place(0, SIDE / 2), w.l->DrawIndexedInstanced(6, 3, 0, 0, 0);
  return s.finish();
}

// Triangles whose numbers are in a buffer. The GPU writes how many of them there are, and how often it computes.
template <class W> Picture indirect(W &w) {
  Stage s(w);
  constexpr auto WRITTEN = D3D12_RESOURCE_STATE_UNORDERED_ACCESS, ARGUMENT = D3D12_RESOURCE_STATE_INDIRECT_ARGUMENT;
  constexpr auto TO = D3D12_RESOURCE_STATE_COPY_DEST, FROM = D3D12_RESOURCE_STATE_COPY_SOURCE;
  constexpr uint32_t APART = 32; // from the arguments of one draw to the next
  D3D12_INDIRECT_ARGUMENT_DESC draw = {D3D12_INDIRECT_ARGUMENT_TYPE_DRAW, {}}, draw_indexed = {D3D12_INDIRECT_ARGUMENT_TYPE_DRAW_INDEXED, {}}, dispatch = {D3D12_INDIRECT_ARGUMENT_TYPE_DISPATCH, {}};
  auto *draws = w.signature(APART, draw), *indexed_draws = w.signature(APART, draw_indexed), *dispatches = w.signature(sizeof(D3D12_DISPATCH_ARGUMENTS), dispatch);
  D3D12_ROOT_PARAMETER parameters[2] = {};
  parameters[0].ParameterType = D3D12_ROOT_PARAMETER_TYPE_32BIT_CONSTANTS, parameters[0].Constants = {0, 0, 5};
  parameters[1].ParameterType = D3D12_ROOT_PARAMETER_TYPE_UAV;
  auto *root = w.root({2, parameters, 0, nullptr, D3D12_ROOT_SIGNATURE_FLAG_NONE});
  auto *drawing = w.pipeline(s.pipeline(root, BYTES(slopes_shader), BYTES(colored_shader)));
  D3D12_COMPUTE_PIPELINE_STATE_DESC desc = {};
  desc.pRootSignature = root, desc.CS = BYTES(compute_shader);
  auto *computing = w.pipeline(desc);
  auto *numbers = w.resource(D3D12_HEAP_TYPE_DEFAULT, buffer_desc(4096, D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS), WRITTEN);
  auto *results = w.resource(D3D12_HEAP_TYPE_DEFAULT, buffer_desc(4096, D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS), WRITTEN);

  // 0, 1, 2, 3: two draws, or 1 by 2 by 3 groups.
  w.l->SetComputeRootSignature(root);
  w.l->SetPipelineState(computing);
  w.l->SetComputeRoot32BitConstant(0, 1, 4);
  w.l->SetComputeRootUnorderedAccessView(1, w.address(numbers));
  w.l->Dispatch(1, 1, 1);
  s.barrier({change(numbers, WRITTEN, ARGUMENT)});
  constexpr D3D12_DISPATCH_ARGUMENTS groups[] = {{5, 1, 1}, {9, 9, 9}};
  w.l->SetComputeRoot32BitConstant(0, 0x80123, 4);
  w.l->SetComputeRootUnorderedAccessView(1, w.address(results));
  w.l->ExecuteIndirect(dispatches, 1, s.up, s.put(groups, sizeof groups), nullptr, 0);
  w.l->SetComputeRootUnorderedAccessView(1, w.address(results) + 1024);
  w.l->SetComputeRoot32BitConstant(0, 0x1030507, 4);
  w.l->ExecuteIndirect(dispatches, 1, numbers, 4, nullptr, 0);

  struct Arguments {
    uint32_t number[APART / 4];
  };
  constexpr Arguments plain[] = {{3, 2, 0, 0}, {6, 3, 1, 4}, {3, 1, 5, 9}, {0, 9, 0, 0}};
  // With an index of the wrong kind or from the wrong place these would be somewhere else.
  constexpr uint16_t indices[] = {77, 99, 0, 1, 2, 11, 10, 12};
  constexpr Arguments with_indices[] = {{3, 7, 2, 0, 3}, {6, 1, 2, uint32_t(-1), 6}, {3, 16, 2, 0, 0}, {3, 16, 2, 0, 0}};
  D3D12_INDEX_BUFFER_VIEW view = {w.address(s.up) + s.put(indices, sizeof indices), sizeof indices, DXGI_FORMAT_R16_UINT};
  uint32_t plain_at = s.put(plain, sizeof plain), indexed_at = s.put(with_indices, sizeof with_indices);
  s.begin_drawing();
  w.l->SetGraphicsRootSignature(root);
  w.l->SetPipelineState(drawing);
  w.l->IASetIndexBuffer(&view);
  auto place = [&](float left) {
    D3D12_VIEWPORT v = {left, 2, SIDE / 2, SIDE - 4, 0, 1};
    w.l->RSSetViewports(1, &v);
  };
  place(0);
  w.l->ExecuteIndirect(draws, 4, s.up, plain_at, nullptr, 0);
  place(SIDE / 2);
  w.l->ExecuteIndirect(indexed_draws, 4, s.up, indexed_at, numbers, 8); // two of them
  w.l->ExecuteIndirect(draws, 4, s.up, plain_at, numbers, 0);           // none

  s.barrier({change(results, WRITTEN, FROM), change(s.target, D3D12_RESOURCE_STATE_RENDER_TARGET, TO)});
  D3D12_TEXTURE_COPY_LOCATION to = {}, from = {};
  to.pResource = s.target, from.pResource = results, from.Type = D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT;
  from.PlacedFootprint = {0, {FORMAT, 20, 1, 1, PITCH}};
  w.l->CopyTextureRegion(&to, 0, 0, 0, &from, nullptr);
  from.PlacedFootprint = {1024, {FORMAT, 4, 1, 1, PITCH}};
  w.l->CopyTextureRegion(&to, 0, 1, 0, &from, nullptr);
  Picture p = s.finish(s.target, TO);
  bool right = true;
  for (uint32_t i = 0; i < 20; i++) right &= p[i] == i * 0x80123;
  for (uint32_t i = 0; i < 4; i++) right &= p[SIDE + i] == i * 0x1030507;
  if (!right) printf("FAILED: indirect: %x %x %x, %x %x\n", p[1], p[18], p[19], p[SIDE + 1], p[SIDE + 3]), fflush(stdout), exit(1);
  return p;
}

// Arguments that change a constant before each dispatch. Says whether they can be had, and then they have to do it.
template <class W> bool changes(W &w) {
  Stage s(w);
  D3D12_INDIRECT_ARGUMENT_DESC arguments[2] = {};
  arguments[0].Type = D3D12_INDIRECT_ARGUMENT_TYPE_CONSTANT, arguments[0].Constant = {0, 4, 1};
  arguments[1].Type = D3D12_INDIRECT_ARGUMENT_TYPE_DISPATCH;
  D3D12_ROOT_PARAMETER parameters[2] = {};
  parameters[0].ParameterType = D3D12_ROOT_PARAMETER_TYPE_32BIT_CONSTANTS, parameters[0].Constants = {0, 0, 5};
  parameters[1].ParameterType = D3D12_ROOT_PARAMETER_TYPE_UAV;
  auto *root = w.root({2, parameters, 0, nullptr, D3D12_ROOT_SIGNATURE_FLAG_NONE});
  auto *signature = w.changing(16, 2, arguments, root);
  D3D12_COMPUTE_PIPELINE_STATE_DESC desc = {};
  desc.pRootSignature = root, desc.CS = BYTES(compute_shader);
  auto *computing = w.pipeline(desc);
  auto *results = w.resource(D3D12_HEAP_TYPE_DEFAULT, buffer_desc(65536, D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS), D3D12_RESOURCE_STATE_UNORDERED_ACCESS);
  constexpr uint32_t data[] = {7, 2, 1, 1};
  w.l->SetComputeRootSignature(root);
  w.l->SetPipelineState(computing);
  w.l->SetComputeRoot32BitConstant(0, 5, 4);
  w.l->SetComputeRootUnorderedAccessView(1, w.address(results));
  if (signature) w.l->ExecuteIndirect(signature, 1, s.up, s.put(data, sizeof data), nullptr, 0);
  else w.l->Dispatch(1, 1, 1);
  s.barrier({change(results, D3D12_RESOURCE_STATE_UNORDERED_ACCESS, D3D12_RESOURCE_STATE_COPY_SOURCE)});
  w.l->CopyBufferRegion(s.back, 0, results, 0, 32);
  w.run();
  uint32_t last = static_cast<const uint32_t *>(w.map(s.back))[signature ? 7 : 3];
  w.unmap(s.back), w.unmap(s.up);
  if (last != (signature ? 49 : 15)) printf("FAILED: indirect arguments leave a constant as it was: %u\n", last), fflush(stdout), exit(1);
  return signature != nullptr;
}

// As a file that common programs show, for who wants to see it.
inline void save(const Picture &p, const char *directory, const char *name, const char *who) {
  char path[300];
  snprintf(path, sizeof path, "%s/%s-%s.ppm", directory, name, who);
  FILE *f = fopen(path, "wb");
  if (!f) return;
  fprintf(f, "P6 %u %u 255\n", SIDE, SIDE);
  for (uint32_t c : p) fwrite(&c, 1, 3, f);
  fclose(f);
}

struct Difference {
  size_t drawn = 0, differ = 0;
  int most = 0; // in one channel
};
inline Difference difference(const Picture &a, const Picture &b) {
  Difference d;
  for (size_t i = 0; i < a.size(); i++) {
    d.drawn += a[i] != GREY, d.differ += a[i] != b[i];
    for (int shift = 0; shift < 32; shift += 8) d.most = std::max(d.most, abs(int(a[i] >> shift & 255) - int(b[i] >> shift & 255)));
  }
  return d;
}

} // namespace scenes
