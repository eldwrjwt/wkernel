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
  ID3D12GraphicsCommandList *l;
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
    l = made<ID3D12GraphicsCommandList>("list", IID_ID3D12GraphicsCommandList, [&](auto... o) { return d->CreateCommandList(0, D3D12_COMMAND_LIST_TYPE_DIRECT, a, nullptr, o...); });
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
  Picture finish() {
    barrier({change(target, D3D12_RESOURCE_STATE_RENDER_TARGET, D3D12_RESOURCE_STATE_COPY_SOURCE)});
    D3D12_TEXTURE_COPY_LOCATION from = {}, to = {};
    from.pResource = target;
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
