// Draws on this system twice: through DXVK's Direct3D, and through the table of the driver, as
// d3d11.dll would. Every scene must give the same pictures, and have the colors that it should have.
// "draw_test picture FILE" also writes the driver's triangle for compare.py; "draw_test bench"
// measures instead what the way through the table costs.
#include <d3d11_1.h>
#include <linux/perf_event.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <functional>
#include <vector>

#include "core.h"
#include "shader_test.h"

System host;
#define EXPECT(x) ((x) ? (void)0 : (printf("FAILED, line %d: %s\n", __LINE__, #x), exit(1)))
#define DO(x) EXPECT((x) >= 0)

using test::Shader;
using Picture = std::vector<uint8_t>;
constexpr DXGI_FORMAT BGRA = DXGI_FORMAT_B8G8R8A8_UNORM, RGBA = DXGI_FORMAT_R8G8B8A8_UNORM;

// A texture of any kind.
struct Texture {
  ddi::Dimension kind = ddi::TEXTURE2D;
  uint32_t width = 256, height = 256, depth = 1, mips = 1, array = 1;
  DXGI_FORMAT format = RGBA;
  uint32_t bind = D3D11_BIND_SHADER_RESOURCE, samples = 1;
  D3D11_USAGE usage = D3D11_USAGE_DEFAULT;
  bool generate_mips = false;
};
// A view to draw into: one mip level, some slices.
struct Target {
  DXGI_FORMAT format = RGBA;
  uint32_t mip = 0, first = 0, count = 1, flags = 0;
};
struct Element {
  const char *name;
  DXGI_FORMAT format;
  uint32_t slot, offset, step; // step: 0, or for how many instances
};

// Both of the following have the same calls, for the scenes.

// --- Through DXVK's Direct3D

static ID3D11Device *new_device(uint32_t level, ID3D11DeviceContext **c) {
  auto l = D3D_FEATURE_LEVEL(level);
  ID3D11Device *d;
  DO(D3D11CreateDevice(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0, &l, 1, D3D11_SDK_VERSION, &d, nullptr, c));
  return d;
}

struct Api {
  using Resource = ID3D11Resource *;
  using Rtv = ID3D11RenderTargetView *;
  using Dsv = ID3D11DepthStencilView *;
  using Srv = ID3D11ShaderResourceView *;
  using Vs = ID3D11VertexShader *;
  using Ps = ID3D11PixelShader *;
  using Layout = ID3D11InputLayout *;
  using Blend = ID3D11BlendState1 *;
  using Depth = ID3D11DepthStencilState *;
  using Raster = ID3D11RasterizerState1 *;
  using Sampler = ID3D11SamplerState *;

  ID3D11Device1 *d;
  ID3D11DeviceContext1 *c;
  std::vector<IUnknown *> all;

  Api() {
    ID3D11DeviceContext *c0;
    ID3D11Device *d0 = new_device(D3D_FEATURE_LEVEL_11_0, &c0);
    DO(d0->QueryInterface(__uuidof(ID3D11Device1), reinterpret_cast<void **>(&d)));
    DO(c0->QueryInterface(__uuidof(ID3D11DeviceContext1), reinterpret_cast<void **>(&c)));
    d0->Release(), c0->Release();
  }
  ~Api() {
    c->ClearState();
    for (auto *o : all) o->Release();
    c->Release(), d->Release();
  }
  template <class T> T *keep(T *t) { return all.push_back(t), t; }

  Resource buffer(const D3D11_BUFFER_DESC &b, const void *data = nullptr) {
    D3D11_SUBRESOURCE_DATA s = {data, 0, 0};
    ID3D11Buffer *r;
    DO(d->CreateBuffer(&b, data ? &s : nullptr, &r));
    return keep(r);
  }
  Resource texture(const Texture &t, const D3D11_SUBRESOURCE_DATA *data = nullptr) {
    uint32_t misc = (t.generate_mips ? D3D11_RESOURCE_MISC_GENERATE_MIPS : 0) | (t.kind == ddi::TEXTURECUBE ? D3D11_RESOURCE_MISC_TEXTURECUBE : 0);
    uint32_t access = t.usage == D3D11_USAGE_STAGING ? D3D11_CPU_ACCESS_READ : 0;
    if (t.kind == ddi::TEXTURE1D) {
      D3D11_TEXTURE1D_DESC e = {t.width, t.mips, t.array, t.format, t.usage, t.bind, access, misc};
      ID3D11Texture1D *r;
      DO(d->CreateTexture1D(&e, data, &r));
      return keep(r);
    }
    if (t.kind == ddi::TEXTURE3D) {
      D3D11_TEXTURE3D_DESC e = {t.width, t.height, t.depth, t.mips, t.format, t.usage, t.bind, access, misc};
      ID3D11Texture3D *r;
      DO(d->CreateTexture3D(&e, data, &r));
      return keep(r);
    }
    D3D11_TEXTURE2D_DESC e = {t.width, t.height, t.mips, t.array, t.format, {t.samples, 0}, t.usage, t.bind, access, misc};
    ID3D11Texture2D *r;
    DO(d->CreateTexture2D(&e, data, &r));
    return keep(r);
  }
  // As most programs ask for them: no arrays where there is nothing but one slice.
  Rtv target(Resource r, const Texture &t, const Target &v = {}) {
    D3D11_RENDER_TARGET_VIEW_DESC w = {};
    w.Format = v.format;
    if (t.kind == ddi::TEXTURE3D) w.ViewDimension = D3D11_RTV_DIMENSION_TEXTURE3D, w.Texture3D = {v.mip, v.first, v.count};
    else if (t.samples > 1) w.ViewDimension = D3D11_RTV_DIMENSION_TEXTURE2DMS;
    else if (t.array == 1) w.ViewDimension = D3D11_RTV_DIMENSION_TEXTURE2D, w.Texture2D = {v.mip};
    else w.ViewDimension = D3D11_RTV_DIMENSION_TEXTURE2DARRAY, w.Texture2DArray = {v.mip, v.first, v.count};
    Rtv x;
    DO(d->CreateRenderTargetView(r, &w, &x));
    return keep(x);
  }
  Dsv depth_target(Resource r, const Target &v) {
    D3D11_DEPTH_STENCIL_VIEW_DESC w = {v.format, D3D11_DSV_DIMENSION_TEXTURE2DARRAY, v.flags, {}};
    w.Texture2DArray = {v.mip, v.first, v.count};
    Dsv x;
    DO(d->CreateDepthStencilView(r, &w, &x));
    return keep(x);
  }
  Srv view(Resource r, const D3D11_SHADER_RESOURCE_VIEW_DESC &w) {
    Srv x;
    DO(d->CreateShaderResourceView(r, &w, &x));
    return keep(x);
  }
  Vs vertex_shader(const Shader &s) {
    Vs x;
    DO(d->CreateVertexShader(s.file.data(), s.file.size() * 4, nullptr, &x));
    return keep(x);
  }
  Ps pixel_shader(const Shader &s) {
    Ps x;
    DO(d->CreatePixelShader(s.file.data(), s.file.size() * 4, nullptr, &x));
    return keep(x);
  }
  Layout layout(const std::vector<Element> &from, const Shader &s) {
    std::vector<D3D11_INPUT_ELEMENT_DESC> e;
    for (auto &x : from) e.push_back({x.name, 0, x.format, x.slot, x.offset, D3D11_INPUT_CLASSIFICATION(x.step != 0), x.step});
    Layout x;
    DO(d->CreateInputLayout(e.data(), UINT(e.size()), s.file.data(), s.file.size() * 4, &x));
    return keep(x);
  }
  Blend blend(const D3D11_BLEND_DESC1 &s) { Blend x; DO(d->CreateBlendState1(&s, &x)); return keep(x); }
  Depth depth(const D3D11_DEPTH_STENCIL_DESC &s) { Depth x; DO(d->CreateDepthStencilState(&s, &x)); return keep(x); }
  Raster raster(const D3D11_RASTERIZER_DESC1 &s) { Raster x; DO(d->CreateRasterizerState1(&s, &x)); return keep(x); }
  Sampler sampler(const D3D11_SAMPLER_DESC &s) { Sampler x; DO(d->CreateSamplerState(&s, &x)); return keep(x); }

  static ID3D11Buffer *b(Resource r) { return static_cast<ID3D11Buffer *>(r); }
  void set_targets(std::vector<Rtv> v, Dsv z = nullptr) { c->OMSetRenderTargets(UINT(v.size()), v.data(), z); }
  void set_viewport(const D3D11_VIEWPORT &v) { c->RSSetViewports(1, &v); }
  void set_scissor(const D3D11_RECT &r) { c->RSSetScissorRects(1, &r); }
  void set_layout(Layout l) { c->IASetInputLayout(l); }
  void set_topology(uint32_t t) { c->IASetPrimitiveTopology(D3D11_PRIMITIVE_TOPOLOGY(t)); }
  void set_vertices(uint32_t slot, Resource r, uint32_t stride, uint32_t offset) {
    ID3D11Buffer *x = b(r);
    c->IASetVertexBuffers(slot, 1, &x, &stride, &offset);
  }
  void set_indices(Resource r, DXGI_FORMAT f, uint32_t offset) { c->IASetIndexBuffer(b(r), f, offset); }
  void set_vs(Vs s) { c->VSSetShader(s, nullptr, 0); }
  void set_ps(Ps s) { c->PSSetShader(s, nullptr, 0); }
  void set_vs_constants(Resource r) { ID3D11Buffer *x = b(r); c->VSSetConstantBuffers(0, 1, &x); }
  void set_ps_constants(Resource r, uint32_t first, uint32_t count) { ID3D11Buffer *x = b(r); c->PSSetConstantBuffers1(0, 1, &x, &first, &count); }
  void set_ps_view(Srv v) { c->PSSetShaderResources(0, 1, &v); }
  void set_ps_sampler(Sampler s) { c->PSSetSamplers(0, 1, &s); }
  void set_blend(Blend s, std::array<float, 4> f = {1, 1, 1, 1}, uint32_t mask = ~0u) { c->OMSetBlendState(s, f.data(), mask); }
  void set_depth(Depth s, uint32_t reference = 0) { c->OMSetDepthStencilState(s, reference); }
  void set_raster(Raster s) { c->RSSetState(s); }
  void clear(Rtv v, std::array<float, 4> color) { c->ClearRenderTargetView(v, color.data()); }
  void clear_depth(Dsv v, uint32_t what, float depth, uint8_t stencil) { c->ClearDepthStencilView(v, what, depth, stencil); }
  void draw(uint32_t n, uint32_t first) { c->Draw(n, first); }
  void draw_indexed(uint32_t n, uint32_t first, int base) { c->DrawIndexed(n, first, base); }
  void draw_instanced(uint32_t n, uint32_t i, uint32_t first, uint32_t first_i) { c->DrawInstanced(n, i, first, first_i); }
  void draw_indexed_instanced(uint32_t n, uint32_t i, uint32_t first, int base, uint32_t first_i) { c->DrawIndexedInstanced(n, i, first, base, first_i); }
  void copy(Resource to, Resource from) { c->CopyResource(to, from); }
  void copy_region(Resource to, uint32_t ti, uint32_t x, uint32_t y, uint32_t z, Resource from, uint32_t fi, const D3D11_BOX *box) {
    c->CopySubresourceRegion(to, ti, x, y, z, from, fi, box);
  }
  void update(Resource r, uint32_t i, const D3D11_BOX *box, const void *data, uint32_t row, uint32_t slice) { c->UpdateSubresource(r, i, box, data, row, slice); }
  void resolve(Resource to, Resource from, DXGI_FORMAT f) { c->ResolveSubresource(to, 0, from, 0, f); }
  void generate_mips(Srv v) { c->GenerateMips(v); }
  void flush() { c->Flush(); }
  ddi::Mapped map(Resource r, D3D11_MAP kind) {
    D3D11_MAPPED_SUBRESOURCE m = {};
    c->Map(r, 0, kind, 0, &m);
    return {m.pData, m.RowPitch, m.DepthPitch};
  }
  void unmap(Resource r, D3D11_MAP) { c->Unmap(r, 0); }
};

// --- Through the table of the driver

static void set_error(void *, ddi::Result r) { printf("FAILED: the driver reports %08x\n", unsigned(r)), exit(1); }

struct Ddi {
  using Resource = ddi::Resource *;
  using Rtv = ddi::RenderTargetView *;
  using Dsv = ddi::DepthStencilView *;
  using Srv = ddi::ShaderResourceView *;
  using Vs = ddi::Shader *;
  using Ps = ddi::Shader *;
  using Layout = ddi::ElementLayout *;
  using Blend = ddi::BlendState *;
  using Depth = ddi::DepthStencilState *;
  using Raster = ddi::RasterizerState *;
  using Sampler = ddi::Sampler *;

  ddi::AdapterTable adapter;
  ddi::DeviceTable t;
  ddi::Device *d;
  std::vector<std::function<void()>> all;

  Ddi() {
    host.create = [](uint32_t level, ID3D11Device **out) -> ddi::Result { return *out = new_device(level, nullptr), 0; };
    host.log = [](const char *line) { if (!strncmp(line, "entry", 5)) puts(line); };
    ddi::OpenAdapter o = {};
    o.table = &adapter;
    DO(open_adapter(&o));
    static const ddi::CoreCallbacks callbacks = {set_error};
    ddi::CreateDevice c = {};
    c.table = &t;
    c.core_callbacks = &callbacks;
    c.flags = ddi::LEVEL_11_0 << ddi::LEVEL_SHIFT;
    ddi::CalcPrivateDeviceSize size = {};
    c.device = d = static_cast<ddi::Device *>(malloc(adapter.calc_private_device_size(o.adapter, &size)));
    DO(adapter.create_device(o.adapter, &c));
  }
  ~Ddi() {
    set_targets({});
    for (auto &f : all) f();
    t.destroy_device(d), free(d);
  }
  // Makes an object in memory that is not zero, as the runtime's is not either.
  template <class T, class Desc>
  T *make(const Desc *c, ddi::PrivateSize *size, ddi::Create<Desc, T> *create, ddi::Destroy<T> *destroy) {
    size_t n = size(d, c);
    auto *p = static_cast<T *>(memset(malloc(n), 0xCC, n));
    create(d, c, p, nullptr);
    all.push_back([=, this] { destroy(d, p), free(p); });
    return p;
  }
#define MAKE(x, c) make(c, t.calc_private_##x##_size, t.create_##x, t.destroy_##x)

  Resource buffer(const D3D11_BUFFER_DESC &b, const void *data = nullptr) {
    D3D11_SUBRESOURCE_DATA s = {data, 0, 0};
    ddi::MipInfo m = {b.ByteWidth, 1, 1, b.ByteWidth, 1, 1};
    uint32_t map = (b.CPUAccessFlags & D3D11_CPU_ACCESS_WRITE ? ddi::MAP_WRITE : 0) | (b.CPUAccessFlags & D3D11_CPU_ACCESS_READ ? ddi::MAP_READ : 0);
    ddi::CreateResource c = {&m, data ? &s : nullptr, ddi::BUFFER, uint32_t(b.Usage), b.BindFlags, map, b.MiscFlags, 0, 1, 0, 1, 1, nullptr, b.StructureByteStride, 0, 0};
    return MAKE(resource, &c);
  }
  Resource texture(const Texture &x, const D3D11_SUBRESOURCE_DATA *data = nullptr) {
    std::vector<ddi::MipInfo> m;
    for (uint32_t i = 0; i < x.mips; i++) {
      uint32_t w = std::max(x.width >> i, 1u), h = x.kind == ddi::TEXTURE1D ? 1 : std::max(x.height >> i, 1u), z = std::max(x.depth >> i, 1u);
      m.push_back({w, h, z, w, h, z});
    }
    ddi::CreateResource c = {m.data(), data, x.kind, uint32_t(x.usage), x.bind, x.usage == D3D11_USAGE_STAGING ? ddi::MAP_READ : 0,
                             x.generate_mips ? ddi::MISC_GENERATE_MIPS : 0, uint32_t(x.format), x.samples, 0, x.mips, x.array, nullptr, 0, 0, 0};
    return MAKE(resource, &c);
  }
  Rtv target(Resource r, const Texture &x, const Target &v = {}) {
    ddi::CreateRenderTargetView c = {r, uint32_t(v.format), x.kind, {{v.mip, v.first, v.count}}};
    return MAKE(render_target_view, &c);
  }
  Dsv depth_target(Resource r, const Target &v) {
    ddi::CreateDepthStencilView c = {r, uint32_t(v.format), ddi::TEXTURE2D, v.flags, v.mip, v.first, v.count};
    return MAKE(depth_stencil_view, &c);
  }
  Srv view(Resource r, const D3D11_SHADER_RESOURCE_VIEW_DESC &w) {
    ddi::CreateShaderResourceView c = {r, uint32_t(w.Format), ddi::TEXTURE2D, {}};
    switch (w.ViewDimension) {
    case D3D11_SRV_DIMENSION_BUFFER: c.dimension = ddi::BUFFER, c.buffer = {w.Buffer.FirstElement, w.Buffer.NumElements, 0}; break;
    case D3D11_SRV_DIMENSION_BUFFEREX: c.dimension = ddi::RAW_BUFFER, c.buffer = {w.BufferEx.FirstElement, w.BufferEx.NumElements, w.BufferEx.Flags}; break;
    case D3D11_SRV_DIMENSION_TEXTURE1D: c.dimension = ddi::TEXTURE1D, c.texture = {w.Texture1D.MostDetailedMip, 0, w.Texture1D.MipLevels, 1}; break;
    case D3D11_SRV_DIMENSION_TEXTURE2D: c.texture = {w.Texture2D.MostDetailedMip, 0, w.Texture2D.MipLevels, 1}; break;
    case D3D11_SRV_DIMENSION_TEXTURE2DARRAY:
      c.texture = {w.Texture2DArray.MostDetailedMip, w.Texture2DArray.FirstArraySlice, w.Texture2DArray.MipLevels, w.Texture2DArray.ArraySize};
      break;
    case D3D11_SRV_DIMENSION_TEXTURE3D: c.dimension = ddi::TEXTURE3D, c.volume = {w.Texture3D.MostDetailedMip, w.Texture3D.MipLevels}; break;
    case D3D11_SRV_DIMENSION_TEXTURECUBE: c.dimension = ddi::TEXTURECUBE, c.cube = {w.TextureCube.MostDetailedMip, w.TextureCube.MipLevels, 0, 1}; break;
    default: EXPECT(!"a kind of view that the test does not know");
    }
    return MAKE(shader_resource_view, &c);
  }
  ddi::Shader *shader(const Shader &s, ddi::CreateShader *create) {
    auto g = s.signatures();
    size_t n = t.calc_private_shader_size(d, s.tokens.data(), &g);
    auto *p = static_cast<ddi::Shader *>(memset(malloc(n), 0xCC, n));
    create(d, s.tokens.data(), p, nullptr, &g);
    all.push_back([=, this] { t.destroy_shader(d, p), free(p); });
    return p;
  }
  Vs vertex_shader(const Shader &s) { return shader(s, t.create_vertex_shader); }
  Ps pixel_shader(const Shader &s) { return shader(s, t.create_pixel_shader); }
  // The elements are in the order of the registers in all shaders here.
  Layout layout(const std::vector<Element> &from, const Shader &) {
    std::vector<ddi::InputElement> e;
    for (auto &x : from) e.push_back({x.slot, x.offset, uint32_t(x.format), x.step != 0, x.step, uint32_t(e.size())});
    ddi::CreateElementLayout c = {e.data(), uint32_t(e.size())};
    return MAKE(element_layout, &c);
  }
  Blend blend(const D3D11_BLEND_DESC1 &s) { return make<ddi::BlendState, void>(&s, t.calc_private_blend_state_size, t.create_blend_state, t.destroy_blend_state); }
  Raster raster(const D3D11_RASTERIZER_DESC1 &s) { return make<ddi::RasterizerState, void>(&s, t.calc_private_rasterizer_state_size, t.create_rasterizer_state, t.destroy_rasterizer_state); }
  Sampler sampler(const D3D11_SAMPLER_DESC &s) { return make<ddi::Sampler, void>(&s, t.calc_private_sampler_size, t.create_sampler, t.destroy_sampler); }
  Depth depth(const D3D11_DEPTH_STENCIL_DESC &s) {
    auto op = [](const D3D11_DEPTH_STENCILOP_DESC &o) -> ddi::StencilOp { return {uint32_t(o.StencilFailOp), uint32_t(o.StencilDepthFailOp), uint32_t(o.StencilPassOp), uint32_t(o.StencilFunc)}; };
    uint32_t stencil = s.StencilEnable;
    ddi::DepthStencilDesc c = {uint32_t(s.DepthEnable), uint32_t(s.DepthWriteMask), uint32_t(s.DepthFunc), stencil, stencil, stencil,
                               s.StencilReadMask, s.StencilWriteMask, op(s.FrontFace), op(s.BackFace)};
    return MAKE(depth_stencil_state, &c);
  }
#undef MAKE

  void set_targets(std::vector<Rtv> v, Dsv z = nullptr) { t.set_render_targets(d, v.data(), uint32_t(v.size()), 0, z, nullptr, nullptr, 1, 0, 0, 0); }
  void set_viewport(const D3D11_VIEWPORT &v) { t.set_viewports(d, 1, 0, reinterpret_cast<const ddi::Viewport *>(&v)); }
  void set_scissor(const D3D11_RECT &r) { t.set_scissor_rects(d, 1, 0, reinterpret_cast<const ddi::Rect *>(&r)); }
  void set_layout(Layout l) { t.ia_set_input_layout(d, l); }
  void set_topology(uint32_t p) { t.ia_set_topology(d, p); }
  void set_vertices(uint32_t slot, Resource r, uint32_t stride, uint32_t offset) { t.ia_set_vertex_buffers(d, slot, 1, &r, &stride, &offset); }
  void set_indices(Resource r, DXGI_FORMAT f, uint32_t offset) { t.ia_set_index_buffer(d, r, f, offset); }
  void set_vs(Vs s) { t.vs_set_shader(d, s); }
  void set_ps(Ps s) { t.ps_set_shader(d, s); }
  void set_vs_constants(Resource r) { t.vs_set_constant_buffers(d, 0, 1, &r, nullptr, nullptr); }
  void set_ps_constants(Resource r, uint32_t first, uint32_t count) { t.ps_set_constant_buffers(d, 0, 1, &r, &first, &count); }
  void set_ps_view(Srv v) { t.ps_set_shader_resources(d, 0, 1, &v); }
  void set_ps_sampler(Sampler s) { t.ps_set_samplers(d, 0, 1, &s); }
  void set_blend(Blend s, std::array<float, 4> f = {1, 1, 1, 1}, uint32_t mask = ~0u) { t.set_blend_state(d, s, f.data(), mask); }
  void set_depth(Depth s, uint32_t reference = 0) { t.set_depth_stencil_state(d, s, reference); }
  void set_raster(Raster s) { t.set_rasterizer_state(d, s); }
  void clear(Rtv v, std::array<float, 4> color) { t.clear_render_target_view(d, v, color.data()); }
  void clear_depth(Dsv v, uint32_t what, float depth, uint8_t stencil) { t.clear_depth_stencil_view(d, v, what, depth, stencil); }
  void draw(uint32_t n, uint32_t first) { t.draw(d, n, first); }
  void draw_indexed(uint32_t n, uint32_t first, int base) { t.draw_indexed(d, n, first, base); }
  void draw_instanced(uint32_t n, uint32_t i, uint32_t first, uint32_t first_i) { t.draw_instanced(d, n, i, first, first_i); }
  void draw_indexed_instanced(uint32_t n, uint32_t i, uint32_t first, int base, uint32_t first_i) { t.draw_indexed_instanced(d, n, i, first, base, first_i); }
  void copy(Resource to, Resource from) { t.resource_copy(d, to, from); }
  void copy_region(Resource to, uint32_t ti, uint32_t x, uint32_t y, uint32_t z, Resource from, uint32_t fi, const D3D11_BOX *box) {
    t.resource_copy_region(d, to, ti, x, y, z, from, fi, reinterpret_cast<const ddi::Box *>(box), 0);
  }
  void update(Resource r, uint32_t i, const D3D11_BOX *box, const void *data, uint32_t row, uint32_t slice) {
    t.resource_update_subresource_up(d, r, i, reinterpret_cast<const ddi::Box *>(box), data, row, slice, 0);
  }
  void resolve(Resource to, Resource from, DXGI_FORMAT f) { t.resource_resolve_subresource(d, to, 0, from, 0, f); }
  void generate_mips(Srv v) { t.gen_mips(d, v); }
  void flush() { t.flush(d, 0); }
  ddi::Mapped map(Resource r, D3D11_MAP kind) {
    ddi::Mapped m = {};
    (kind == D3D11_MAP_READ ? t.staging_resource_map : t.dynamic_constant_buffer_map_discard)(d, r, 0, kind, 0, &m);
    return m;
  }
  void unmap(Resource r, D3D11_MAP kind) { (kind == D3D11_MAP_READ ? t.staging_resource_unmap : t.dynamic_constant_buffer_unmap)(d, r, 0); }
};

// --- The scenes

// Reads the first slice of the first level of a texture of 4 bytes for each pixel.
template <class T> struct Reader {
  T &t;
  Texture desc;
  typename T::Resource staging;
  Reader(T &t, Texture x) : t(t), desc(x) {
    desc.usage = D3D11_USAGE_STAGING, desc.bind = 0, desc.samples = 1;
    staging = t.texture(desc);
  }
  void read(typename T::Resource from, Picture &p) {
    t.copy(staging, from);
    ddi::Mapped m = t.map(staging, D3D11_MAP_READ);
    EXPECT(m.data);
    size_t at = p.size();
    p.resize(at + desc.width * desc.height * 4);
    for (uint32_t y = 0; y < desc.height; y++) memcpy(&p[at + y * desc.width * 4], static_cast<char *>(m.data) + y * m.row_pitch, desc.width * 4);
    t.unmap(staging, D3D11_MAP_READ);
  }
};

// The bytes of a pixel in the n-th picture of a scene, each at most one off.
static void expect(const Picture &p, int n, int x, int y, std::array<int, 4> color, int line) {
  const uint8_t *at = &p[(n * 256 * 256 + y * 256 + x) * 4];
  for (int i = 0; i < 4; i++) {
    if (abs(at[i] - color[i]) <= 1) continue;
    printf("FAILED, line %d: pixel %d, %d of picture %d is %d %d %d %d and not %d %d %d %d\n", line, x, y, n, at[0], at[1], at[2], at[3],
           color[0], color[1], color[2], color[3]);
    exit(1);
  }
}
#define PIXEL(n, x, y, ...) expect(p, n, x, y, __VA_ARGS__, __LINE__)

using namespace test;

// A rectangle of `w` by `h` pixels; negative: turned over, so it shows its back.
struct Rectangle {
  float x, y, w, h;
  uint8_t value[4]; // goes to the pixel shader
  int16_t depth = 0; // of 128
  int16_t unused = 0;
  static Rectangle at(int x, int y, int w, int h, std::array<uint8_t, 4> v, int depth = 0) {
    Rectangle r = {x / 128.f - 1, 1 - y / 128.f, w / 128.f, h / -128.f, {v[0], v[1], v[2], v[3]}};
    r.depth = int16_t(depth);
    return r;
  }
};
static_assert(sizeof(Rectangle) == 24);

// v0: corner, v1: place, v2: value, v3: depth, v4: number of the instance. o1: where in the rectangle,
// 0 to 1; o2: the value, with the number added to its last part.
static const Registers place_in = {{"CORNER", 0, NONE, XY, F32}, {"PLACE", 0, NONE, XYZW, F32}, {"VALUE", 0, NONE, XYZW, U32},
                                   {"DEPTH", 0, NONE, X, S32}, {"SV_InstanceID", 0, INSTANCE_ID, X, U32}};
static const Registers place_out = {{"SV_Position", 0, POSITION, XYZW, F32}, {"UV", 0, NONE, XY, F32}, {"VALUE", 0, NONE, XYZW, U32}};
static const Shader place = shader(VERTEX, place_in, place_out, {
    ins(DCL_TEMPS, {{1}}),
    ins(MAD, {to(OUTPUT, 0, XY), from(INPUT, 0), from(INPUT, 1, swizzle(2, 3, 2, 3)), from(INPUT, 1)}),
    ins(ITOF, {to(TEMP, 0, X), one(INPUT, 3, 0)}),
    ins(MUL, {to(OUTPUT, 0, Z), one(TEMP, 0, 0), number(1 / 128.f)}),
    ins(MOV, {to(OUTPUT, 0, W), number(1)}),
    ins(MOV, {to(OUTPUT, 1, XY), from(INPUT, 0)}),
    ins(MOV, {to(OUTPUT, 2, XYZ), from(INPUT, 2)}),
    ins(IADD, {to(OUTPUT, 2, W), one(INPUT, 2, 3), one(INPUT, 4, 0)})});

static Shader pixel(const std::vector<Words> &body, const Registers &out = {{"SV_Target", 0, NONE, XYZW, F32}}) {
  std::vector<Words> b = {ins(DCL_TEMPS, {{1}})};
  b.insert(b.end(), body.begin(), body.end());
  return shader(PIXEL, place_out, out, b);
}
static const Words uv = from(INPUT, 1), r0 = from(TEMP, 0), o0 = to(OUTPUT, 0, XYZW), t0 = from(RESOURCE, 0), index0 = one(INPUT, 2, 0);
static const Words index_to_z = ins(UTOF, {to(TEMP, 0, Z), index0}), uv_to_xy = ins(MOV, {to(TEMP, 0, XY), uv});

static const Shader value = pixel({ins(UTOF, {to(TEMP, 0, XYZW), from(INPUT, 2)}), ins(MUL, {o0, r0, number(1 / 255.f)})});
static const Shader value_uint = pixel({ins(MOV, {o0, from(INPUT, 2)})}, {{"SV_Target", 0, NONE, XYZW, U32}});
static const Shader two_values = pixel({ins(UTOF, {to(TEMP, 0, XYZW), from(INPUT, 2)}), ins(MUL, {o0, r0, number(1 / 255.f)}),
                                        ins(MUL, {to(OUTPUT, 1, XYZW), from(TEMP, 0, REVERSED), number(1 / 255.f)})},
                                       {{"SV_Target", 0, NONE, XYZW, F32}, {"SV_Target", 1, NONE, XYZW, F32}});
static const Shader constants = pixel({dcl_constants(0, 1), ins(MOV, {o0, constant(0, 0)})});
static const Shader plain = pixel({dcl_sampler(0), dcl_resource(0, OF_2D), ins(SAMPLE, {o0, uv, t0, sampler(0)})});
static const Shader wide = pixel({dcl_sampler(0), dcl_resource(0, OF_2D), ins(MAD, {to(TEMP, 0, XY), uv, number(2), number(-.5f)}),
                                  ins(SAMPLE_L, {o0, r0, t0, sampler(0), number(0)})});
static const Shader level = pixel({dcl_sampler(0), dcl_resource(0, OF_2D), index_to_z, ins(SAMPLE_L, {o0, uv, t0, sampler(0), one(TEMP, 0, 2)})});
static const Shader slice = pixel({dcl_sampler(0), dcl_resource(0, OF_2D_ARRAY), index_to_z, uv_to_xy, ins(SAMPLE_L, {o0, r0, t0, sampler(0), number(0)})});
static const Shader volume = pixel({dcl_sampler(0), dcl_resource(0, OF_3D), index_to_z, ins(MAD, {to(TEMP, 0, Z), r0, number(.25f), number(.125f)}), uv_to_xy,
                                    ins(SAMPLE_L, {o0, r0, t0, sampler(0), number(0)})});
static const Shader cube = pixel({dcl_sampler(0), dcl_resource(0, OF_CUBE), ins(MAD, {to(TEMP, 0, XYZ), from(INPUT, 1, swizzle(0, 1, 1, 1)), number(2, -2, 0, 0), number(-1, 1, 1, 0)}),
                                  ins(SAMPLE_L, {o0, r0, t0, sampler(0), number(0)})});
static const Shader line = pixel({dcl_sampler(0), dcl_resource(0, OF_1D), ins(SAMPLE_L, {o0, uv, t0, sampler(0), number(0)})});
static const Shader element = pixel({dcl_resource(0, OF_BUFFER), ins(LD, {o0, index0, t0})});
static const Shader raw = pixel({ins(DCL_RAW, {{0x00107000, 0}}), ins(LD_RAW, {o0, index0, t0})});
static const Shader structured = pixel({ins(DCL_STRUCTURED, {{0x00107000, 0, 16}}), ins(LD_STRUCTURED, {o0, index0, {0x00004001, 0}, t0})});

// A target of 256 by 256, and drawing rectangles into it.
template <class T> struct Canvas {
  T t;
  Texture desc;
  typename T::Resource target, corners, indices;
  typename T::Rtv view;
  typename T::Vs vs;
  typename T::Layout layout;
  Reader<T> reader;
  Picture p;

  Canvas() : desc(target_desc()), target(t.texture(desc)), view(t.target(target, desc)), vs(t.vertex_shader(place)), reader(t, desc) {
    layout = t.layout({{"CORNER", DXGI_FORMAT_R32G32_FLOAT, 0, 0, 0}, {"PLACE", DXGI_FORMAT_R32G32B32A32_FLOAT, 1, 0, 1},
                       {"VALUE", DXGI_FORMAT_R8G8B8A8_UINT, 1, 16, 1}, {"DEPTH", DXGI_FORMAT_R16_SINT, 1, 20, 1}}, place);
    // What nobody should draw comes first in each of these.
    static const float c[] = {9, 9, 9, 9, 0, 0, 1, 0, 0, 1, 1, 1};
    static const uint16_t i[] = {99, 99, 99, 0, 1, 2, 2, 1, 3, 99};
    corners = buffer(c, sizeof c, D3D11_BIND_VERTEX_BUFFER), indices = buffer(i, sizeof i, D3D11_BIND_INDEX_BUFFER);
    t.set_vertices(0, corners, 8, 0);
    t.set_indices(indices, DXGI_FORMAT_R16_UINT, 4);
    t.set_topology(D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
    t.set_layout(layout);
    t.set_vs(vs);
    t.set_viewport({0, 0, 256, 256, 0, 1});
    t.set_targets({view});
    t.clear(view, {0, 0, 1, 1});
  }
  static Texture target_desc(DXGI_FORMAT f = RGBA) {
    Texture x;
    x.format = f, x.bind = D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE;
    return x;
  }
  typename T::Resource buffer(const void *data, size_t size, uint32_t bind, uint32_t misc = 0, uint32_t stride = 0) {
    return t.buffer({UINT(size), D3D11_USAGE_DEFAULT, bind, 0, misc, stride}, data);
  }
  void place_at(std::vector<Rectangle> r) {
    r.insert(r.begin(), Rectangle::at(0, 0, 256, 256, {255, 0, 255, 255}));
    t.set_vertices(1, buffer(r.data(), r.size() * sizeof r[0], D3D11_BIND_VERTEX_BUFFER), sizeof r[0], 0);
  }
  void draw(const std::vector<Rectangle> &r) {
    place_at(r);
    t.draw_indexed_instanced(6, uint32_t(r.size()), 1, 2, 1);
  }
  void read() { reader.read(target, p); }
};

static D3D11_SAMPLER_DESC sampling(D3D11_FILTER f, D3D11_TEXTURE_ADDRESS_MODE u, D3D11_TEXTURE_ADDRESS_MODE v) {
  return {f, u, v, u, 0, 1, D3D11_COMPARISON_NEVER, {1, .5f, 0, 1}, 0, D3D11_FLOAT32_MAX};
}
constexpr D3D11_TEXTURE_ADDRESS_MODE WRAP = D3D11_TEXTURE_ADDRESS_WRAP, CLAMP = D3D11_TEXTURE_ADDRESS_CLAMP;
constexpr D3D11_FILTER NEAREST = D3D11_FILTER_MIN_MAG_MIP_POINT;
static D3D11_SHADER_RESOURCE_VIEW_DESC view_of(D3D11_SRV_DIMENSION kind, uint32_t mip, uint32_t mips, uint32_t first = 0, uint32_t count = 1,
                                               DXGI_FORMAT f = RGBA) {
  D3D11_SHADER_RESOURCE_VIEW_DESC v = {};
  v.Format = f, v.ViewDimension = kind;
  v.Texture2DArray = {mip, mips, first, count}; // the others begin in the same way
  return v;
}

// The texel x, y of a level of a slice: each has a color of its own.
static std::array<int, 4> texel(int x, int y, int slice, int mip) { return {40 + x * 50, 40 + y * 50, slice * 40, 255 - mip * 60}; }
struct Texels {
  std::vector<std::vector<uint8_t>> data;
  std::vector<D3D11_SUBRESOURCE_DATA> list;
  // Of a volume, slices of one level are one after the other.
  Texels(int w, int h, int mips, int slices, bool is_volume = false) {
    for (int s = 0; s < (is_volume ? 1 : slices); s++)
      for (int m = 0; m < mips; m++) {
        std::vector<uint8_t> b;
        for (int z = s; z < (is_volume ? std::max(slices >> m, 1) : s + 1); z++)
          for (int y = 0; y < std::max(h >> m, 1); y++)
            for (int x = 0; x < std::max(w >> m, 1); x++)
              for (int v : texel(x, y, z, m)) b.push_back(uint8_t(v));
        data.push_back(b);
        uint32_t row = std::max(w >> m, 1) * 4;
        list.push_back({nullptr, row, row * std::max(h >> m, 1)});
      }
    for (size_t i = 0; i < data.size(); i++) list[i].pSysMem = data[i].data();
  }
};

// Textures of every kind, parts of them, buffers, samplers; in cells of 32 by 32.
template <class T> Picture textures() {
  Canvas<T> c;
  T &t = c.t;
  int n = 0;
  auto cell = [&](const Shader &s, typename T::Srv v, std::array<uint8_t, 4> value = {}) {
    t.set_ps(t.pixel_shader(s));
    t.set_ps_view(v);
    c.draw({Rectangle::at(n % 8 * 32, n / 8 * 32, 32, 32, value)});
    n++;
  };
  auto point = t.sampler(sampling(NEAREST, CLAMP, CLAMP));
  t.set_ps_sampler(point);
  Texture d;
  d.width = d.height = 4, d.mips = 3;
  auto two = t.texture(d, Texels(4, 4, 3, 1).list.data());
  cell(level, t.view(two, view_of(D3D11_SRV_DIMENSION_TEXTURE2D, 0, 3)), {0});
  cell(level, t.view(two, view_of(D3D11_SRV_DIMENSION_TEXTURE2D, 0, 3)), {1});
  cell(level, t.view(two, view_of(D3D11_SRV_DIMENSION_TEXTURE2D, 1, 2)), {1});
  cell(plain, t.view(two, view_of(D3D11_SRV_DIMENSION_TEXTURE2D, 0, 1)));
  d.array = 4;
  auto array = t.texture(d, Texels(4, 4, 3, 4).list.data());
  cell(slice, t.view(array, view_of(D3D11_SRV_DIMENSION_TEXTURE2DARRAY, 1, 1, 1, 2)), {1});
  cell(plain, t.view(array, view_of(D3D11_SRV_DIMENSION_TEXTURE2DARRAY, 0, 3, 3, 1)));
  d = {}, d.kind = ddi::TEXTURE1D, d.width = 4, d.mips = 2;
  cell(line, t.view(t.texture(d, Texels(4, 1, 2, 1).list.data()), view_of(D3D11_SRV_DIMENSION_TEXTURE1D, 0, 2)));
  d = {}, d.kind = ddi::TEXTURE3D, d.width = d.height = d.depth = 4, d.mips = 2;
  cell(volume, t.view(t.texture(d, Texels(4, 4, 2, 4, true).list.data()), view_of(D3D11_SRV_DIMENSION_TEXTURE3D, 0, 2)), {2});
  d = {}, d.kind = ddi::TEXTURECUBE, d.width = d.height = 4, d.array = 6;
  cell(cube, t.view(t.texture(d, Texels(4, 4, 1, 6).list.data()), view_of(D3D11_SRV_DIMENSION_TEXTURECUBE, 0, 1)));

  // Buffers: of a format, without one, of structures.
  float f[32];
  for (int i = 0; i < 32; i++) f[i] = i / 32.f;
  auto of_buffer = [](DXGI_FORMAT x, uint32_t first, uint32_t count, bool is_raw) {
    D3D11_SHADER_RESOURCE_VIEW_DESC v = {};
    v.Format = x, v.ViewDimension = is_raw ? D3D11_SRV_DIMENSION_BUFFEREX : D3D11_SRV_DIMENSION_BUFFER;
    v.BufferEx = {first, count, is_raw ? UINT(D3D11_BUFFEREX_SRV_FLAG_RAW) : 0};
    return v;
  };
  constexpr uint32_t SRV = D3D11_BIND_SHADER_RESOURCE;
  cell(element, t.view(c.buffer(f, sizeof f, SRV), of_buffer(DXGI_FORMAT_R32G32B32A32_FLOAT, 2, 4, false)), {1});
  cell(raw, t.view(c.buffer(f, sizeof f, SRV, D3D11_RESOURCE_MISC_BUFFER_ALLOW_RAW_VIEWS), of_buffer(DXGI_FORMAT_R32_TYPELESS, 4, 12, true)), {16});
  cell(structured, t.view(c.buffer(f, sizeof f, SRV, D3D11_RESOURCE_MISC_BUFFER_STRUCTURED, 16), of_buffer(DXGI_FORMAT_UNKNOWN, 3, 4, false)), {2});

  // Beside the texture: from -0.5 to 1.5.
  auto one = t.view(two, view_of(D3D11_SRV_DIMENSION_TEXTURE2D, 0, 1));
  t.set_ps_sampler(t.sampler(sampling(NEAREST, WRAP, CLAMP))), cell(wide, one);
  t.set_ps_sampler(t.sampler(sampling(NEAREST, D3D11_TEXTURE_ADDRESS_MIRROR, D3D11_TEXTURE_ADDRESS_BORDER))), cell(wide, one);
  t.set_ps_sampler(t.sampler(sampling(D3D11_FILTER_MIN_MAG_MIP_LINEAR, CLAMP, CLAMP))), cell(wide, one);
  auto high = sampling(NEAREST, CLAMP, CLAMP);
  high.MinLOD = 2;
  t.set_ps_sampler(t.sampler(high)), cell(level, t.view(two, view_of(D3D11_SRV_DIMENSION_TEXTURE2D, 0, 3)), {0});
  c.read();

  // The middle of texel 1, 2 of a cell is at 12, 20; of a level with 2 by 2, of 0, 1 at 8, 24.
  auto &p = c.p;
  auto at = [&](int cell, int x, int y, std::array<int, 4> color, int line) { expect(p, 0, cell % 8 * 32 + x, cell / 8 * 32 + y, color, line); };
  at(0, 12, 20, texel(1, 2, 0, 0), __LINE__);
  at(1, 8, 24, texel(0, 1, 0, 1), __LINE__);
  at(2, 8, 24, texel(0, 0, 0, 2), __LINE__);
  at(3, 12, 20, texel(1, 2, 0, 0), __LINE__);
  at(4, 8, 24, texel(0, 1, 2, 1), __LINE__);
  at(5, 12, 20, texel(1, 2, 3, 0), __LINE__);
  at(6, 12, 20, texel(1, 0, 0, 0), __LINE__);
  at(7, 12, 20, texel(1, 2, 2, 0), __LINE__);
  at(8, 12, 20, texel(1, 2, 4, 0), __LINE__); // +Z
  auto numbers = [](int first) -> std::array<int, 4> { return {first * 255 / 32, (first + 1) * 255 / 32, (first + 2) * 255 / 32, (first + 3) * 255 / 32}; };
  at(9, 16, 16, numbers(12), __LINE__);
  at(10, 16, 16, numbers(8), __LINE__);
  at(11, 16, 16, numbers(20), __LINE__);
  at(12, 2, 2, texel(2, 0, 0, 0), __LINE__); // -.375: .625 when repeated, 0 when clamped
  at(13, 2, 16, texel(1, 2, 0, 0), __LINE__); // mirrored
  at(13, 16, 2, {255, 128, 0, 255}, __LINE__); // beside it
  at(14, 16, 16, {121, 121, 0, 255}, __LINE__); // between four texels, at 1.625, 1.625
  at(15, 16, 16, texel(0, 0, 0, 2), __LINE__);
  PIXEL(0, 200, 200, {0, 0, 255, 255});
  return p;
}

static D3D11_DEPTH_STENCIL_DESC depth_state(bool on, bool write, D3D11_COMPARISON_FUNC f) {
  D3D11_DEPTH_STENCIL_DESC s = {on, write ? D3D11_DEPTH_WRITE_MASK_ALL : D3D11_DEPTH_WRITE_MASK_ZERO, f, FALSE, 0xFF, 0xFF, {}, {}};
  s.FrontFace = s.BackFace = {D3D11_STENCIL_OP_KEEP, D3D11_STENCIL_OP_KEEP, D3D11_STENCIL_OP_KEEP, D3D11_COMPARISON_ALWAYS};
  return s;
}

// Depth, stencil with its two sides, rasterizer states, scissors, and depth as a texture.
template <class T> Picture depths() {
  Canvas<T> c;
  T &t = c.t;
  Texture z;
  z.format = DXGI_FORMAT_R24G8_TYPELESS, z.array = 2, z.bind = D3D11_BIND_DEPTH_STENCIL | D3D11_BIND_SHADER_RESOURCE;
  auto depths = t.texture(z);
  constexpr auto D24S8 = DXGI_FORMAT_D24_UNORM_S8_UINT;
  auto other = t.depth_target(depths, {D24S8, 0, 0, 1, 0}), dsv = t.depth_target(depths, {D24S8, 0, 1, 1, 0});
  auto read_only = t.depth_target(depths, {D24S8, 0, 1, 1, D3D11_DSV_READ_ONLY_DEPTH | D3D11_DSV_READ_ONLY_STENCIL});
  t.clear_depth(other, D3D11_CLEAR_DEPTH | D3D11_CLEAR_STENCIL, 0, 0);
  t.clear_depth(dsv, D3D11_CLEAR_DEPTH, .5f, 99);
  t.clear_depth(dsv, D3D11_CLEAR_STENCIL, 0, 3);
  t.set_targets({c.view}, dsv);
  auto solid = t.pixel_shader(value);
  t.set_ps(solid);
  const std::array<uint8_t, 4> RED = {255, 0, 0, 255}, GREEN = {0, 255, 0, 255}, WHITE = {255, 255, 255, 255};

  // Row 0, depth: in front of 1/2, behind it, then between both without writing, then behind that.
  t.set_depth(t.depth(depth_state(true, true, D3D11_COMPARISON_LESS)));
  c.draw({Rectangle::at(0, 0, 32, 32, RED, 32), Rectangle::at(32, 0, 32, 32, RED, 96)});
  t.set_depth(t.depth(depth_state(true, false, D3D11_COMPARISON_GREATER)));
  c.draw({Rectangle::at(0, 0, 16, 16, GREEN, 48)});
  c.draw({Rectangle::at(0, 0, 8, 8, WHITE, 40)});
  // Without writing: a pixel of no depth test at all.
  t.set_depth(t.depth(depth_state(false, true, D3D11_COMPARISON_NEVER)));
  c.draw({Rectangle::at(64, 0, 32, 32, RED, 127)});

  // Row 1, stencil: 3 is there. Fronts set 0x5A where it is 3, backs count up, in the low 4 bits.
  D3D11_RASTERIZER_DESC1 both = {D3D11_FILL_SOLID, D3D11_CULL_NONE, FALSE, 0, 0, 0, TRUE, FALSE, FALSE, FALSE, 0};
  t.set_raster(t.raster(both));
  auto s = depth_state(false, false, D3D11_COMPARISON_ALWAYS);
  s.StencilEnable = TRUE;
  s.FrontFace = {D3D11_STENCIL_OP_ZERO, D3D11_STENCIL_OP_ZERO, D3D11_STENCIL_OP_REPLACE, D3D11_COMPARISON_NOT_EQUAL};
  s.BackFace = {D3D11_STENCIL_OP_ZERO, D3D11_STENCIL_OP_ZERO, D3D11_STENCIL_OP_INCR, D3D11_COMPARISON_ALWAYS};
  s.StencilWriteMask = 0x0F;
  t.set_depth(t.depth(s), 0x5A);
  c.draw({Rectangle::at(0, 32, 32, 32, GREEN), Rectangle::at(64, 32, -32, 32, GREEN)}); // 0x0A and 4
  s.FrontFace = s.BackFace = {D3D11_STENCIL_OP_KEEP, D3D11_STENCIL_OP_KEEP, D3D11_STENCIL_OP_KEEP, D3D11_COMPARISON_EQUAL};
  auto equal = t.depth(s);
  t.set_depth(equal, 0x0A), c.draw({Rectangle::at(0, 32, 96, 16, RED)});
  t.set_depth(equal, 4), c.draw({Rectangle::at(0, 32, 96, 16, WHITE)});
  s.StencilReadMask = 1; // of 3, as of 0x0B
  t.set_targets({c.view}, read_only);
  t.set_depth(t.depth(s), 0x0B), c.draw({Rectangle::at(0, 48, 96, 16, {128, 128, 128, 255})});

  // Row 2: what is culled, with a scissor.
  t.set_targets({c.view}, dsv);
  t.set_depth(t.depth(depth_state(false, false, D3D11_COMPARISON_ALWAYS)));
  auto r = both;
  r.CullMode = D3D11_CULL_BACK, r.ScissorEnable = TRUE;
  t.set_scissor({8, 72, 200, 88});
  t.set_raster(t.raster(r)), c.draw({Rectangle::at(0, 64, 32, 32, RED), Rectangle::at(64, 64, -32, 32, RED)});
  r.CullMode = D3D11_CULL_FRONT;
  t.set_raster(t.raster(r)), c.draw({Rectangle::at(64, 64, 32, 32, RED), Rectangle::at(128, 64, -32, 32, RED)});
  r.FrontCounterClockwise = TRUE;
  t.set_raster(t.raster(r)), c.draw({Rectangle::at(128, 64, 32, 32, RED), Rectangle::at(192, 64, -32, 32, RED)});
  r = both, r.FillMode = D3D11_FILL_WIREFRAME;
  auto wire = Rectangle::at(192, 64, 24, 24, RED);
  wire.x += .5f / 128, wire.y -= .5f / 128; // through the middles of pixels
  t.set_raster(t.raster(r)), c.draw({wire});
  // A bias of the depth (drivers may differ in its unit by 2, so the limit decides), and depths that the viewport moves and nothing clips.
  r = both, r.DepthBias = -(1 << 23), r.DepthBiasClamp = -.25f, r.DepthClipEnable = FALSE;
  t.set_raster(t.raster(r));
  t.set_depth(t.depth(depth_state(true, true, D3D11_COMPARISON_ALWAYS)));
  c.draw({Rectangle::at(224, 64, 32, 16, RED, 96)});
  t.set_viewport({0, 0, 256, 256, .25f, .5f});
  t.set_raster(t.raster(both)), c.draw({Rectangle::at(224, 80, 32, 16, RED, 64)});
  t.set_viewport({0, 0, 256, 256, 0, 1});

  // The lower half: the depths of the upper one. They may stay bound if nothing can write them.
  t.set_depth(t.depth(depth_state(false, false, D3D11_COMPARISON_ALWAYS)));
  t.set_targets({c.view}, read_only);
  t.set_ps_sampler(t.sampler(sampling(NEAREST, CLAMP, CLAMP)));
  t.set_ps(t.pixel_shader(plain));
  t.set_ps_view(t.view(depths, view_of(D3D11_SRV_DIMENSION_TEXTURE2DARRAY, 0, 1, 1, 1, DXGI_FORMAT_R24_UNORM_X8_TYPELESS)));
  c.draw({Rectangle::at(0, 128, 256, 256, {})});
  c.read();

  auto &p = c.p;
  const std::array<int, 4> red = {255, 0, 0, 255}, green = {0, 255, 0, 255}, white = {255, 255, 255, 255}, back = {0, 0, 255, 255};
  PIXEL(0, 24, 24, red), PIXEL(0, 12, 12, green), PIXEL(0, 4, 4, white), PIXEL(0, 48, 16, back), PIXEL(0, 80, 16, red);
  PIXEL(0, 16, 40, red), PIXEL(0, 48, 40, white), PIXEL(0, 80, 40, back);
  PIXEL(0, 16, 56, green), PIXEL(0, 48, 56, green), PIXEL(0, 80, 56, {128, 128, 128, 255});
  PIXEL(0, 16, 80, red), PIXEL(0, 4, 80, back), PIXEL(0, 16, 68, back), PIXEL(0, 48, 80, back);
  PIXEL(0, 80, 80, back), PIXEL(0, 112, 80, red), PIXEL(0, 144, 80, red), PIXEL(0, 176, 80, back);
  PIXEL(0, 192, 80, red), PIXEL(0, 200, 75, back);
  PIXEL(0, 16, 144, {64, 0, 0, 255}), PIXEL(0, 48, 144, {128, 0, 0, 255});
  PIXEL(0, 240, 128 + 72, {128, 0, 0, 255}), PIXEL(0, 240, 128 + 88, {96, 0, 0, 255});
  return p;
}

// Several targets, blending, masks, several samples for each pixel, targets of integers.
template <class T> Picture blending() {
  Canvas<T> c;
  T &t = c.t;
  auto second = t.texture(c.desc);
  auto second_view = t.target(second, c.desc);
  t.clear(c.view, {.2f, .4f, .6f, .8f}), t.clear(second_view, {.2f, .4f, .6f, .8f}); // 51, 102, 153, 204
  t.set_targets({c.view, second_view});
  t.set_ps(t.pixel_shader(two_values));
  D3D11_BLEND_DESC1 b = {};
  b.IndependentBlendEnable = TRUE;
  for (auto &x : b.RenderTarget) x = {FALSE, FALSE, D3D11_BLEND_ONE, D3D11_BLEND_ZERO, D3D11_BLEND_OP_ADD, D3D11_BLEND_ONE, D3D11_BLEND_ZERO, D3D11_BLEND_OP_ADD, D3D11_LOGIC_OP_NOOP, 15};
  b.RenderTarget[0] = {TRUE, FALSE, D3D11_BLEND_SRC_ALPHA, D3D11_BLEND_INV_SRC_ALPHA, D3D11_BLEND_OP_ADD, D3D11_BLEND_ZERO, D3D11_BLEND_BLEND_FACTOR, D3D11_BLEND_OP_ADD, D3D11_LOGIC_OP_NOOP, 15};
  b.RenderTarget[1].RenderTargetWriteMask = D3D11_COLOR_WRITE_ENABLE_GREEN | D3D11_COLOR_WRITE_ENABLE_ALPHA;
  // Two instances: their numbers are added to the last value, 127 and 128.
  t.set_blend(t.blend(b), {0, 0, 0, .5f});
  c.draw({Rectangle::at(0, 0, 32, 32, {200, 100, 50, 127}), Rectangle::at(32, 0, 32, 32, {200, 100, 50, 126})});
  b.RenderTarget[0].BlendOp = D3D11_BLEND_OP_MAX, b.RenderTarget[0].DestBlendAlpha = D3D11_BLEND_ONE;
  t.set_blend(t.blend(b));
  c.draw({Rectangle::at(64, 0, 32, 32, {200, 100, 50, 255})});
  t.set_blend(nullptr);
  c.draw({Rectangle::at(96, 0, 32, 32, {1, 2, 3, 4})});
  c.read();
  c.reader.read(second, c.p);
  auto &p = c.p;
  PIXEL(0, 16, 16, {125, 101, 102, 102}), PIXEL(0, 48, 16, {125, 101, 102, 102}), PIXEL(0, 80, 16, {200, 102, 153, 204}), PIXEL(0, 112, 16, {1, 2, 3, 4});
  PIXEL(1, 16, 16, {51, 50, 153, 200}), PIXEL(1, 112, 16, {4, 3, 2, 1}), PIXEL(1, 200, 200, {51, 102, 153, 204});

  // Four samples, of which a mask takes two; then half a pixel is covered.
  auto many = c.desc;
  many.samples = 4, many.bind = D3D11_BIND_RENDER_TARGET;
  auto samples = t.texture(many);
  auto samples_view = t.target(samples, many);
  t.clear(samples_view, {0, 0, 0, 1});
  t.set_targets({samples_view});
  t.set_ps(t.pixel_shader(value));
  t.set_blend(nullptr, {1, 1, 1, 1}, 3);
  c.draw({Rectangle::at(0, 0, 32, 32, {200, 100, 50, 255})});
  D3D11_BLEND_DESC1 coverage = {};
  coverage.AlphaToCoverageEnable = TRUE;
  for (auto &x : coverage.RenderTarget) x = b.RenderTarget[7];
  t.set_blend(t.blend(coverage));
  c.draw({Rectangle::at(32, 0, 32, 32, {200, 200, 200, 0}), Rectangle::at(64, 0, 32, 32, {200, 200, 200, 254})});
  t.set_blend(nullptr);
  c.draw({Rectangle::at(96, 0, 32, 32, {200, 200, 200, 255})});
  auto slanted = Rectangle::at(128, 0, 32, 32, {255, 255, 255, 255});
  slanted.x += .5f / 128; // half a pixel
  c.draw({slanted});
  t.resolve(second, samples, RGBA);
  c.reader.read(second, p);
  PIXEL(2, 16, 16, {100, 50, 25, 255}), PIXEL(2, 48, 16, {0, 0, 0, 255}), PIXEL(2, 80, 16, {200, 200, 200, 255}), PIXEL(2, 112, 16, {200, 200, 200, 255});
  PIXEL(2, 128, 16, {128, 128, 128, 255}), PIXEL(2, 129, 16, {255, 255, 255, 255});

  // Integers go through as they are, and a view may be of one slice of a volume.
  auto integers = Canvas<T>::target_desc(DXGI_FORMAT_R8G8B8A8_UINT);
  auto ints = t.texture(integers);
  Target of_ints;
  of_ints.format = integers.format;
  auto ints_view = t.target(ints, integers, of_ints);
  t.clear(ints_view, {9, 8, 7, 6});
  t.set_targets({ints_view});
  t.set_ps(t.pixel_shader(value_uint));
  c.draw({Rectangle::at(0, 0, 32, 32, {1, 128, 254, 0}), Rectangle::at(32, 0, 32, 32, {1, 128, 254, 0})});
  Reader<T>(t, integers).read(ints, p);
  PIXEL(3, 16, 16, {1, 128, 254, 0}), PIXEL(3, 48, 16, {1, 128, 254, 1}), PIXEL(3, 200, 200, {9, 8, 7, 6});
  auto deep = c.desc;
  deep.kind = ddi::TEXTURE3D, deep.depth = 4, deep.mips = 2, deep.width = deep.height = 512;
  auto box = t.texture(deep);
  Target part;
  part.mip = 1, part.first = 1, part.count = 1;
  auto box_view = t.target(box, deep, part);
  t.clear(box_view, {1, 0, 0, 1});
  t.set_targets({box_view});
  t.set_ps(t.pixel_shader(value));
  c.draw({Rectangle::at(0, 0, 32, 32, {1, 128, 254, 3})});
  const D3D11_BOX middle = {0, 0, 1, 256, 256, 2};
  t.copy_region(second, 0, 0, 0, 0, box, 1, &middle);
  c.reader.read(second, p);
  PIXEL(4, 16, 16, {1, 128, 254, 3}), PIXEL(4, 48, 16, {255, 0, 0, 255});
  return p;
}

// Copies and updates of parts, mip levels made by the GPU, the other ways to draw.
template <class T> Picture copies() {
  Canvas<T> c;
  T &t = c.t;
  std::vector<std::array<uint8_t, 4>> image(64 * 64);
  for (int i = 0; i < 64 * 64; i++) image[i] = {uint8_t(i % 64 * 4), uint8_t(i / 64 * 4), 77, 255};
  // A part of an image goes to 10, 20; from there, smaller, to 100, 100; buffers and volumes likewise.
  D3D11_BOX to = {10, 20, 0, 42, 52, 1};
  t.update(c.target, 0, &to, image.data(), 64 * 4, 0);
  Texture d;
  d.width = d.height = 64, d.mips = 2, d.array = 3;
  auto array = t.texture(d);
  for (int i = 0; i < 6; i++) t.update(array, i, nullptr, image.data(), 64 * 4, 0);
  D3D11_BOX all = {0, 0, 0, 32, 32, 1};
  t.update(array, 2 * 1 + 1, &all, &image[64 * 32 + 32], 64 * 4, 0); // level 1 of slice 1: the lower right part
  D3D11_BOX part = {4, 8, 0, 20, 24, 1};
  t.copy_region(c.target, 0, 100, 100, 0, array, 2 * 1 + 1, &part);
  d = {}, d.kind = ddi::TEXTURE3D, d.width = d.height = 32, d.depth = 4;
  auto volume = t.texture(d);
  D3D11_BOX slices = {0, 0, 2, 32, 32, 4};
  t.update(volume, 0, &slices, image.data(), 64 * 4, 64 * 32 * 4);
  D3D11_BOX last = {0, 0, 3, 32, 32, 4};
  t.copy_region(c.target, 0, 130, 100, 0, volume, 0, &last);

  // Constants: one buffer for two draws, seen through two windows; then a new one in place.
  std::vector<std::array<float, 4>> numbers(64);
  numbers[16] = {1, 0, 0, 1}, numbers[32] = {0, 1, 0, 1};
  auto cb = c.buffer(numbers.data(), 1024, D3D11_BIND_CONSTANT_BUFFER);
  t.set_ps(t.pixel_shader(constants));
  t.set_ps_constants(cb, 16, 16), c.draw({Rectangle::at(200, 0, 16, 16, {})});
  t.set_ps_constants(cb, 32, 16), c.draw({Rectangle::at(216, 0, 16, 16, {})});
  numbers[32] = {1, 1, 1, 1};
  t.update(cb, 0, nullptr, numbers.data(), 0, 0);
  c.draw({Rectangle::at(232, 0, 16, 16, {})});

  // The corners from another buffer, by the other ways to draw.
  t.set_ps(t.pixel_shader(value));
  static const float more[] = {0, 0, .5f, 0, 0, .5f, .5f, .5f};
  auto corners = t.buffer({64, D3D11_USAGE_DEFAULT, D3D11_BIND_VERTEX_BUFFER, 0, 0, 0});
  D3D11_BOX bytes = {32, 0, 0, 64, 1, 1};
  t.update(corners, 0, &bytes, more, 0, 0);
  t.set_vertices(0, corners, 8, 16);
  t.set_topology(D3D11_PRIMITIVE_TOPOLOGY_TRIANGLESTRIP);
  c.place_at({Rectangle::at(200, 32, 32, 32, {10, 20, 30, 40}), Rectangle::at(224, 32, 32, 32, {50, 60, 70, 80})});
  t.draw_instanced(4, 2, 2, 1);
  static const uint32_t wide_indices[] = {7, 7, 10, 11, 12, 13};
  t.set_indices(c.buffer(wide_indices, sizeof wide_indices, D3D11_BIND_INDEX_BUFFER), DXGI_FORMAT_R32_UINT, 4);
  c.place_at({});
  t.set_vertices(1, c.buffer(std::vector<Rectangle>{Rectangle::at(200, 64, 32, 32, {90, 91, 92, 93})}.data(), 24, D3D11_BIND_VERTEX_BUFFER), 24, 0);
  t.draw_indexed(4, 1, -8);

  // Level 2 of a texture of one color in its left half, and another in its right.
  t.set_vertices(0, c.corners, 8, 0), t.set_indices(c.indices, DXGI_FORMAT_R16_UINT, 4), t.set_topology(D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
  auto levels = c.desc;
  levels.width = levels.height = 8, levels.mips = 4, levels.generate_mips = true;
  auto mips = t.texture(levels);
  std::array<uint8_t, 4> halves[8];
  for (int i = 0; i < 8; i++) halves[i] = i < 4 ? std::array<uint8_t, 4>{200, 0, 0, 255} : std::array<uint8_t, 4>{0, 100, 0, 255};
  t.update(mips, 0, nullptr, halves, 0, 0);
  auto all_levels = t.view(mips, view_of(D3D11_SRV_DIMENSION_TEXTURE2D, 0, 4));
  t.generate_mips(all_levels);
  t.set_ps_sampler(t.sampler(sampling(NEAREST, CLAMP, CLAMP)));
  t.set_ps(t.pixel_shader(level));
  t.set_ps_view(all_levels);
  c.draw({Rectangle::at(0, 200, 32, 32, {2})});
  c.draw({Rectangle::at(32, 200, 32, 32, {3})});
  c.read();

  auto &p = c.p;
  PIXEL(0, 10, 20, {0, 0, 77, 255}), PIXEL(0, 41, 51, {124, 124, 77, 255}), PIXEL(0, 42, 52, {0, 0, 255, 255});
  PIXEL(0, 100, 100, {144, 160, 77, 255}), PIXEL(0, 115, 115, {204, 220, 77, 255}), PIXEL(0, 116, 116, {0, 0, 255, 255});
  PIXEL(0, 135, 110, {20, 168, 77, 255});
  PIXEL(0, 208, 8, {255, 0, 0, 255}), PIXEL(0, 224, 8, {0, 255, 0, 255}), PIXEL(0, 240, 8, {255, 255, 255, 255});
  PIXEL(0, 208, 40, {10, 20, 30, 40}), PIXEL(0, 232, 40, {50, 60, 70, 81}), PIXEL(0, 220, 52, {0, 0, 255, 255});
  PIXEL(0, 208, 72, {90, 91, 92, 93});
  PIXEL(0, 8, 216, {200, 0, 0, 255}), PIXEL(0, 24, 216, {0, 100, 0, 255}), PIXEL(0, 48, 216, {100, 50, 0, 255});
  return p;
}

// The triangle of triangle.cpp, and what is measured with it.
template <class T> struct Triangle {
  T t;
  Texture desc;
  typename T::Resource target, constants[2], dynamic;
  typename T::Rtv view;
  Reader<T> reader;

  explicit Triangle(float size = 1) : desc(Canvas<T>::target_desc(BGRA)), target(t.texture(desc)), view(t.target(target, desc, {BGRA})), reader(t, desc) {
    // v.at = float4(at * scale.xy, 0, 1); v.color = color, and float4(v.color, 1)
    const Registers in = {{"POSITION", 0, NONE, XY, F32}, {"COLOR", 0, NONE, XYZ, F32}};
    const Registers out = {{"SV_Position", 0, POSITION, XYZW, F32}, {"COLOR", 0, NONE, XYZ, F32}};
    Shader vs = shader(VERTEX, in, out, {dcl_constants(0, 1), ins(MUL, {to(OUTPUT, 0, XY), from(INPUT, 0), constant(0, 0)}),
                                         ins(MOV, {to(OUTPUT, 0, Z | W), number(0, 0, 0, 1)}), ins(MOV, {to(OUTPUT, 1, XYZ), from(INPUT, 1)})});
    Shader ps = shader(PIXEL, out, {{"SV_Target", 0, NONE, XYZW, F32}}, {ins(MOV, {to(OUTPUT, 0, XYZ), from(INPUT, 1)}), ins(MOV, {to(OUTPUT, 0, W), number(1)})});
    const float corners[] = {0, .9f, 1, 0, 0, .9f, -.8f, 0, 1, 0, -.9f, -.8f, 0, 0, 1}, scale[] = {.9f * size, .9f * size, 0, 0};
    auto vertices = t.buffer({sizeof corners, D3D11_USAGE_IMMUTABLE, D3D11_BIND_VERTEX_BUFFER, 0, 0, 0}, corners);
    for (auto &b : constants) b = t.buffer({sizeof scale, D3D11_USAGE_IMMUTABLE, D3D11_BIND_CONSTANT_BUFFER, 0, 0, 0}, scale);
    dynamic = t.buffer({256, D3D11_USAGE_DYNAMIC, D3D11_BIND_CONSTANT_BUFFER, D3D11_CPU_ACCESS_WRITE, 0, 0});
    t.set_targets({view});
    t.set_viewport({0, 0, 256, 256, 0, 1});
    t.clear(view, {.1f, .2f, .3f, 1});
    t.set_layout(t.layout({{"POSITION", DXGI_FORMAT_R32G32_FLOAT, 0, 0, 0}, {"COLOR", DXGI_FORMAT_R32G32B32_FLOAT, 0, 8, 0}}, vs));
    t.set_vertices(0, vertices, 20, 0);
    t.set_topology(D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
    t.set_vs(t.vertex_shader(vs));
    t.set_vs_constants(constants[0]);
    t.set_ps(t.pixel_shader(ps));
  }
  void draw() { t.draw(3, 0); }
  void bind(int i) { t.set_vs_constants(constants[i & 1]); }
  void map() { t.map(dynamic, D3D11_MAP_WRITE_DISCARD), t.unmap(dynamic, D3D11_MAP_WRITE_DISCARD); }
  Picture read() {
    Picture p;
    reader.read(target, p);
    return p;
  }
};
template <class T> Picture triangle() {
  Triangle<T> s;
  s.draw();
  Picture p = s.read();
  // The background, and a color in the middle that is made of all three corners.
  PIXEL(0, 0, 0, {77, 51, 26, 255});
  const uint8_t *c = &p[(128 * 256 + 128) * 4];
  EXPECT(c[0] > 40 && c[1] > 40 && c[2] > 100);
  return p;
}

static void write(const char *file, const Picture &p) {
  FILE *f = fopen(file, "wb");
  uint32_t size[] = {256, 256};
  EXPECT(f && fwrite(size, sizeof size, 1, f) == 1 && fwrite(p.data(), 1, p.size(), f) == p.size() && !fclose(f));
}

static void compare(const char *name, Picture (*api)(), Picture (*ddi)(), const char *file = nullptr) {
  Picture a = api(), b = ddi();
  EXPECT(a.size() == b.size());
  size_t different = 0, drawn = 0;
  for (size_t i = 0; i < a.size(); i += 4) different += memcmp(&a[i], &b[i], 4) != 0, drawn += memcmp(&a[i], &a[a.size() - 4], 4) != 0;
  printf("%-10s %zu of %zu pixels differ, %zu are not background\n", name, different, a.size() / 4, drawn);
  if (file) write(file, b);
  EXPECT(different == 0 && drawn > 1000);
}

// --- Running for long

static int mappings() {
  int n = 0;
  if (FILE *f = fopen("/proc/self/maps", "r")) {
    for (int c; (c = fgetc(f)) != EOF;) n += c == '\n';
    fclose(f);
  }
  return n;
}

// A draw with a new binding needs a descriptor set, which in lavapipe is a mapping, and a process has
// 65530 of them. So they have to come back, however a program ends its frames and however slow the
// GPU is: with triangles of no area it has less to do than we, with large ones more.
static void long_run() {
  auto run = [&](const char *what, float size, int draws, int frame, auto end_of_frame) {
    Triangle<Ddi> s(size);
    int most = 0;
    for (int i = 1; i <= draws; i++) {
      s.bind(i), s.draw();
      if (i % frame == 0) end_of_frame(s);
      if (i % 1000 == 0) most = std::max(most, mappings());
    }
    s.read();
    printf("%d draws, %d a frame, size %.0f, %s: at most %d mappings\n", draws, frame, size, what, most);
    EXPECT(most < 50000);
  };
  auto flush = [](auto &s) { s.t.flush(); };
  auto targets = [](auto &s) { s.t.set_targets({}), s.t.set_targets({s.view}); };
  auto read = [](auto &s) { s.read(); };
  run("flush", 0, 400000, 1000, flush), run("flush", 1, 150000, 1000, flush), run("flush", 1, 150000, 5000, flush);
  run("other targets", 0, 400000, 1000, targets), run("other targets", 1, 150000, 1000, targets);
  run("reading the picture", 0, 400000, 1000, read);
}

// --- Measuring

static double now() { return std::chrono::duration<double, std::nano>(std::chrono::steady_clock::now().time_since_epoch()).count(); }

// Instructions of this thread so far, which others on the machine do not disturb; 0 if nobody counts.
static double instructions() {
  static const int fd = [] {
    perf_event_attr a = {};
    a.size = sizeof a, a.type = PERF_TYPE_HARDWARE, a.config = PERF_COUNT_HW_INSTRUCTIONS, a.exclude_kernel = a.exclude_hv = 1;
    return int(syscall(SYS_perf_event_open, &a, 0, -1, -1, 0));
  }();
  uint64_t n = 0;
  return fd >= 0 && ::read(fd, &n, sizeof n) == sizeof n ? double(n) : 0;
}

struct Cost {
  double time, instructions;
};
// What one call of `f` costs. What it causes elsewhere is waited for outside of that.
template <class T, class F> static Cost cost_of(T &t, int calls, F f) {
  double first = instructions(), start = now();
  for (int i = 0; i < calls; i++) f(t, i);
  double end = now(), last = instructions();
  t.read();
  return {(end - start) / calls, (last - first) / calls};
}

static void bench() {
  auto run = [&](const char *what, int rounds, int calls, auto f) {
    // Triangles without an area: nothing is filled, so the processor has less else to do.
    Triangle<Api> a(0);
    Triangle<Ddi> b(0);
    std::vector<double> times[3], counts[2];
    for (int i = 0; i < rounds; i++) {
      Cost x, y;
      if (i % 2) x = cost_of(a, calls, f), y = cost_of(b, calls, f);
      else y = cost_of(b, calls, f), x = cost_of(a, calls, f);
      times[0].push_back(x.time), times[1].push_back(y.time), times[2].push_back(y.time - x.time);
      counts[0].push_back(x.instructions), counts[1].push_back(y.instructions);
    }
    auto middle = [](std::vector<double> &v) { return std::sort(v.begin(), v.end()), v[v.size() / 2]; };
    printf("%-26s DXVK %5.1f ns, driver %5.1f ns, difference %5.1f; instructions: %.0f and %.0f\n", what, middle(times[0]), middle(times[1]),
           middle(times[2]), middle(counts[0]), middle(counts[1]));
  };
  run("draw", 301, 2000, [](auto &t, int) { t.draw(); });
  run("constant buffer", 301, 2000, [](auto &t, int i) { t.bind(i); });
  // DXVK takes a new descriptor set for each of these and uses none again before the end of a frame,
  // which never comes here. In lavapipe each is a mapping, and a process has 65530: stay below.
  run("constant buffer and draw", 101, 250, [](auto &t, int i) { t.bind(i), t.draw(); });
  run("map and unmap", 301, 2000, [](auto &t, int) { t.map(); });
}

int main(int argc, char **argv) {
  setvbuf(stdout, nullptr, _IOLBF, 0);
  if (argc > 1 && !strcmp(argv[1], "bench")) return bench(), 0;
#define COMPARE(x, ...) compare(#x, x<Api>, x<Ddi>, ##__VA_ARGS__)
  COMPARE(triangle, argc > 2 && !strcmp(argv[1], "picture") ? argv[2] : nullptr);
  COMPARE(textures);
  COMPARE(depths);
  COMPARE(blending);
  COMPARE(copies);
  long_run();
  puts("ok");
}
