// Draws on this system twice: through DXVK's Direct3D, and through the table of the driver, as
// d3d11.dll would. Every scene must give the same pictures, and have the colors that it should have.
// "draw_test picture FILE" also writes the driver's triangle for compare.py; "draw_test bench"
// measures instead what the way through the table costs.
#include "core.h"
#include "scenes.h"

System host;

// --- Through the table of the driver

static bool still_drawing; // what the runtime makes of it: an answer, not an error
static void set_error(void *, ddi::Result r) {
  if (r == ddi::STILL_DRAWING) return void(still_drawing = true);
  printf("FAILED: the driver reports %08x\n", unsigned(r)), exit(1);
}

struct Ddi {
  using Resource = ddi::Resource *;
  using Rtv = ddi::RenderTargetView *;
  using Dsv = ddi::DepthStencilView *;
  using Srv = ddi::ShaderResourceView *;
  using Uav = ddi::UnorderedAccessView *;
  using Gs = ddi::Shader *;
  using Query = ddi::Query *;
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
    host.log = [](const char *line) { if (!strncmp(line, "entry", 5) || strstr(line, ": error ")) puts(line); };
    ddi::OpenAdapter o = {};
    o.table = &adapter;
    DO(open_adapter(&o));
    static const ddi::CoreCallbacks callbacks = {set_error};
    ddi::CreateDevice c = {};
    c.table = &t;
    c.core_callbacks = &callbacks;
    c.flags = ddi::LEVEL_11_1 << ddi::LEVEL_SHIFT;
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
    uint32_t bind = (b.BindFlags & ~D3D11_BIND_UNORDERED_ACCESS) | (b.BindFlags & D3D11_BIND_UNORDERED_ACCESS ? ddi::BIND_UNORDERED_ACCESS : 0);
    uint32_t map = (b.CPUAccessFlags & D3D11_CPU_ACCESS_WRITE ? ddi::MAP_WRITE : 0) | (b.CPUAccessFlags & D3D11_CPU_ACCESS_READ ? ddi::MAP_READ : 0);
    ddi::CreateResource c = {&m, data ? &s : nullptr, ddi::BUFFER, uint32_t(b.Usage), bind, map, b.MiscFlags, 0, 1, 0, 1, 1, nullptr, b.StructureByteStride, 0, 0};
    return MAKE(resource, &c);
  }
  Resource texture(const Texture &x, const D3D11_SUBRESOURCE_DATA *data = nullptr) {
    std::vector<ddi::MipInfo> m;
    for (uint32_t i = 0; i < x.mips; i++) {
      uint32_t w = std::max(x.width >> i, 1u), h = x.kind == ddi::TEXTURE1D ? 1 : std::max(x.height >> i, 1u), z = std::max(x.depth >> i, 1u);
      m.push_back({w, h, z, w, h, z});
    }
    uint32_t bind = (x.bind & ~D3D11_BIND_UNORDERED_ACCESS) | (x.bind & D3D11_BIND_UNORDERED_ACCESS ? ddi::BIND_UNORDERED_ACCESS : 0);
    ddi::CreateResource c = {m.data(), data, x.kind, uint32_t(x.usage), bind, x.usage == D3D11_USAGE_STAGING ? ddi::MAP_READ : 0,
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
  Gs geometry_shader(const Shader &s) { return shader(s, t.create_geometry_shader); }
  // Any kind of shader that is made from `c` and signatures of its own.
  template <class C, class S, class Size, class Create> ddi::Shader *shader(const C *c, const S &g, Size *size, Create create) {
    size_t n = size(d, c, &g);
    auto *p = static_cast<ddi::Shader *>(memset(malloc(n), 0xCC, n));
    create(p);
    all.push_back([=, this] { t.destroy_shader(d, p), free(p); });
    return p;
  }
  ddi::Shader *tessellation(const Shader &s, ddi::CreateTessellationShader *create) {
    ddi::TessellationSignatures g = {s.signatures(), s.patch.data(), uint32_t(s.patch.size())};
    return shader(s.tokens.data(), g, t.calc_private_tessellation_shader_size, [&](ddi::Shader *p) { create(d, s.tokens.data(), p, nullptr, &g); });
  }
  ddi::Shader *hull_shader(const Shader &s) { return tessellation(s, t.create_hull_shader); }
  ddi::Shader *domain_shader(const Shader &s) { return tessellation(s, t.create_domain_shader); }
  ddi::Shader *compute_shader(const Shader &s) {
    return shader(s.tokens.data(), ddi::Signatures{}, t.calc_private_shader_size, [&](ddi::Shader *p) { t.create_compute_shader(d, s.tokens.data(), p, nullptr); });
  }
  Gs stream_shader(const Shader &s, const std::vector<Piece> &pieces, uint32_t stride) {
    std::vector<ddi::StreamEntry> e;
    for (auto &p : pieces) e.push_back({0, p.slot, p.name ? p.reg : ddi::NO_REGISTER, uint8_t(((1 << p.count) - 1) << p.first)});
    // As Windows does it: no code without a geometry shader, and its outputs as the input.
    bool geometry = s.tokens[0] == GEOMETRY;
    ddi::StreamOutput o = {geometry ? s.tokens.data() : nullptr, e.data(), uint32_t(e.size()), &stride, 1, D3D11_SO_NO_RASTERIZED_STREAM};
    auto g = s.signatures();
    if (!geometry) g = {g.output, g.output_count, nullptr, 0};
    return shader(&o, g, t.calc_private_geometry_shader_with_stream_output, [&](ddi::Shader *p) { t.create_geometry_shader_with_stream_output(d, &o, p, nullptr, &g); });
  }
  Uav write_view(Resource r, const D3D11_UNORDERED_ACCESS_VIEW_DESC &w) {
    ddi::CreateUnorderedAccessView c = {r, uint32_t(w.Format), ddi::TEXTURE2D, {}};
    if (w.ViewDimension == D3D11_UAV_DIMENSION_BUFFER) c.dimension = ddi::BUFFER, c.buffer = {w.Buffer.FirstElement, w.Buffer.NumElements, w.Buffer.Flags};
    else EXPECT(w.ViewDimension == D3D11_UAV_DIMENSION_TEXTURE2D), c.texture = {w.Texture2D.MipSlice, 0, 1};
    return MAKE(unordered_access_view, &c);
  }
  Query query(D3D11_QUERY kind) {
    ddi::CreateQuery c = {ddi::QueryKind(kind), 0};
    if (kind == D3D11_QUERY_PIPELINE_STATISTICS) c.kind = ddi::PIPELINE_11;
    if (kind == D3D11_QUERY_SO_STATISTICS_STREAM0) c.kind = ddi::STREAM_STATISTICS_0;
    return MAKE(query, &c);
  }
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
  void set_gs(ddi::Shader *s) { t.gs_set_shader(d, s); }
  void set_hs(ddi::Shader *s) { t.hs_set_shader(d, s); }
  void set_ds(ddi::Shader *s) { t.ds_set_shader(d, s); }
  void set_cs(ddi::Shader *s) { t.cs_set_shader(d, s); }
  void set_cs_write_view(Uav v, uint32_t counter = ~0u, uint32_t slot = 0) { t.cs_set_unordered_access_views(d, slot, 1, &v, &counter); }
  void set_targets_and_views(Rtv r, Uav v, uint32_t slot = 1) { uint32_t keep = ~0u; t.set_render_targets(d, &r, 1, 0, nullptr, &v, &keep, slot, 1, slot, 1); }
  void set_stream_target(Resource r) { uint32_t zero = 0; t.so_set_targets(d, r ? 1 : 0, r ? 0 : 1, &r, &zero); }
  void clear_uint(Uav v, std::array<uint32_t, 4> x) { t.clear_unordered_access_view_uint(d, v, x.data()); }
  void clear_float(Uav v, std::array<float, 4> x) { t.clear_unordered_access_view_float(d, v, x.data()); }
  void clear_part(void *v, std::array<float, 4> x, const D3D11_RECT &r) { t.clear_view(d, 0, v, x.data(), reinterpret_cast<const ddi::Rect *>(&r), 1); }
  void dispatch(uint32_t x, uint32_t y, uint32_t z) { t.dispatch(d, x, y, z); }
  void dispatch_indirect(Resource r, uint32_t at) { t.dispatch_indirect(d, r, at); }
  void draw_auto() { t.draw_auto(d); }
  void draw_instanced_indirect(Resource r, uint32_t at) { t.draw_instanced_indirect(d, r, at); }
  void draw_indexed_instanced_indirect(Resource r, uint32_t at) { t.draw_indexed_instanced_indirect(d, r, at); }
  void copy_count(Resource r, uint32_t at, Uav v) { t.copy_structure_count(d, r, at, v); }
  void begin(Query q) { t.query_begin(d, q); }
  void end(Query q) { t.query_end(d, q); }
  bool answer(Query q, void *data, uint32_t size) {
    still_drawing = false;
    t.query_get_data(d, q, data, size, 0);
    return !still_drawing;
  }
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

static void write(const char *file, const Picture &p) {
  FILE *f = fopen(file, "wb");
  uint32_t size[] = {256, 256};
  EXPECT(f && fwrite(size, sizeof size, 1, f) == 1 && fwrite(p.data(), 1, p.size(), f) == p.size() && !fclose(f));
}

int main(int argc, char **argv) {
  setvbuf(stdout, nullptr, _IOLBF, 0);
  create_device = D3D11CreateDevice;
  if (argc > 1 && !strcmp(argv[1], "bench")) return bench([] { return Triangle<Api>(0); }, [] { return Triangle<Ddi>(0); }), 0;
  Picture p = triangle<Ddi>();
  compare("triangle", triangle<Api>(), p);
  if (argc > 2 && !strcmp(argv[1], "picture")) write(argv[2], p);
#define COMPARE(x) compare(#x, x<Api>(), x<Ddi>())
  COMPARE(textures);
  COMPARE(depths);
  COMPARE(blending);
  COMPARE(copies);

  COMPARE(stages);
  COMPARE(computing);
  COMPARE(lines);
  COMPARE(options);
  long_run();
  puts("ok");
}
