// Draws the triangle of triangle.cpp twice on this system: through DXVK's Direct3D, and through the
// table of the driver, as d3d11.dll would. Both pictures must be the same, and a triangle.
// "draw_test picture FILE" also writes the driver's for compare.py; "draw_test bench" measures instead
// what the way through the table costs.
#include <d3d11_1.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <algorithm>
#include <chrono>
#include <string>
#include <vector>

#include "core.h"

System host;
#define EXPECT(x) ((x) ? (void)0 : (printf("FAILED, line %d: %s\n", __LINE__, #x), exit(1)))
#define DO(x) EXPECT((x) >= 0)

enum { W = 256, H = 256 };
using Picture = std::vector<uint32_t>;

// v.at = float4(at * scale.xy, 0, 1); v.color = color, with at in v0, color in v1, scale in cb0[0].
static const uint32_t vertex_tokens[] = {
    0x00010050, 42, 0x0100086a,                                                             // vs_5_0
    0x04000059, 0x00208e46, 0, 1, 0x0300005f, 0x00101032, 0, 0x0300005f, 0x00101072, 1,     // dcl cb0[1], v0.xy, v1.xyz
    0x04000067, 0x001020f2, 0, 1, 0x03000065, 0x00102072, 1,                                // dcl o0.xyzw position, o1.xyz
    0x08000038, 0x00102032, 0, 0x00101046, 0, 0x00208046, 0, 0,                             // mul o0.xy, v0.xyxx, cb0[0].xyxx
    0x08000036, 0x001020c2, 0, 0x00004002, 0, 0, 0, 0x3f800000,                             // mov o0.zw, l(0,0,0,1)
    0x05000036, 0x00102072, 1, 0x00101246, 1, 0x0100003e};                                  // mov o1.xyz, v1.xyzx; ret
// return float4(v.color, 1)
static const uint32_t pixel_tokens[] = {
    0x00000050, 20, 0x0100086a,                                                             // ps_5_0
    0x03001062, 0x00101072, 1, 0x03000065, 0x001020f2, 0,                                   // dcl v1.xyz linear, o0.xyzw
    0x05000036, 0x00102072, 0, 0x00101246, 1, 0x05000036, 0x00102082, 0, 0x00004001, 0x3f800000, 0x0100003e};
static_assert(sizeof vertex_tokens == 42 * 4 && sizeof pixel_tokens == 20 * 4);

static const float corners[] = {0, .9f, 1, 0, 0, .9f, -.8f, 0, 1, 0, -.9f, -.8f, 0, 0, 1};
static const float scale[] = {.9f, .9f, 0, 0}, background[] = {.1f, .2f, .3f, 1};
static const uint32_t stride = 20, offset = 0;

enum { TYPE_FLOAT = 3, POSITION = 1 };
static const ddi::SignatureEntry vertex_in[] = {{0, 0, 3, TYPE_FLOAT, 0}, {0, 1, 7, TYPE_FLOAT, 0}},
                                 vertex_out[] = {{POSITION, 0, 15, TYPE_FLOAT, 0}, {0, 1, 7, TYPE_FLOAT, 0}},
                                 pixel_out[] = {{0, 0, 15, TYPE_FLOAT, 0}};
static const ddi::Signatures vertex_signatures = {vertex_in, 2, vertex_out, 2}, pixel_signatures = {vertex_out, 2, pixel_out, 1};

// --- Through DXVK's Direct3D

// A shader as a compiler writes it, with the names of the program; made without the code under test.
struct Name {
  const char *name;
  uint32_t system_value, register_id, mask;
};
static std::string compiled(const uint32_t *tokens, std::vector<Name> in, std::vector<Name> out) {
  auto word = [](std::string &s, uint32_t v) { s.append(reinterpret_cast<char *>(&v), 4); };
  auto signature = [&](const char *tag, const std::vector<Name> &list) {
    std::string entries, names, s = tag;
    for (const Name &n : list) {
      for (uint32_t v : {uint32_t(8 + 24 * list.size() + names.size()), 0u, n.system_value, uint32_t(TYPE_FLOAT), n.register_id, n.mask}) word(entries, v);
      names.append(n.name, strlen(n.name) + 1);
    }
    while (names.size() % 4) names += '\xAB';
    word(s, uint32_t(8 + entries.size() + names.size()));
    word(s, uint32_t(list.size()));
    word(s, 8);
    return s + entries + names;
  };
  std::string code = "SHEX";
  word(code, tokens[1] * 4);
  code.append(reinterpret_cast<const char *>(tokens), tokens[1] * 4);
  std::string chunks[] = {signature("ISGN", in), signature("OSGN", out), code}, head = "DXBC", body;
  for (int i = 0; i < 4; i++) word(head, 0);
  word(head, 1);
  word(head, uint32_t(44 + chunks[0].size() + chunks[1].size() + chunks[2].size()));
  word(head, 3);
  for (auto &c : chunks) word(head, uint32_t(44 + body.size())), body += c;
  return head + body;
}

struct Api {
  ID3D11Device *d;
  ID3D11DeviceContext *c;
  ID3D11Texture2D *target, *back;
  ID3D11RenderTargetView *view;
  ID3D11VertexShader *vs;
  ID3D11PixelShader *ps;
  ID3D11InputLayout *layout;
  ID3D11Buffer *vertices, *constants[2], *dynamic;

  explicit Api(const float *points) {
    D3D_FEATURE_LEVEL level = D3D_FEATURE_LEVEL_11_0;
    DO(D3D11CreateDevice(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0, &level, 1, D3D11_SDK_VERSION, &d, nullptr, &c));
    D3D11_TEXTURE2D_DESC t = {W, H, 1, 1, DXGI_FORMAT_B8G8R8A8_UNORM, {1, 0}, D3D11_USAGE_DEFAULT, D3D11_BIND_RENDER_TARGET, 0, 0};
    DO(d->CreateTexture2D(&t, nullptr, &target));
    t.Usage = D3D11_USAGE_STAGING, t.BindFlags = 0, t.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
    DO(d->CreateTexture2D(&t, nullptr, &back));
    DO(d->CreateRenderTargetView(target, nullptr, &view));
    auto v = compiled(vertex_tokens, {{"POSITION", 0, 0, 0x303}, {"COLOR", 0, 1, 0x707}}, {{"SV_Position", POSITION, 0, 0xF}, {"COLOR", 0, 1, 0x807}});
    auto p = compiled(pixel_tokens, {{"SV_Position", POSITION, 0, 0xF}, {"COLOR", 0, 1, 0x707}}, {{"SV_Target", 0, 0, 0xF}});
    DO(d->CreateVertexShader(v.data(), v.size(), nullptr, &vs));
    DO(d->CreatePixelShader(p.data(), p.size(), nullptr, &ps));
    D3D11_INPUT_ELEMENT_DESC e[] = {{"POSITION", 0, DXGI_FORMAT_R32G32_FLOAT, 0, 0, D3D11_INPUT_PER_VERTEX_DATA, 0},
                                    {"COLOR", 0, DXGI_FORMAT_R32G32B32_FLOAT, 0, 8, D3D11_INPUT_PER_VERTEX_DATA, 0}};
    DO(d->CreateInputLayout(e, 2, v.data(), v.size(), &layout));
    vertices = buffer(points, sizeof corners, D3D11_BIND_VERTEX_BUFFER, D3D11_USAGE_IMMUTABLE);
    for (auto &b : constants) b = buffer(scale, sizeof scale, D3D11_BIND_CONSTANT_BUFFER, D3D11_USAGE_IMMUTABLE);
    dynamic = buffer(nullptr, 256, D3D11_BIND_CONSTANT_BUFFER, D3D11_USAGE_DYNAMIC);
  }
  ID3D11Buffer *buffer(const void *data, uint32_t size, uint32_t bind, D3D11_USAGE usage) {
    D3D11_BUFFER_DESC b = {size, usage, bind, usage == D3D11_USAGE_DYNAMIC ? uint32_t(D3D11_CPU_ACCESS_WRITE) : 0u, 0, 0};
    D3D11_SUBRESOURCE_DATA s = {data, 0, 0};
    ID3D11Buffer *r;
    DO(d->CreateBuffer(&b, data ? &s : nullptr, &r));
    return r;
  }
  void set() {
    D3D11_VIEWPORT port = {0, 0, W, H, 0, 1};
    c->OMSetRenderTargets(1, &view, nullptr);
    c->RSSetViewports(1, &port);
    c->ClearRenderTargetView(view, background);
    c->IASetInputLayout(layout);
    c->IASetVertexBuffers(0, 1, &vertices, &stride, &offset);
    c->IASetPrimitiveTopology(D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
    c->VSSetShader(vs, nullptr, 0);
    bind(0);
    c->PSSetShader(ps, nullptr, 0);
  }
  Picture read() {
    c->CopyResource(back, target);
    D3D11_MAPPED_SUBRESOURCE m;
    DO(c->Map(back, 0, D3D11_MAP_READ, 0, &m));
    Picture p(W * H);
    for (int y = 0; y < H; y++) memcpy(&p[y * W], static_cast<char *>(m.pData) + y * m.RowPitch, W * 4);
    c->Unmap(back, 0);
    return p;
  }
  ~Api() {
    IUnknown *all[] = {target, back, view, vs, ps, layout, vertices, constants[0], constants[1], dynamic, c, d};
    for (auto *o : all) o->Release();
  }
  void draw() { c->Draw(3, 0); }
  void bind(int i) { c->VSSetConstantBuffers(0, 1, &constants[i]); }
  void map() {
    D3D11_MAPPED_SUBRESOURCE m;
    c->Map(dynamic, 0, D3D11_MAP_WRITE_DISCARD, 0, &m);
    c->Unmap(dynamic, 0);
  }
};

// --- Through the table of the driver

static void set_error(void *, ddi::Result r) { printf("FAILED: the driver reports %08x\n", unsigned(r)), exit(1); }
static ddi::Result create(uint32_t level, ID3D11Device **d) {
  auto l = D3D_FEATURE_LEVEL(level);
  return D3D11CreateDevice(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0, &l, 1, D3D11_SDK_VERSION, d, nullptr, nullptr);
}

struct Ddi {
  ddi::AdapterTable adapter;
  ddi::DeviceTable t;
  ddi::Device *d;
  ddi::Resource *target, *back, *vertices, *constants[2], *dynamic;
  ddi::RenderTargetView *view;
  ddi::Shader *vs, *ps;
  ddi::ElementLayout *layout;

  explicit Ddi(const float *points) {
    host.create = create;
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

    target = resource(ddi::TEXTURE2D, {W, H, 1, W, H, 1}, D3D11_USAGE_DEFAULT, D3D11_BIND_RENDER_TARGET, 0, nullptr);
    back = resource(ddi::TEXTURE2D, {W, H, 1, W, H, 1}, D3D11_USAGE_STAGING, 0, ddi::MAP_READ, nullptr);
    ddi::CreateRenderTargetView v = {target, DXGI_FORMAT_B8G8R8A8_UNORM, ddi::TEXTURE2D, 0, 0, 1};
    view = object<ddi::RenderTargetView>(t.calc_private_render_target_view_size(d, &v));
    t.create_render_target_view(d, &v, view, nullptr);
    vs = object<ddi::Shader>(t.calc_private_shader_size(d, vertex_tokens, &vertex_signatures));
    t.create_vertex_shader(d, vertex_tokens, vs, nullptr, &vertex_signatures);
    ps = object<ddi::Shader>(t.calc_private_shader_size(d, pixel_tokens, &pixel_signatures));
    t.create_pixel_shader(d, pixel_tokens, ps, nullptr, &pixel_signatures);
    ddi::InputElement e[] = {{0, 0, DXGI_FORMAT_R32G32_FLOAT, 0, 0, 0}, {0, 8, DXGI_FORMAT_R32G32B32_FLOAT, 0, 0, 1}};
    ddi::CreateElementLayout l = {e, 2};
    layout = object<ddi::ElementLayout>(t.calc_private_element_layout_size(d, &l));
    t.create_element_layout(d, &l, layout, nullptr);
    vertices = buffer(points, sizeof corners, D3D11_BIND_VERTEX_BUFFER, D3D11_USAGE_IMMUTABLE);
    for (auto &b : constants) b = buffer(scale, sizeof scale, D3D11_BIND_CONSTANT_BUFFER, D3D11_USAGE_IMMUTABLE);
    dynamic = buffer(nullptr, 256, D3D11_BIND_CONSTANT_BUFFER, D3D11_USAGE_DYNAMIC);
  }
  ~Ddi() {
    for (auto *r : {target, back, vertices, constants[0], constants[1], dynamic}) t.destroy_resource(d, r), free(r);
    t.destroy_render_target_view(d, view), free(view);
    for (auto *s : {vs, ps}) t.destroy_shader(d, s), free(s);
    t.destroy_element_layout(d, layout), free(layout);
    t.destroy_device(d), free(d);
  }
  // Not zero, as the runtime's is not either.
  template <class T> static T *object(size_t size) { return static_cast<T *>(memset(malloc(size), 0xCC, size)); }
  ddi::Resource *resource(ddi::Dimension dimension, ddi::MipInfo m, uint32_t usage, uint32_t bind, uint32_t map, const void *data) {
    D3D11_SUBRESOURCE_DATA s = {data, 0, 0};
    ddi::CreateResource c = {&m, data ? &s : nullptr, dimension, usage, bind, map, 0,
                             uint32_t(dimension == ddi::BUFFER ? DXGI_FORMAT_UNKNOWN : DXGI_FORMAT_B8G8R8A8_UNORM), 1, 0, 1, 1, nullptr, 0, 0, 0};
    auto *r = object<ddi::Resource>(t.calc_private_resource_size(d, &c));
    t.create_resource(d, &c, r, nullptr);
    return r;
  }
  ddi::Resource *buffer(const void *data, uint32_t size, uint32_t bind, uint32_t usage) {
    return resource(ddi::BUFFER, {size, 1, 1, size, 1, 1}, usage, bind, usage == D3D11_USAGE_DYNAMIC ? ddi::MAP_WRITE : 0, data);
  }
  void set() {
    ddi::Viewport port = {0, 0, W, H, 0, 1};
    t.set_render_targets(d, &view, 1, 0, nullptr, nullptr, nullptr, 1, 0, 0, 0);
    t.set_viewports(d, 1, 0, &port);
    t.clear_render_target_view(d, view, background);
    t.ia_set_input_layout(d, layout);
    t.ia_set_vertex_buffers(d, 0, 1, &vertices, &stride, &offset);
    t.ia_set_topology(d, D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
    t.vs_set_shader(d, vs);
    bind(0);
    t.ps_set_shader(d, ps);
  }
  Picture read() {
    t.resource_copy(d, back, target);
    ddi::Mapped m;
    t.staging_resource_map(d, back, 0, D3D11_MAP_READ, 0, &m);
    Picture p(W * H);
    for (int y = 0; y < H; y++) memcpy(&p[y * W], static_cast<char *>(m.data) + y * m.row_pitch, W * 4);
    t.staging_resource_unmap(d, back, 0);
    return p;
  }
  void draw() { t.draw(d, 3, 0); }
  void bind(int i) { t.vs_set_constant_buffers(d, 0, 1, &constants[i], nullptr, nullptr); }
  void map() {
    ddi::Mapped m;
    t.dynamic_constant_buffer_map_discard(d, dynamic, 0, D3D11_MAP_WRITE_DISCARD, 0, &m);
    t.dynamic_constant_buffer_unmap(d, dynamic, 0);
  }
};

// --- Comparing

template <class T> static Picture picture() {
  T t(corners);
  t.set();
  t.draw();
  return t.read();
}

static void compare(const char *file) {
  Picture a = picture<Api>(), b = picture<Ddi>();
  // The background, and a colour in the middle that is made of all three corners.
  for (auto *p : {&a, &b}) {
    EXPECT((*p)[0] == 0xFF1A334D || (*p)[0] == 0xFF1A334C || (*p)[0] == 0xFF19334D || (*p)[0] == 0xFF19334C);
    uint32_t c = (*p)[H / 2 * W + W / 2];
    EXPECT((c >> 16 & 255) > 100 && (c >> 8 & 255) > 40 && (c & 255) > 40);
  }
  unsigned different = 0, inside = 0;
  for (int i = 0; i < W * H; i++) different += a[i] != b[i], inside += a[i] != a[0];
  printf("%u of %u pixels differ, %u are in the triangle\n", different, W * H, inside);
  EXPECT(different == 0 && inside > 10000);
  if (file) {
    FILE *f = fopen(file, "wb");
    uint32_t size[] = {W, H};
    EXPECT(f && fwrite(size, sizeof size, 1, f) == 1 && fwrite(b.data(), 4, b.size(), f) == b.size() && !fclose(f));
  }
  puts("ok");
}

// --- Measuring

static double now() { return std::chrono::duration<double, std::nano>(std::chrono::steady_clock::now().time_since_epoch()).count(); }

// Nanoseconds of one call of `f`. What it causes elsewhere is waited for outside of the time.
template <class T, class F> static double time_of(T &t, int calls, F f) {
  double start = now();
  for (int i = 0; i < calls; i++) f(t, i);
  double end = now();
  t.read();
  return (end - start) / calls;
}

static void bench() {
  // Triangles without an area: nothing is filled, so the processor has less else to do.
  static const float nothing[15] = {};
  auto run = [&](const char *what, int rounds, int calls, auto f) {
    Api a(nothing);
    Ddi b(nothing);
    std::vector<double> x, y, more;
    for (int i = 0; i < rounds; i++) {
      a.set(), b.set();
      if (i % 2) x.push_back(time_of(a, calls, f)), y.push_back(time_of(b, calls, f));
      else y.push_back(time_of(b, calls, f)), x.push_back(time_of(a, calls, f));
      more.push_back(y.back() - x.back());
    }
    auto middle = [](std::vector<double> &v) { return std::sort(v.begin(), v.end()), v[v.size() / 2]; };
    auto lowest = [](std::vector<double> &v) { return *std::min_element(v.begin(), v.end()); };
    double lx = lowest(x), ly = lowest(y);
    printf("%-28s DXVK %6.1f ns, driver %6.1f ns, difference %5.1f ns; lowest %6.1f and %6.1f\n", what, middle(x), middle(y), middle(more), lx, ly);
  };
  run("draw", 301, 2000, [](auto &t, int) { t.draw(); });
  run("constant buffer", 301, 2000, [](auto &t, int i) { t.bind(i & 1); });
  // DXVK takes a new descriptor set for each of these and uses none again before the end of a frame,
  // which never comes here. In lavapipe each is a mapping, and a process has 65530: stay below.
  run("constant buffer and draw", 101, 250, [](auto &t, int i) { t.bind(i & 1), t.draw(); });
  run("map and unmap", 301, 2000, [](auto &t, int) { t.map(); });
}

int main(int argc, char **argv) {
  if (argc > 1 && !strcmp(argv[1], "bench")) bench();
  else compare(argc > 2 && !strcmp(argv[1], "picture") ? argv[2] : nullptr);
}
