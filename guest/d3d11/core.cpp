#include "core.h"

#include <d3d11_1.h> // as DXVK has it for systems that are not Windows
#include <stdio.h>
#include <string.h>

#include <utility>

#include "shader.h"

using namespace ddi;

// What is in the memory of the runtime's handles. One object of DXVK's each, so a call costs one load
// more than calling DXVK.
struct ddi::Resource { ID3D11Resource *p; };
struct ddi::RenderTargetView { ID3D11RenderTargetView *p; };
struct ddi::ElementLayout { ID3D11InputLayout *p; };
struct ddi::Shader { ID3D11DeviceChild *p; };
struct ddi::Device {
  ID3D11Device *device;
  ID3D11DeviceContext1 *context;
  const CoreCallbacks *callbacks;
  void *core_layer;
};
// There is nothing to keep for an adapter: the host has one GPU.
struct ddi::Adapter {};

namespace {

constexpr Result OUT_OF_MEMORY = Result(0x8007000E);
constexpr uint32_t BUFFERS = D3D11_COMMONSHADER_CONSTANT_BUFFER_API_SLOT_COUNT, VERTEX_BUFFERS = D3D11_IA_VERTEX_INPUT_RESOURCE_SLOT_COUNT;

template <class... A> void log(const char *format, A... a) {
  if (!host.log) return;
  char line[256];
  snprintf(line, sizeof line, format, a...);
  host.log(line);
}

// How a function that returns nothing fails.
void check(Device *d, const char *what, HRESULT r) {
  if (r >= 0) return;
  log("%s: error %08x", what, unsigned(r));
  d->callbacks->set_error(d->core_layer, r);
}

// C++ has exceptions for too little memory, the runtime has not.
template <class F> HRESULT guarded(F f) {
  try {
    return f();
  } catch (...) {
    return OUT_OF_MEMORY;
  }
}

// The runtime gives handles one by one, DXVK wants a list of its own objects.
template <class To, unsigned N> struct List {
  To *p[N];
  template <class From> List(From *const *from, uint32_t count) {
    for (uint32_t i = 0; i < count; i++) p[i] = from[i] ? static_cast<To *>(from[i]->p) : nullptr;
  }
};

// --- While a program draws

void draw(Device *d, uint32_t count, uint32_t first) { d->context->Draw(count, first); }

void map(Device *d, Resource *r, uint32_t index, uint32_t kind, uint32_t flags, Mapped *out) {
  static_assert(sizeof(Mapped) == sizeof(D3D11_MAPPED_SUBRESOURCE));
  HRESULT h = d->context->Map(r->p, index, D3D11_MAP(kind), flags, reinterpret_cast<D3D11_MAPPED_SUBRESOURCE *>(out));
  if (h < 0) check(d, "map", h);
}
void unmap(Device *d, Resource *r, uint32_t index) { d->context->Unmap(r->p, index); }

template <auto Set, auto Set1>
void set_constant_buffers(Device *d, uint32_t start, uint32_t count, Resource *const *r, const uint32_t *first,
                          const uint32_t *constants) {
  List<ID3D11Buffer, BUFFERS> l(r, count);
  if (first) (d->context->*Set1)(start, count, l.p, first, constants);
  else (d->context->*Set)(start, count, l.p);
}

template <class T, auto Set> void set_shader(Device *d, Shader *s) {
  (d->context->*Set)(s ? static_cast<T *>(s->p) : nullptr, nullptr, 0);
}

void set_input_layout(Device *d, ElementLayout *l) { d->context->IASetInputLayout(l ? l->p : nullptr); }

void set_vertex_buffers(Device *d, uint32_t start, uint32_t count, Resource *const *r, const uint32_t *strides,
                        const uint32_t *offsets) {
  List<ID3D11Buffer, VERTEX_BUFFERS> l(r, count);
  d->context->IASetVertexBuffers(start, count, l.p, strides, offsets);
}

void set_topology(Device *d, uint32_t t) { d->context->IASetPrimitiveTopology(D3D11_PRIMITIVE_TOPOLOGY(t)); }

// DXVK clears the slots behind those that are set, so what was set before is of no interest.
void set_render_targets(Device *d, RenderTargetView *const *v, uint32_t count, uint32_t, DepthStencilView *depth,
                        UnorderedAccessView *const *, const uint32_t *, uint32_t, uint32_t uavs, uint32_t, uint32_t) {
  if (depth || uavs) return check(d, "depth or unordered access", NOT_IMPLEMENTED);
  List<ID3D11RenderTargetView, D3D11_SIMULTANEOUS_RENDER_TARGET_COUNT> l(v, count);
  d->context->OMSetRenderTargets(count, l.p, nullptr);
}

void set_viewports(Device *d, uint32_t count, uint32_t, const Viewport *v) {
  static_assert(sizeof(Viewport) == sizeof(D3D11_VIEWPORT));
  d->context->RSSetViewports(count, reinterpret_cast<const D3D11_VIEWPORT *>(v));
}

void clear_render_target_view(Device *d, RenderTargetView *v, const float *color) {
  d->context->ClearRenderTargetView(v->p, color);
}

void resource_copy(Device *d, Resource *to, Resource *from) { d->context->CopyResource(to->p, from->p); }

int32_t flush(Device *d, uint32_t) {
  d->context->Flush();
  return 1;
}

// --- Creating and destroying

template <class T> size_t private_size(Device *, const void *) { return sizeof(T); }

template <class T> void destroy(Device *, T *t) {
  if (t->p) t->p->Release();
}

HRESULT make_resource(ID3D11Device *d, const CreateResource *c, ID3D11Resource **out) {
  // What is asked of a resource beyond this is not written yet.
  constexpr uint32_t BIND = D3D11_BIND_VERTEX_BUFFER | D3D11_BIND_INDEX_BUFFER | D3D11_BIND_CONSTANT_BUFFER |
                            D3D11_BIND_SHADER_RESOURCE | D3D11_BIND_RENDER_TARGET | D3D11_BIND_DEPTH_STENCIL;
  if (c->bind & ~BIND || c->misc || c->primary) return NOT_IMPLEMENTED;
  auto data = static_cast<const D3D11_SUBRESOURCE_DATA *>(c->data);
  auto usage = D3D11_USAGE(c->usage);
  uint32_t access = (c->map & MAP_WRITE ? D3D11_CPU_ACCESS_WRITE : 0) | (c->map & MAP_READ ? D3D11_CPU_ACCESS_READ : 0);
  const MipInfo &m = c->mips[0];
  switch (c->dimension) {
  case BUFFER: {
    D3D11_BUFFER_DESC b = {m.width, usage, c->bind, access, 0, c->stride};
    return d->CreateBuffer(&b, data, reinterpret_cast<ID3D11Buffer **>(out));
  }
  case TEXTURE2D: {
    D3D11_TEXTURE2D_DESC t = {m.width, m.height, c->mip_levels, c->array_size, DXGI_FORMAT(c->format),
                              {c->samples, c->quality}, usage, c->bind, access, 0};
    return d->CreateTexture2D(&t, data, reinterpret_cast<ID3D11Texture2D **>(out));
  }
  default: return NOT_IMPLEMENTED;
  }
}

void create_resource(Device *d, const CreateResource *c, Resource *r, void *) {
  r->p = nullptr;
  check(d, "resource", make_resource(d->device, c, &r->p));
}

void create_render_target_view(Device *d, const CreateRenderTargetView *c, RenderTargetView *v, void *) {
  v->p = nullptr;
  if (c->dimension != TEXTURE2D) return check(d, "view that is not of a 2D texture", NOT_IMPLEMENTED);
  D3D11_TEXTURE2D_DESC t;
  static_cast<ID3D11Texture2D *>(c->resource->p)->GetDesc(&t);
  D3D11_RENDER_TARGET_VIEW_DESC w = {};
  w.Format = DXGI_FORMAT(c->format);
  if (t.SampleDesc.Count > 1) {
    w.ViewDimension = D3D11_RTV_DIMENSION_TEXTURE2DMSARRAY;
    w.Texture2DMSArray = {c->first, c->count};
  } else {
    w.ViewDimension = D3D11_RTV_DIMENSION_TEXTURE2DARRAY;
    w.Texture2DArray = {c->mip, c->first, c->count};
  }
  check(d, "render target view", d->device->CreateRenderTargetView(c->resource->p, &w, &v->p));
}

void create_element_layout(Device *d, const CreateElementLayout *c, ElementLayout *l, void *) {
  l->p = nullptr;
  check(d, "layout of vertices", guarded([&] {
    std::vector<D3D11_INPUT_ELEMENT_DESC> e(c->count);
    for (uint32_t i = 0; i < c->count; i++) {
      const InputElement &from = c->elements[i];
      e[i] = {REGISTER, from.input_register, DXGI_FORMAT(from.format), from.slot, from.offset,
              D3D11_INPUT_CLASSIFICATION(from.per_instance), from.step_rate};
    }
    auto code = container(*c);
    static const D3D11_INPUT_ELEMENT_DESC none = {};
    return d->device->CreateInputLayout(c->count ? e.data() : &none, c->count, code.data(), code.size() * 4, &l->p);
  }));
}

size_t private_shader_size(Device *, const uint32_t *, const Signatures *) { return sizeof(Shader); }

template <class T, auto Make> void create_shader(Device *d, const uint32_t *tokens, Shader *s, void *, const Signatures *g) {
  s->p = nullptr;
  check(d, "shader", guarded([&] {
    auto code = container(tokens, *g);
    T *t = nullptr;
    HRESULT r = (d->device->*Make)(code.data(), code.size() * 4, nullptr, &t);
    s->p = t;
    return r;
  }));
}

void destroy_device(Device *d) {
  d->context->Release();
  d->device->Release();
}

// The functions that are not written yet: each knows its place in the table, and fails.
template <unsigned N> size_t missing(Device *d) {
  log("entry %u of the device's table", N);
  check(d, "not written yet", NOT_IMPLEMENTED);
  return sizeof(void *);
}
template <unsigned... N> void fill(DeviceTable *t, std::integer_sequence<unsigned, N...>) {
  static Missing *const all[] = {missing<N>...};
  memcpy(t, all, sizeof *t);
}

void fill(DeviceTable *t) {
  using C = ID3D11DeviceContext1;
  fill(t, std::make_integer_sequence<unsigned, ENTRIES>());
  t->draw = draw;
  for (Map **m : {&t->dynamic_ia_buffer_map_no_overwrite, &t->dynamic_ia_buffer_map_discard,
                  &t->dynamic_constant_buffer_map_discard, &t->dynamic_constant_buffer_map_no_overwrite,
                  &t->dynamic_resource_map_discard, &t->staging_resource_map, &t->resource_map}) *m = map;
  for (Unmap **u : {&t->dynamic_ia_buffer_unmap, &t->dynamic_constant_buffer_unmap, &t->dynamic_resource_unmap,
                    &t->staging_resource_unmap, &t->resource_unmap}) *u = unmap;
  t->vs_set_constant_buffers = set_constant_buffers<&C::VSSetConstantBuffers, &C::VSSetConstantBuffers1>;
  t->ps_set_constant_buffers = set_constant_buffers<&C::PSSetConstantBuffers, &C::PSSetConstantBuffers1>;
  t->vs_set_shader = set_shader<ID3D11VertexShader, &C::VSSetShader>;
  t->ps_set_shader = set_shader<ID3D11PixelShader, &C::PSSetShader>;
  t->ia_set_input_layout = set_input_layout;
  t->ia_set_vertex_buffers = set_vertex_buffers;
  t->ia_set_topology = set_topology;
  t->set_render_targets = set_render_targets;
  t->set_viewports = set_viewports;
  t->clear_render_target_view = clear_render_target_view;
  t->resource_copy = resource_copy;
  t->flush = flush;
  t->calc_private_resource_size = private_size<Resource>;
  t->create_resource = create_resource;
  t->destroy_resource = destroy<Resource>;
  t->calc_private_render_target_view_size = private_size<RenderTargetView>;
  t->create_render_target_view = create_render_target_view;
  t->destroy_render_target_view = destroy<RenderTargetView>;
  t->calc_private_element_layout_size = private_size<ElementLayout>;
  t->create_element_layout = create_element_layout;
  t->destroy_element_layout = destroy<ElementLayout>;
  t->calc_private_shader_size = private_shader_size;
  t->create_vertex_shader = create_shader<ID3D11VertexShader, &ID3D11Device::CreateVertexShader>;
  t->create_pixel_shader = create_shader<ID3D11PixelShader, &ID3D11Device::CreatePixelShader>;
  t->destroy_shader = destroy<Shader>;
  t->destroy_device = destroy_device;
}

// --- The adapter

size_t calc_private_device_size(Adapter *, const CalcPrivateDeviceSize *c) {
  log("size of a device: version %08x, build %08x, flags %x", c->version, c->build, c->flags);
  return sizeof(Device);
}

Result create_device(Adapter *, CreateDevice *c) {
  log("device: version %08x, build %08x, flags %x", c->version, c->build, c->flags);
  if (!host.create) return log("there is no DXVK"), NOT_IMPLEMENTED;
  constexpr uint32_t LEVELS[] = {D3D_FEATURE_LEVEL_10_0, D3D_FEATURE_LEVEL_10_1, D3D_FEATURE_LEVEL_11_0};
  uint32_t level = c->flags >> LEVEL_SHIFT & LEVEL_MASK;
  if (level > LEVEL_11_0) return INVALID;
  Device d = {nullptr, nullptr, c->core_callbacks, c->core_layer};
  if (Result r = host.create(LEVELS[level], &d.device); r < 0) return r;
  ID3D11DeviceContext *first;
  d.device->GetImmediateContext(&first);
  HRESULT r = first->QueryInterface(__uuidof(ID3D11DeviceContext1), reinterpret_cast<void **>(&d.context));
  first->Release();
  if (r < 0) return d.device->Release(), r;
  *c->device = d;
  fill(c->table);
  return OK;
}

Result close_adapter(Adapter *) {
  log("adapter closed");
  return OK;
}

Result get_supported_versions(Adapter *, uint32_t *count, uint64_t *versions) {
  // Asked twice, first without room, for the number.
  if (versions && *count) *versions = WDDM_2_2;
  *count = 1;
  return OK;
}

Result get_caps(Adapter *, const GetCaps *c) {
  uint32_t v[4] = {}, size = 4;
  switch (c->type) {
  // Without command lists the runtime keeps those of deferred contexts itself.
  case THREADING: v[0] = FREE_THREADED; break;
  case SHADER: v[0] = COMPUTE_AND_RAW; break;
  case PIPELINE: v[0] = 1 << LEVEL_10_0 | 1 << LEVEL_10_1 | 1 << LEVEL_11_0; break;
  case OPTIONS:
  case MIN_PRECISION: size = 8; break;
  case ARCHITECTURE:
  case TILED_RESOURCES: break;
  case NOT_ZERO: v[0] = 32; break;
  default:
    if (c->type < MARKER_OR_LATER || c->type > LAST || c->size > sizeof v) {
      log("capability %u with %u bytes is not known", c->type, c->size);
      return INVALID;
    }
    size = c->size;
  }
  log("capability %u with %u bytes: %x %x", c->type, c->size, v[0], v[1]);
  if (c->size < size) return INVALID;
  memset(c->data, 0, c->size);
  memcpy(c->data, v, size);
  return OK;
}

} // namespace

Result open_adapter(OpenAdapter *o) {
  static Adapter only;
  log("adapter opened: version %08x, build %08x", o->version, o->build);
  o->adapter = &only;
  *o->table = {calc_private_device_size, create_device, close_adapter, get_supported_versions, get_caps};
  return OK;
}
