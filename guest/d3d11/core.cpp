#include "core.h"

#include <d3d11_1.h> // as DXVK has it for systems that are not Windows
#include <stdio.h>
#include <string.h>

#include <utility>

#include "shader.h"
#include "sharing.h"

using namespace ddi;

// What is in the memory of the runtime's handles. One object of DXVK's each, so a call costs one load
// more than calling DXVK.
// Of a surface for another adapter there is no more than that: it can be copied to.
struct ddi::Resource {
  ID3D11Resource *p;
  Shared *shared; // a surface
  Shared *image;  // what `p` is for the kernel, if other devices use it too
};
struct ddi::RenderTargetView { ID3D11RenderTargetView *p; };
struct ddi::DepthStencilView { ID3D11DepthStencilView *p; };
struct ddi::ShaderResourceView { ID3D11ShaderResourceView *p; };
struct ddi::UnorderedAccessView { ID3D11UnorderedAccessView *p; };
struct ddi::BlendState { ID3D11BlendState *p; };
struct ddi::DepthStencilState { ID3D11DepthStencilState *p; };
struct ddi::RasterizerState { ID3D11RasterizerState *p; };
struct ddi::Sampler { ID3D11SamplerState *p; };
struct ddi::ElementLayout { ID3D11InputLayout *p; };
struct ddi::Shader { ID3D11DeviceChild *p; };
struct ddi::Query { ID3D11Predicate *p; };
// The frames that the GPU has not finished, as far as we know, in a ring. Each copies a few bytes to a
// buffer of its own at its end: mapping that waits for it.
struct Frames {
  enum { MOST = 16 };
  ID3D11Buffer *from, *end[MOST];
  uint32_t sets[MOST], first, next, all_sets;
};
struct ddi::Device {
  ID3D11Device1 *device;
  ID3D11DeviceContext1 *context;
  const CoreCallbacks *callbacks;
  void *core_layer;
  uint32_t sets; // of descriptors, at most, since the last end of a frame
  Frames frames;
  const KernelCallbacks *kernel;
  void *runtime;
  Sharing *sharing; // null until something is shared
  const DxgiCallbacks *dxgi;
};
// There is nothing to keep for an adapter: the host has one GPU.
struct ddi::Adapter {};

namespace {

constexpr Result OUT_OF_MEMORY = Result(0x8007000E);
constexpr uint32_t BUFFERS = D3D11_COMMONSHADER_CONSTANT_BUFFER_API_SLOT_COUNT, VERTEX_BUFFERS = D3D11_IA_VERTEX_INPUT_RESOURCE_SLOT_COUNT,
                   VIEWS = D3D11_COMMONSHADER_INPUT_RESOURCE_SLOT_COUNT, SAMPLERS = D3D11_COMMONSHADER_SAMPLER_SLOT_COUNT;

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
// How a function that returns nothing fails.
void check(Device *d, const char *what, HRESULT r) {
  if (say(what, r) < 0) d->callbacks->set_error(d->core_layer, r);
}

// C++ has exceptions for too little memory, the runtime has not.
template <class F> HRESULT guarded(F f) {
  try {
    return f();
  } catch (...) {
    return OUT_OF_MEMORY;
  }
}

// The object of DXVK's behind a handle that may be null.
template <class T> auto object(T *t) { return t ? t->p : nullptr; }

// The runtime gives handles one by one, DXVK wants a list of its own objects.
template <class To, unsigned N> struct List {
  To *p[N];
  template <class From> List(From *const *from, uint32_t count) {
    for (uint32_t i = 0; i < count; i++) p[i] = static_cast<To *>(object(from[i]));
  }
};

// --- While a program draws

// Flushing ends a frame for DXVK (dxvk.patch), and when the GPU has finished one, its descriptor sets
// are used again. There is an end to them (in lavapipe each is a mapping), so this also keeps a program
// from getting too far ahead, which a swapchain would do otherwise. The runtime flushes when a program
// presents. For one that does not, many sets count as a frame too; that is looked at where a flush
// costs least, between passes.
constexpr uint32_t SETS_OF_A_FRAME = 4096, SETS_AHEAD = 16384, FRAMES_AHEAD = 2;

// A draw takes new sets for what has changed since the last one. They are counted where that is
// changed, so that a draw alone costs nothing. DXVK has three for drawing.
constexpr uint32_t SETS_OF_A_DRAW = 3;
void needs_sets(Device *d, uint32_t n) { d->sets += n; }

void end_frame(Device *d) {
  Frames &f = d->frames;
  if (!d->sets) return d->context->Flush();
  uint32_t n = f.next++ % Frames::MOST;
  d->context->CopyResource(f.end[n], f.from);
  f.all_sets += f.sets[n] = d->sets;
  d->sets = 0;
  d->context->Flush();
  for (uint32_t ahead; (ahead = f.next - f.first) > FRAMES_AHEAD && (f.all_sets > SETS_AHEAD || ahead == Frames::MOST);) {
    n = f.first++ % Frames::MOST;
    D3D11_MAPPED_SUBRESOURCE m;
    if (d->context->Map(f.end[n], 0, D3D11_MAP_READ, 0, &m) >= 0) d->context->Unmap(f.end[n], 0);
    f.all_sets -= f.sets[n];
  }
}
void end_long_frame(Device *d) {
  if (d->sets >= SETS_OF_A_FRAME) end_frame(d);
}

void draw(Device *d, uint32_t count, uint32_t first) { d->context->Draw(count, first); }
void draw_indexed(Device *d, uint32_t count, uint32_t first, int32_t base) { d->context->DrawIndexed(count, first, base); }
void draw_instanced(Device *d, uint32_t count, uint32_t instances, uint32_t first, uint32_t first_instance) {
  d->context->DrawInstanced(count, instances, first, first_instance);
}
void draw_indexed_instanced(Device *d, uint32_t count, uint32_t instances, uint32_t first, int32_t base,
                            uint32_t first_instance) {
  d->context->DrawIndexedInstanced(count, instances, first, base, first_instance);
}

void draw_auto(Device *d) { d->context->DrawAuto(); }
ID3D11Buffer *buffer(Resource *r) { return static_cast<ID3D11Buffer *>(r->p); }
void draw_instanced_indirect(Device *d, Resource *r, uint32_t offset) { d->context->DrawInstancedIndirect(buffer(r), offset); }
void draw_indexed_instanced_indirect(Device *d, Resource *r, uint32_t offset) {
  d->context->DrawIndexedInstancedIndirect(buffer(r), offset);
}
// A program that only computes has nothing else that would end a frame.
void dispatch(Device *d, uint32_t x, uint32_t y, uint32_t z) {
  end_long_frame(d);
  d->context->Dispatch(x, y, z);
}
void dispatch_indirect(Device *d, Resource *r, uint32_t offset) {
  end_long_frame(d);
  d->context->DispatchIndirect(buffer(r), offset);
}

void map(Device *d, Resource *r, uint32_t index, uint32_t kind, uint32_t flags, Mapped *out) {
  static_assert(sizeof(Mapped) == sizeof(D3D11_MAPPED_SUBRESOURCE));
  HRESULT h = d->context->Map(r->p, index, D3D11_MAP(kind), flags, reinterpret_cast<D3D11_MAPPED_SUBRESOURCE *>(out));
  if (h < 0) check(d, "map", h);
}
// The buffer has new memory then, wherever it is bound.
void discard_map(Device *d, Resource *r, uint32_t index, uint32_t kind, uint32_t flags, Mapped *out) {
  needs_sets(d, SETS_OF_A_DRAW);
  map(d, r, index, kind, flags, out);
}
void staging_map(Device *d, Resource *r, uint32_t index, uint32_t kind, uint32_t flags, Mapped *out) {
  end_long_frame(d);
  map(d, r, index, kind, flags, out);
}
void unmap(Device *d, Resource *r, uint32_t index) { d->context->Unmap(r->p, index); }

template <auto Set, auto Set1>
void set_constant_buffers(Device *d, uint32_t start, uint32_t count, Resource *const *r, const uint32_t *first,
                          const uint32_t *constants) {
  needs_sets(d, 1);
  List<ID3D11Buffer, BUFFERS> l(r, count);
  if (first) (d->context->*Set1)(start, count, l.p, first, constants);
  else (d->context->*Set)(start, count, l.p);
}

template <class T, auto Set> void set_shader(Device *d, Shader *s) {
  needs_sets(d, SETS_OF_A_DRAW);
  (d->context->*Set)(static_cast<T *>(object(s)), nullptr, 0);
}

template <auto Set> void set_shader_resources(Device *d, uint32_t start, uint32_t count, ShaderResourceView *const *v) {
  needs_sets(d, 1);
  (d->context->*Set)(start, count, List<ID3D11ShaderResourceView, VIEWS>(v, count).p);
}
template <auto Set> void set_samplers(Device *d, uint32_t start, uint32_t count, Sampler *const *s) {
  needs_sets(d, 1);
  (d->context->*Set)(start, count, List<ID3D11SamplerState, SAMPLERS>(s, count).p);
}

void set_input_layout(Device *d, ElementLayout *l) { d->context->IASetInputLayout(object(l)); }

void set_vertex_buffers(Device *d, uint32_t start, uint32_t count, Resource *const *r, const uint32_t *strides,
                        const uint32_t *offsets) {
  List<ID3D11Buffer, VERTEX_BUFFERS> l(r, count);
  d->context->IASetVertexBuffers(start, count, l.p, strides, offsets);
}

void set_topology(Device *d, uint32_t t) { d->context->IASetPrimitiveTopology(D3D11_PRIMITIVE_TOPOLOGY(t)); }

void set_index_buffer(Device *d, Resource *r, uint32_t format, uint32_t offset) {
  d->context->IASetIndexBuffer(static_cast<ID3D11Buffer *>(object(r)), DXGI_FORMAT(format), offset);
}

// DXVK clears the slots behind those that are set, so what was set before is of no interest. The runtime
// says all that is bound each time; after the targets come the views for reading and writing.
void set_render_targets(Device *d, RenderTargetView *const *v, uint32_t count, uint32_t, DepthStencilView *depth,
                        UnorderedAccessView *const *uav, const uint32_t *counters, uint32_t first_uav, uint32_t uavs, uint32_t, uint32_t) {
  end_long_frame(d);
  List<ID3D11RenderTargetView, D3D11_SIMULTANEOUS_RENDER_TARGET_COUNT> l(v, count);
  if (!uavs) return d->context->OMSetRenderTargets(count, l.p, object(depth));
  needs_sets(d, 1);
  List<ID3D11UnorderedAccessView, D3D11_1_UAV_SLOT_COUNT> u(uav, uavs);
  d->context->OMSetRenderTargetsAndUnorderedAccessViews(count, l.p, object(depth), first_uav, uavs, u.p, counters);
}

void set_blend_state(Device *d, BlendState *s, const float *factor, uint32_t samples) {
  d->context->OMSetBlendState(object(s), factor, samples);
}
void set_depth_stencil_state(Device *d, DepthStencilState *s, uint32_t reference) {
  d->context->OMSetDepthStencilState(object(s), reference);
}
void set_rasterizer_state(Device *d, RasterizerState *s) { d->context->RSSetState(object(s)); }

void set_scissor_rects(Device *d, uint32_t count, uint32_t, const Rect *r) {
  static_assert(sizeof(Rect) == sizeof(D3D11_RECT));
  d->context->RSSetScissorRects(count, reinterpret_cast<const D3D11_RECT *>(r));
}

void set_viewports(Device *d, uint32_t count, uint32_t, const Viewport *v) {
  static_assert(sizeof(Viewport) == sizeof(D3D11_VIEWPORT));
  d->context->RSSetViewports(count, reinterpret_cast<const D3D11_VIEWPORT *>(v));
}

void clear_render_target_view(Device *d, RenderTargetView *v, const float *color) {
  d->context->ClearRenderTargetView(v->p, color);
}

void clear_depth_stencil_view(Device *d, DepthStencilView *v, uint32_t what, float depth, uint8_t stencil) {
  d->context->ClearDepthStencilView(v->p, what, depth, stencil);
}

void clear_unordered_access_view_uint(Device *d, UnorderedAccessView *v, const uint32_t *value) {
  d->context->ClearUnorderedAccessViewUint(v->p, value);
}
void clear_unordered_access_view_float(Device *d, UnorderedAccessView *v, const float *value) {
  d->context->ClearUnorderedAccessViewFloat(v->p, value);
}
void clear_view(Device *d, uint32_t, void *v, const float *color, const Rect *r, uint32_t count) {
  // Whichever it is, it holds one view of DXVK's, which knows its own kind.
  d->context->ClearView(*static_cast<ID3D11View **>(v), color, reinterpret_cast<const D3D11_RECT *>(r), count);
}

const D3D11_BOX *box(const Box *b) {
  static_assert(sizeof(Box) == sizeof(D3D11_BOX));
  return reinterpret_cast<const D3D11_BOX *>(b);
}
// To a surface, in which there are no levels and no layers.
void copy_to_surface(Device *d, Resource *to, uint32_t x, uint32_t y, Resource *from, uint32_t from_index, const Box *b) {
  const SurfaceBox part = b ? SurfaceBox{uint32_t(b->left), uint32_t(b->top), uint32_t(b->right), uint32_t(b->bottom)} : SurfaceBox{};
  check(d, "copy to a surface", guarded([&] {
    return from->p && host.surfaces->copy(d->sharing->surfaces, to->shared->surface, x, y, from->p, from_index, b ? &part : nullptr) ? OK : INVALID;
  }));
}
// Reading what somebody else has made is not written yet.
void no_image(Device *d, const char *what) { check(d, what, NOT_IMPLEMENTED); }

void resource_copy(Device *d, Resource *to, Resource *from) {
  if (to->shared) return copy_to_surface(d, to, 0, 0, from, 0, nullptr);
  if (from->shared) return no_image(d, "copy from a surface");
  d->context->CopyResource(to->p, from->p);
}
void resource_copy_region(Device *d, Resource *to, uint32_t to_index, uint32_t x, uint32_t y, uint32_t z, Resource *from,
                          uint32_t from_index, const Box *b, uint32_t flags) {
  if (to->shared) return copy_to_surface(d, to, x, y, from, from_index, b);
  if (from->shared) return no_image(d, "copy from a surface");
  d->context->CopySubresourceRegion1(to->p, to_index, x, y, z, from->p, from_index, box(b), flags);
}
void update_subresource(Device *d, Resource *r, uint32_t index, const Box *b, const void *data, uint32_t row_pitch,
                        uint32_t depth_pitch, uint32_t flags) {
  if (r->shared) return no_image(d, "write to a surface");
  needs_sets(d, SETS_OF_A_DRAW); // DXVK may give a buffer new memory for it
  d->context->UpdateSubresource1(r->p, index, box(b), data, row_pitch, depth_pitch, flags);
}
void resolve_subresource(Device *d, Resource *to, uint32_t to_index, Resource *from, uint32_t from_index, uint32_t format) {
  if (to->shared || from->shared) return no_image(d, "resolve to a surface");
  d->context->ResolveSubresource(to->p, to_index, from->p, from_index, DXGI_FORMAT(format));
}
void gen_mips(Device *d, ShaderResourceView *v) { d->context->GenerateMips(v->p); }

void set_stream_targets(Device *d, uint32_t count, uint32_t, Resource *const *r, const uint32_t *offsets) {
  d->context->SOSetTargets(count, List<ID3D11Buffer, D3D11_SO_BUFFER_SLOT_COUNT>(r, count).p, offsets);
}
void set_compute_views(Device *d, uint32_t start, uint32_t count, UnorderedAccessView *const *v, const uint32_t *counters) {
  needs_sets(d, 1);
  List<ID3D11UnorderedAccessView, D3D11_1_UAV_SLOT_COUNT> l(v, count);
  d->context->CSSetUnorderedAccessViews(start, count, l.p, counters);
}

void copy_structure_count(Device *d, Resource *to, uint32_t offset, UnorderedAccessView *from) {
  d->context->CopyStructureCount(buffer(to), offset, from->p);
}
void set_min_lod(Device *d, Resource *r, float lod) { d->context->SetResourceMinLOD(r->p, lod); }

void query_begin(Device *d, Query *q) { d->context->Begin(q->p); }
void query_end(Device *d, Query *q) { d->context->End(q->p); }
void query_get_data(Device *d, Query *q, void *data, uint32_t size, uint32_t flags) {
  // Those of Direct3D 10 want the first part only of what DXVK has.
  uint64_t all[sizeof(D3D11_QUERY_DATA_PIPELINE_STATISTICS) / 8];
  uint32_t whole = q->p->GetDataSize();
  bool part = size && size < whole;
  HRESULT r = d->context->GetData(q->p, part ? all : data, part ? whole : size, flags);
  if (r == S_FALSE) return d->callbacks->set_error(d->core_layer, STILL_DRAWING);
  check(d, "answer of a query", r);
  if (r == S_OK && part) memcpy(data, all, size);
}
int32_t is_staging_busy(Device *d, Resource *r) {
  D3D11_MAPPED_SUBRESOURCE m;
  HRESULT h = d->context->Map(r->p, 0, D3D11_MAP_READ, D3D11_MAP_FLAG_DO_NOT_WAIT, &m);
  if (h >= 0) d->context->Unmap(r->p, 0);
  return h == DXGI_ERROR_WAS_STILL_DRAWING;
}
void set_predication(Device *d, Query *q, int32_t value) { d->context->SetPredication(object(q), value); }

// DXVK itself knows what is written and then read.
void resource_hazard(Device *, Resource *) {}
void view_hazard(Device *, ShaderResourceView *, Resource *) {}

void relocate(Device *, DeviceTable *) {} // nothing here keeps its address

// DXVK says of these what is true of the whole depth buffer. The runtime refuses a driver that can
// draw to them.
bool only_reads_depth(uint32_t format) {
  return format == DXGI_FORMAT_R32_FLOAT_X8X24_TYPELESS || format == DXGI_FORMAT_X32_TYPELESS_G8X24_UINT ||
         format == DXGI_FORMAT_R24_UNORM_X8_TYPELESS || format == DXGI_FORMAT_X24_TYPELESS_G8_UINT;
}

void check_format_support(Device *d, uint32_t format, uint32_t *out) {
  static constexpr struct { uint32_t api, ddi; } BITS[] = {
      {D3D11_FORMAT_SUPPORT_SHADER_SAMPLE, FORMAT_SAMPLE},
      {D3D11_FORMAT_SUPPORT_RENDER_TARGET, FORMAT_TARGET},
      {D3D11_FORMAT_SUPPORT_BLENDABLE, FORMAT_BLEND},
      {D3D11_FORMAT_SUPPORT_MULTISAMPLE_RENDERTARGET, FORMAT_MULTISAMPLED_TARGET},
      {D3D11_FORMAT_SUPPORT_MULTISAMPLE_LOAD, FORMAT_MULTISAMPLED_LOAD},
      {D3D11_FORMAT_SUPPORT_IA_VERTEX_BUFFER, FORMAT_VERTICES},
      {D3D11_FORMAT_SUPPORT_TYPED_UNORDERED_ACCESS_VIEW, FORMAT_UNORDERED_ACCESS},
      {D3D11_FORMAT_SUPPORT_BUFFER, FORMAT_BUFFER},
      {D3D11_FORMAT_SUPPORT_SHADER_GATHER, FORMAT_GATHER},
  };
  UINT have = 0;
  d->device->CheckFormatSupport(DXGI_FORMAT(format), &have); // fails for a format without any
  if (only_reads_depth(format)) have &= ~D3D11_FORMAT_SUPPORT_MULTISAMPLE_RENDERTARGET;
  *out = 0;
  for (auto b : BITS) if (have & b.api) *out |= b.ddi;
  D3D11_FEATURE_DATA_FORMAT_SUPPORT2 more = {DXGI_FORMAT(format), 0};
  if (d->device->CheckFeatureSupport(D3D11_FEATURE_FORMAT_SUPPORT2, &more, sizeof more) >= 0 && more.OutFormatSupport2 & D3D11_FORMAT_SUPPORT2_UAV_TYPED_LOAD) *out |= FORMAT_TYPED_LOAD;
}
void check_multisample(Device *d, uint32_t format, uint32_t samples, uint32_t flags, uint32_t *levels) {
  *levels = 0;
  if (!flags && !only_reads_depth(format)) d->device->CheckMultisampleQualityLevels(DXGI_FORMAT(format), samples, levels); // flags: tiled
}
void check_counter_info(Device *, CounterInfo *i) { *i = {}; } // none

// --- Presenting. The runtime has us copy each picture to a surface that the adapter with the screen can
// read, between these two.

Result start_sharing(Device *d) {
  if (d->sharing) return OK;
  if (!host.surfaces || !d->kernel) return NOT_IMPLEMENTED;
  return Sharing::start(d->device, d->kernel, d->runtime, host.surfaces, &d->sharing);
}

int32_t flush(Device *d, uint32_t) {
  if (!d->sharing) end_frame(d);
  else say("flush", guarded([&] { return d->sharing->flush([d] { end_frame(d); }); }));
  return 1;
}

Result acquire_resource(Device *d, Resource *, void *token, void *) {
  if (!d->sharing) return INVALID;
  return say("acquire", guarded([&] { return d->sharing->acquire(token, [d] { end_frame(d); }); }));
}
Result release_resource(Device *d, Resource *r, void *token, void *) {
  if (!d->sharing) return INVALID;
  return say("release", guarded([&] { return d->sharing->release(r ? r->shared : nullptr, token, [d] { end_frame(d); }); }));
}
Result rotate_resource_identities(RotateResources *r) {
  Device *d = r->device;
  return say("rotate", guarded([&] {
    if (Result e = start_sharing(d); e < 0) return e;
    // The surfaces of a swap chain are exchanged too, by themselves.
    if (r->count && r->resources[0]->shared) {
      for (uint32_t i = 0; i + 1 < r->count; i++) std::swap(r->resources[i]->shared, r->resources[i + 1]->shared);
      return OK;
    }
    std::vector<ID3D11Resource *> all(r->count);
    for (uint32_t i = 0; i < r->count; i++) all[i] = r->resources[i]->p;
    return host.surfaces->rotate(d->sharing->surfaces, all.data(), r->count) ? OK : INVALID;
  }));
}

// --- Creating and destroying

template <class T> size_t private_size(Device *, const void *) { return sizeof(T); }

template <class T> void destroy(Device *, T *t) {
  if (t->p) t->p->Release();
}
template <> void destroy(Device *d, Resource *r) {
  if (r->p) r->p->Release();
  if (r->shared) d->sharing->close(r->shared);
  if (r->image) d->sharing->close(r->image);
}

// The bits for binding as Direct3D 11 numbers them. To be presented is nothing special for an image: it is
// copied from.
uint32_t binding(uint32_t b) {
  return (b & ~(BIND_PRESENT | BIND_UNORDERED_ACCESS)) | (b & BIND_UNORDERED_ACCESS ? D3D11_BIND_UNORDERED_ACCESS : 0);
}

HRESULT make_resource(ID3D11Device *d, const CreateResource *c, ID3D11Resource **out) {
  // What is asked of a resource beyond this is not written yet.
  constexpr uint32_t BIND = D3D11_BIND_VERTEX_BUFFER | D3D11_BIND_INDEX_BUFFER | D3D11_BIND_CONSTANT_BUFFER |
                            D3D11_BIND_SHADER_RESOURCE | D3D11_BIND_STREAM_OUTPUT | D3D11_BIND_RENDER_TARGET | D3D11_BIND_DEPTH_STENCIL |
                            BIND_PRESENT | BIND_UNORDERED_ACCESS;
  constexpr uint32_t MISC = MISC_GENERATE_MIPS | MISC_INDIRECT | MISC_RAW | MISC_STRUCTURED | MISC_DISCARD_ON_PRESENT;
  if (c->bind & ~BIND || c->misc & ~MISC || c->primary) {
    log("a resource of kind %u, %ux%u, format %u, bind %x, misc %x, map %x, usage %u%s is not possible yet", c->dimension,
        c->mips[0].width, c->mips[0].height, c->format, c->bind, c->misc, c->map, c->usage, c->primary ? ", for a screen" : "");
    return NOT_IMPLEMENTED;
  }
  auto data = static_cast<const D3D11_SUBRESOURCE_DATA *>(c->data);
  auto usage = D3D11_USAGE(c->usage);
  auto format = DXGI_FORMAT(c->format);
  uint32_t access = (c->map & MAP_WRITE ? D3D11_CPU_ACCESS_WRITE : 0) | (c->map & MAP_READ ? D3D11_CPU_ACCESS_READ : 0);
  uint32_t bind = binding(c->bind), misc = c->misc & ~MISC_DISCARD_ON_PRESENT;
  const MipInfo &m = c->mips[0];
  switch (c->dimension) {
  case BUFFER: {
    D3D11_BUFFER_DESC b = {m.width, usage, bind, access, misc, c->stride};
    return d->CreateBuffer(&b, data, reinterpret_cast<ID3D11Buffer **>(out));
  }
  case TEXTURE1D: {
    D3D11_TEXTURE1D_DESC t = {m.width, c->mip_levels, c->array_size, format, usage, bind, access, misc};
    return d->CreateTexture1D(&t, data, reinterpret_cast<ID3D11Texture1D **>(out));
  }
  case TEXTURECUBE: misc |= D3D11_RESOURCE_MISC_TEXTURECUBE; [[fallthrough]];
  case TEXTURE2D: {
    D3D11_TEXTURE2D_DESC t = {m.width, m.height, c->mip_levels, c->array_size, format,
                              {c->samples, c->quality}, usage, bind, access, misc};
    return d->CreateTexture2D(&t, data, reinterpret_cast<ID3D11Texture2D **>(out));
  }
  case TEXTURE3D: {
    D3D11_TEXTURE3D_DESC t = {m.width, m.height, m.depth, c->mip_levels, format, usage, bind, access, misc};
    return d->CreateTexture3D(&t, data, reinterpret_cast<ID3D11Texture3D **>(out));
  }
  default: return NOT_IMPLEMENTED;
  }
}

Result make_image(Device *d, const CreateResource *c, Resource *r, void *runtime) {
  constexpr uint32_t BIND = D3D11_BIND_SHADER_RESOURCE | D3D11_BIND_RENDER_TARGET | BIND_PRESENT | BIND_UNORDERED_ACCESS;
  if (c->dimension != TEXTURE2D || c->bind & ~BIND || c->misc & ~(MISC_SHARED | MISC_GENERATE_MIPS) || c->map || c->usage || c->data || c->primary) {
    log("a shared resource of kind %u, format %u, bind %x, misc %x, map %x, usage %u%s%s is not possible yet", c->dimension, c->format,
        c->bind, c->misc, c->map, c->usage, c->data ? ", with data" : "", c->primary ? ", for a screen" : "");
    return NOT_IMPLEMENTED;
  }
  if (Result e = start_sharing(d); e < 0) return e;
  SharedImage i = {c->mips->width, c->mips->height, c->format, c->mip_levels, c->array_size, c->samples, binding(c->bind), c->misc & MISC_GENERATE_MIPS};
  return d->sharing->create_image(d->device, i, runtime, &r->image, &r->p);
}
// The runtime destroys nothing that could not be made.
Result whole(Resource *r, Result e) {
  if (e < 0 && r->p) std::exchange(r->p, nullptr)->Release();
  return e;
}
void create_resource(Device *d, const CreateResource *c, Resource *r, void *runtime) {
  *r = {};
  if ((c->misc & (MISC_SHARED | MISC_TWO_ADAPTERS)) == MISC_SHARED) return check(d, "shared image", whole(r, guarded([&] { return make_image(d, c, r, runtime); })));
  if (c->misc & MISC_TWO_ADAPTERS) {
    Result e = start_sharing(d);
    return check(d, "surface", e < 0 ? e : d->sharing->create(c, runtime, &r->shared));
  }
  check(d, "resource", make_resource(d->device, c, &r->p));
}
void open_resource(Device *d, const OpenResource *o, Resource *r, void *runtime) {
  *r = {};
  Result e = start_sharing(d);
  if (e >= 0 && Sharing::is_image(o)) {
    return check(d, "shared image", whole(r, guarded([&] { return d->sharing->open_image(d->device, o, runtime, &r->image, &r->p); })));
  }
  check(d, "surface", e < 0 ? e : d->sharing->open(o, runtime, &r->shared));
}

// Views always are of arrays: the runtime does not say which kind a program has asked for, and DXVK
// takes the kind that a shader wants.
bool multisampled(Resource *r) {
  D3D11_TEXTURE2D_DESC t;
  static_cast<ID3D11Texture2D *>(r->p)->GetDesc(&t);
  return t.SampleDesc.Count > 1;
}

void create_render_target_view(Device *d, const CreateRenderTargetView *c, RenderTargetView *v, void *) {
  v->p = nullptr;
  D3D11_RENDER_TARGET_VIEW_DESC w = {};
  w.Format = DXGI_FORMAT(c->format);
  auto &t = c->texture;
  switch (c->dimension) {
  case BUFFER:
    w.ViewDimension = D3D11_RTV_DIMENSION_BUFFER;
    w.Buffer.FirstElement = c->buffer.first, w.Buffer.NumElements = c->buffer.count;
    break;
  case TEXTURE1D: w.ViewDimension = D3D11_RTV_DIMENSION_TEXTURE1DARRAY, w.Texture1DArray = {t.mip, t.first, t.count}; break;
  case TEXTURE3D: w.ViewDimension = D3D11_RTV_DIMENSION_TEXTURE3D, w.Texture3D = {t.mip, t.first, t.count}; break;
  default:
    if (multisampled(c->resource)) w.ViewDimension = D3D11_RTV_DIMENSION_TEXTURE2DMSARRAY, w.Texture2DMSArray = {t.first, t.count};
    else w.ViewDimension = D3D11_RTV_DIMENSION_TEXTURE2DARRAY, w.Texture2DArray = {t.mip, t.first, t.count};
  }
  check(d, "render target view", d->device->CreateRenderTargetView(c->resource->p, &w, &v->p));
}

void create_depth_stencil_view(Device *d, const CreateDepthStencilView *c, DepthStencilView *v, void *) {
  v->p = nullptr;
  D3D11_DEPTH_STENCIL_VIEW_DESC w = {};
  w.Format = DXGI_FORMAT(c->format);
  w.Flags = c->flags;
  if (c->dimension == TEXTURE1D) w.ViewDimension = D3D11_DSV_DIMENSION_TEXTURE1DARRAY, w.Texture1DArray = {c->mip, c->first, c->count};
  else if (multisampled(c->resource)) w.ViewDimension = D3D11_DSV_DIMENSION_TEXTURE2DMSARRAY, w.Texture2DMSArray = {c->first, c->count};
  else w.ViewDimension = D3D11_DSV_DIMENSION_TEXTURE2DARRAY, w.Texture2DArray = {c->mip, c->first, c->count};
  check(d, "depth view", d->device->CreateDepthStencilView(c->resource->p, &w, &v->p));
}

void create_shader_resource_view(Device *d, const CreateShaderResourceView *c, ShaderResourceView *v, void *) {
  v->p = nullptr;
  D3D11_SHADER_RESOURCE_VIEW_DESC w = {};
  w.Format = DXGI_FORMAT(c->format);
  auto &t = c->texture;
  switch (c->dimension) {
  case BUFFER:
    w.ViewDimension = D3D11_SRV_DIMENSION_BUFFER;
    w.Buffer.FirstElement = c->buffer.first, w.Buffer.NumElements = c->buffer.count;
    break;
  case RAW_BUFFER: w.ViewDimension = D3D11_SRV_DIMENSION_BUFFEREX, w.BufferEx = {c->buffer.first, c->buffer.count, c->buffer.flags}; break;
  case TEXTURE1D: w.ViewDimension = D3D11_SRV_DIMENSION_TEXTURE1DARRAY, w.Texture1DArray = {t.mip, t.mips, t.first, t.count}; break;
  case TEXTURE3D: w.ViewDimension = D3D11_SRV_DIMENSION_TEXTURE3D, w.Texture3D = {c->volume.mip, c->volume.mips}; break;
  case TEXTURECUBE:
    w.ViewDimension = D3D11_SRV_DIMENSION_TEXTURECUBEARRAY;
    w.TextureCubeArray = {c->cube.mip, c->cube.mips, c->cube.first, c->cube.count};
    break;
  default:
    if (multisampled(c->resource)) w.ViewDimension = D3D11_SRV_DIMENSION_TEXTURE2DMSARRAY, w.Texture2DMSArray = {t.first, t.count};
    else w.ViewDimension = D3D11_SRV_DIMENSION_TEXTURE2DARRAY, w.Texture2DArray = {t.mip, t.mips, t.first, t.count};
  }
  check(d, "shader resource view", d->device->CreateShaderResourceView(c->resource->p, &w, &v->p));
}

void create_unordered_access_view(Device *d, const CreateUnorderedAccessView *c, UnorderedAccessView *v, void *) {
  v->p = nullptr;
  D3D11_UNORDERED_ACCESS_VIEW_DESC w = {};
  w.Format = DXGI_FORMAT(c->format);
  auto &t = c->texture;
  switch (c->dimension) {
  case BUFFER:
  case RAW_BUFFER: w.ViewDimension = D3D11_UAV_DIMENSION_BUFFER, w.Buffer = {c->buffer.first, c->buffer.count, c->buffer.flags}; break;
  case TEXTURE1D: w.ViewDimension = D3D11_UAV_DIMENSION_TEXTURE1DARRAY, w.Texture1DArray = {t.mip, t.first, t.count}; break;
  case TEXTURE3D: w.ViewDimension = D3D11_UAV_DIMENSION_TEXTURE3D, w.Texture3D = {t.mip, t.first, t.count}; break;
  default: w.ViewDimension = D3D11_UAV_DIMENSION_TEXTURE2DARRAY, w.Texture2DArray = {t.mip, t.first, t.count};
  }
  check(d, "view for reading and writing", d->device->CreateUnorderedAccessView(c->resource->p, &w, &v->p));
}

void create_query(Device *d, const CreateQuery *c, Query *q, void *) {
  static constexpr D3D11_QUERY KINDS[] = {
      D3D11_QUERY_EVENT, D3D11_QUERY_OCCLUSION, D3D11_QUERY_TIMESTAMP, D3D11_QUERY_TIMESTAMP_DISJOINT, D3D11_QUERY_PIPELINE_STATISTICS,
      D3D11_QUERY_OCCLUSION_PREDICATE, D3D11_QUERY_SO_STATISTICS, D3D11_QUERY_SO_OVERFLOW_PREDICATE, D3D11_QUERY_PIPELINE_STATISTICS,
      D3D11_QUERY_SO_STATISTICS_STREAM0, D3D11_QUERY_SO_STATISTICS_STREAM1, D3D11_QUERY_SO_STATISTICS_STREAM2, D3D11_QUERY_SO_STATISTICS_STREAM3,
      D3D11_QUERY_SO_OVERFLOW_PREDICATE_STREAM0, D3D11_QUERY_SO_OVERFLOW_PREDICATE_STREAM1, D3D11_QUERY_SO_OVERFLOW_PREDICATE_STREAM2,
      D3D11_QUERY_SO_OVERFLOW_PREDICATE_STREAM3};
  static_assert(sizeof KINDS / sizeof KINDS[0] == QUERY_KINDS);
  q->p = nullptr;
  if (c->kind >= QUERY_KINDS) return check(d, "query", INVALID);
  D3D11_QUERY_DESC w = {KINDS[c->kind], c->flags};
  // DXVK has the same object for a predicate, but makes only one kind of them under that name.
  ID3D11Query *p = nullptr;
  check(d, "query", d->device->CreateQuery(&w, &p));
  q->p = static_cast<ID3D11Predicate *>(p);
}

void create_blend_state(Device *d, const void *desc, BlendState *s, void *) {
  ID3D11BlendState1 *p = nullptr;
  check(d, "blend state", d->device->CreateBlendState1(static_cast<const D3D11_BLEND_DESC1 *>(desc), &p));
  s->p = p;
}
void create_rasterizer_state(Device *d, const void *desc, RasterizerState *s, void *) {
  ID3D11RasterizerState1 *p = nullptr;
  check(d, "rasterizer state", d->device->CreateRasterizerState1(static_cast<const D3D11_RASTERIZER_DESC1 *>(desc), &p));
  s->p = p;
}
void create_sampler(Device *d, const void *desc, Sampler *s, void *) {
  s->p = nullptr;
  check(d, "sampler", d->device->CreateSamplerState(static_cast<const D3D11_SAMPLER_DESC *>(desc), &s->p));
}

void create_depth_stencil_state(Device *d, const DepthStencilDesc *c, DepthStencilState *s, void *) {
  s->p = nullptr;
  // A side without stencil passes and keeps what is there.
  auto side = [](uint32_t enabled, const StencilOp &o) -> D3D11_DEPTH_STENCILOP_DESC {
    if (!enabled) return {D3D11_STENCIL_OP_KEEP, D3D11_STENCIL_OP_KEEP, D3D11_STENCIL_OP_KEEP, D3D11_COMPARISON_ALWAYS};
    return {D3D11_STENCIL_OP(o.fail), D3D11_STENCIL_OP(o.depth_fail), D3D11_STENCIL_OP(o.pass), D3D11_COMPARISON_FUNC(o.function)};
  };
  D3D11_DEPTH_STENCIL_DESC w = {BOOL(c->depth), D3D11_DEPTH_WRITE_MASK(c->depth_write), D3D11_COMPARISON_FUNC(c->depth_function),
                                BOOL(c->stencil), c->read_mask, c->write_mask,
                                side(c->front_enabled, c->front), side(c->back_enabled, c->back)};
  check(d, "depth state", d->device->CreateDepthStencilState(&w, &s->p));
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

template <class... A> size_t private_shader_size(Device *, A...) { return sizeof(Shader); }

template <class T, class F> void make_shader(Device *d, Shader *s, F f) {
  s->p = nullptr;
  check(d, "shader", guarded([&] {
    T *t = nullptr;
    HRESULT r = f(&t);
    s->p = t;
    return r;
  }));
}
template <class T, auto Make, class S> void create_shader(Device *d, const uint32_t *tokens, Shader *s, void *, const S *g) {
  make_shader<T>(d, s, [&](T **t) {
    auto code = container(tokens, *g);
    return (d->device->*Make)(code.data(), code.size() * 4, nullptr, t);
  });
}
void create_compute_shader(Device *d, const uint32_t *tokens, Shader *s, void *runtime) {
  static constexpr Signatures none = {};
  create_shader<ID3D11ComputeShader, &ID3D11Device::CreateComputeShader>(d, tokens, s, runtime, &none);
}
void create_stream_shader(Device *d, const StreamOutput *o, Shader *s, void *, const Signatures *g) {
  make_shader<ID3D11GeometryShader>(d, s, [&](ID3D11GeometryShader **t) {
    std::vector<D3D11_SO_DECLARATION_ENTRY> e(o->count);
    for (uint32_t i = 0; i < o->count; i++) {
      const StreamEntry &from = o->entries[i];
      e[i] = {from.stream, from.register_id == NO_REGISTER ? nullptr : STREAM_ENTRY, i, 0, uint8_t(__builtin_popcount(from.mask)), uint8_t(from.slot)};
    }
    auto code = container(*o, *g);
    return d->device->CreateGeometryShaderWithStreamOutput(code.data(), code.size() * 4, e.data(), o->count, o->strides, o->stride_count, o->rasterized, nullptr, t);
  });
}

HRESULT make_frames(ID3D11Device *d, Frames *f) {
  D3D11_BUFFER_DESC b = {16, D3D11_USAGE_DEFAULT, D3D11_BIND_VERTEX_BUFFER, 0, 0, 0};
  HRESULT r = d->CreateBuffer(&b, nullptr, &f->from);
  b.Usage = D3D11_USAGE_STAGING, b.BindFlags = 0, b.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
  for (auto &e : f->end) if (r >= 0) r = d->CreateBuffer(&b, nullptr, &e);
  return r;
}

void destroy_device(Device *d) {
  if (d->sharing) d->sharing->stop();
  for (auto *e : d->frames.end) if (e) e->Release();
  if (d->frames.from) d->frames.from->Release();
  d->context->Release();
  d->device->Release();
}

// The functions that are not written yet: each knows its place in the table, and fails.
template <unsigned N> size_t missing(Device *d) {
  static bool said;
  if (!std::exchange(said, true)) log("entry %u of the device's table is not written yet", N);
  d->callbacks->set_error(d->core_layer, NOT_IMPLEMENTED);
  return sizeof(void *);
}
template <unsigned N> Result missing_dxgi(Device *const *) {
  static bool said;
  if (!std::exchange(said, true)) log("entry %u of DXGI's table is not written yet", N);
  return NOT_IMPLEMENTED;
}
// What is offered or discarded may be thrown away, but need not be.
void discard(Device *, uint32_t, void *, const void *, uint32_t) {}
Result offer_resources(OfferResources *) { return OK; }
Result reclaim_resources(ReclaimResources *r) {
  if (r->discarded) memset(r->discarded, 0, r->count * sizeof *r->discarded);
  return OK;
}
// Observed: a program gives back the mutex of a shared image.
Result resolve_shared_resource(ResolveResource *r) {
  Device *d = r->device;
  if (!r->resource->image) return end_frame(d), OK;
  return say("give back", guarded([&] { return d->sharing->give_back([d] { end_frame(d); }); }));
}
// Observed: after ResizeBuffers dxgi has the kernel show one frame in this way, and then goes back to copying
// into a surface for two adapters, which it makes anew.
Result present1(PresentResource *p) {
  Device *d = p->device;
  ID3D11Texture2D *from = nullptr;
  if (p->to || p->count != 1 || p->flags != PRESENT_BLT || !p->from->resource->p ||
      p->from->resource->p->QueryInterface(__uuidof(ID3D11Texture2D), reinterpret_cast<void **>(&from)) < 0) {
    return log("present: %u surfaces, flags %x", p->count, p->flags), NOT_IMPLEMENTED;
  }
  D3D11_TEXTURE2D_DESC t;
  from->GetDesc(&t);
  from->Release();
  MipInfo size = {};
  size.width = t.Width, size.height = t.Height;
  CreateResource c = {};
  c.mips = &size, c.format = t.Format, c.dimension = TEXTURE2D, c.mip_levels = c.array_size = c.samples = 1;
  Result r = start_sharing(d);
  if (r < 0) return say("present", r);
  return say("present", guarded([&] {
    return d->sharing->present(&c, d->dxgi, p->dxgi, [&](Shared *s) {
      return host.surfaces->copy(d->sharing->surfaces, s->surface, 0, 0, p->from->resource->p, p->from->index, nullptr) ? OK : INVALID;
    }, [d] { end_frame(d); });
  }));
}
template <unsigned... N> void fill(DxgiTable *t, std::integer_sequence<unsigned, N...>) {
  static DxgiTable::Missing *const all[] = {missing_dxgi<N>...};
  memcpy(t, all, sizeof *t);
  t->offer_resources = offer_resources;
  t->reclaim_resources = reclaim_resources;
  t->rotate_resource_identities = rotate_resource_identities;
  t->present1 = present1;
  t->resolve_shared_resource = resolve_shared_resource;
}
template <unsigned... N> void fill(DeviceTable *t, std::integer_sequence<unsigned, N...>) {
  static Missing *const all[] = {missing<N>...};
  memcpy(t, all, sizeof *t);
}

void fill(DeviceTable *t) {
  using C = ID3D11DeviceContext1;
  fill(t, std::make_integer_sequence<unsigned, ENTRIES>());
  t->draw = draw;
  t->draw_indexed = draw_indexed;
  t->draw_instanced = draw_instanced;
  t->draw_indexed_instanced = draw_indexed_instanced;
  for (Map **m : {&t->dynamic_ia_buffer_map_no_overwrite, &t->dynamic_ia_buffer_map_discard,
                  &t->dynamic_constant_buffer_map_no_overwrite, &t->resource_map}) *m = map;
  t->dynamic_constant_buffer_map_discard = t->dynamic_resource_map_discard = discard_map;
  t->staging_resource_map = staging_map;
  for (Unmap **u : {&t->dynamic_ia_buffer_unmap, &t->dynamic_constant_buffer_unmap, &t->dynamic_resource_unmap,
                    &t->staging_resource_unmap, &t->resource_unmap}) *u = unmap;
  // The same for every kind of shader.
#define STAGE(x, X, T)                                                                                            \
  t->x##_set_constant_buffers = set_constant_buffers<&C::X##SetConstantBuffers, &C::X##SetConstantBuffers1>;      \
  t->x##_set_shader_resources = set_shader_resources<&C::X##SetShaderResources>;                                  \
  t->x##_set_samplers = set_samplers<&C::X##SetSamplers>;                                                         \
  t->x##_set_shader = set_shader<T, &C::X##SetShader>;
  STAGE(vs, VS, ID3D11VertexShader)
  STAGE(ps, PS, ID3D11PixelShader)
  STAGE(gs, GS, ID3D11GeometryShader)
  STAGE(hs, HS, ID3D11HullShader)
  STAGE(ds, DS, ID3D11DomainShader)
  STAGE(cs, CS, ID3D11ComputeShader)
#undef STAGE
  t->ia_set_input_layout = set_input_layout;
  t->ia_set_vertex_buffers = set_vertex_buffers;
  t->ia_set_topology = set_topology;
  t->ia_set_index_buffer = set_index_buffer;
  t->set_render_targets = set_render_targets;
  t->set_blend_state = set_blend_state;
  t->set_depth_stencil_state = set_depth_stencil_state;
  t->set_rasterizer_state = set_rasterizer_state;
  t->set_scissor_rects = set_scissor_rects;
  t->set_viewports = set_viewports;
  t->clear_render_target_view = clear_render_target_view;
  t->clear_depth_stencil_view = clear_depth_stencil_view;
  // Converting is copying between formats whose bits mean something else.
  t->resource_copy = t->resource_convert = resource_copy;
  t->resource_copy_region = t->resource_convert_region = resource_copy_region;
  t->resource_update_subresource_up = t->default_constant_buffer_update_subresource_up = update_subresource;
  t->resource_resolve_subresource = resolve_subresource;
  t->gen_mips = gen_mips;
  t->resource_read_after_write_hazard = resource_hazard;
  t->shader_resource_view_read_after_write_hazard = view_hazard;
  t->so_set_targets = set_stream_targets;
  t->cs_set_unordered_access_views = set_compute_views;
  t->clear_unordered_access_view_uint = clear_unordered_access_view_uint;
  t->clear_unordered_access_view_float = clear_unordered_access_view_float;
  t->clear_view = clear_view;
  t->copy_structure_count = copy_structure_count;
  t->draw_auto = draw_auto;
  t->draw_instanced_indirect = draw_instanced_indirect;
  t->draw_indexed_instanced_indirect = draw_indexed_instanced_indirect;
  t->dispatch = dispatch;
  t->dispatch_indirect = dispatch_indirect;
  t->set_resource_min_lod = set_min_lod;
  t->query_begin = query_begin;
  t->query_end = query_end;
  t->query_get_data = query_get_data;
  t->set_predication = set_predication;
  t->resource_is_staging_busy = is_staging_busy;
  t->flush = flush;
  t->discard = discard;
  t->relocate_device_funcs = relocate;
  t->check_format_support = check_format_support;
  t->check_multisample_quality_levels = check_multisample;
  t->check_counter_info = check_counter_info;
#define OBJECT(x, X)                                  \
  t->calc_private_##x##_size = private_size<X>;       \
  t->create_##x = create_##x;                         \
  t->destroy_##x = destroy<X>;
  OBJECT(resource, Resource)
  OBJECT(render_target_view, RenderTargetView)
  OBJECT(depth_stencil_view, DepthStencilView)
  OBJECT(shader_resource_view, ShaderResourceView)
  OBJECT(unordered_access_view, UnorderedAccessView)
  OBJECT(query, Query)
  OBJECT(element_layout, ElementLayout)
  OBJECT(blend_state, BlendState)
  OBJECT(depth_stencil_state, DepthStencilState)
  OBJECT(rasterizer_state, RasterizerState)
  OBJECT(sampler, Sampler)
#undef OBJECT
  t->calc_private_opened_resource_size = private_size<Resource>;
  t->open_resource = open_resource;
  t->acquire_resource = acquire_resource;
  t->release_resource = release_resource;
  t->calc_private_shader_size = private_shader_size;
  t->calc_private_tessellation_shader_size = private_shader_size;
  t->calc_private_geometry_shader_with_stream_output = private_shader_size;
  t->create_vertex_shader = create_shader<ID3D11VertexShader, &ID3D11Device::CreateVertexShader>;
  t->create_pixel_shader = create_shader<ID3D11PixelShader, &ID3D11Device::CreatePixelShader>;
  t->create_geometry_shader = create_shader<ID3D11GeometryShader, &ID3D11Device::CreateGeometryShader>;
  t->create_geometry_shader_with_stream_output = create_stream_shader;
  t->create_hull_shader = create_shader<ID3D11HullShader, &ID3D11Device::CreateHullShader>;
  t->create_domain_shader = create_shader<ID3D11DomainShader, &ID3D11Device::CreateDomainShader>;
  t->create_compute_shader = create_compute_shader;
  t->destroy_shader = destroy<Shader>;
  t->destroy_device = destroy_device;
}

// --- The adapter

constexpr uint32_t LEVELS[] = {D3D_FEATURE_LEVEL_10_0, D3D_FEATURE_LEVEL_10_1, D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_11_1}; // by Level

size_t calc_private_device_size(Adapter *, const CalcPrivateDeviceSize *c) {
  log("size of a device: version %08x, build %08x, flags %x", c->version, c->build, c->flags);
  return sizeof(Device);
}

Result create_device(Adapter *, CreateDevice *c) {
  log("device: version %08x, build %08x, flags %x", c->version, c->build, c->flags);
  if (!host.create) return log("there is no DXVK"), NOT_IMPLEMENTED;
  // DXVK always has threads. Observed: LogonUI asks for this. Given a device, it goes on to a texture that
  // is shared (32x32, A8), which is not written yet, and tries again for ever. Refused, it takes WARP.
  if (c->flags & NO_EXTRA_THREADS) return log("a device without threads is not possible"), NOT_IMPLEMENTED;
  uint32_t level = c->flags >> LEVEL_SHIFT & LEVEL_MASK;
  if (level > LEVEL_11_1) return INVALID;
  Device d = {nullptr, nullptr, c->core_callbacks, c->core_layer, 0, {}, c->kernel, c->runtime, nullptr, c->dxgi_callbacks};
  ID3D11Device *first;
  if (Result r = host.create(LEVELS[level], &first); r < 0) return r;
  HRESULT r = first->QueryInterface(__uuidof(ID3D11Device1), reinterpret_cast<void **>(&d.device));
  first->Release();
  if (r < 0) return r;
  d.device->GetImmediateContext1(&d.context);
  if (r = make_frames(d.device, &d.frames); r < 0) return destroy_device(&d), r;
  *c->device = d;
  // Observed: the kernel's contexts have to be there before a program can use a fence. Without them
  // there is only nothing to share.
  if (d.kernel) say("sharing", start_sharing(c->device));
  fill(c->table);
  if (c->dxgi_table) fill(c->dxgi_table, std::make_integer_sequence<unsigned, DXGI_ENTRIES>());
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

// What DXVK says of the host's GPU. Nothing else is offered.
template <class T> T feature(D3D11_FEATURE f) {
  T t = {};
  if (!host.feature || host.feature(f, sizeof t, &t) < 0) return {};
  return t;
}

Result get_caps(Adapter *, const GetCaps *c) {
  uint32_t v[4] = {}, size = 4;
  switch (c->type) {
  // Without command lists the runtime keeps those of deferred contexts itself.
  case THREADING: v[0] = FREE_THREADED; break;
  case SHADER: {
    auto o = feature<D3D11_FEATURE_DATA_D3D11_OPTIONS2>(D3D11_FEATURE_D3D11_OPTIONS2);
    v[0] = COMPUTE_AND_RAW | (feature<D3D11_FEATURE_DATA_DOUBLES>(D3D11_FEATURE_DOUBLES).DoublePrecisionFloatShaderOps ? DOUBLES : 0) |
           (o.PSSpecifiedStencilRefSupported ? STENCIL_FROM_PIXELS : 0) | (o.TypedUAVLoadAdditionalFormats ? LOAD_MORE_FORMATS : 0) |
           (o.ROVsSupported ? ORDERED_VIEWS : 0);
    break;
  }
  case PIPELINE:
    for (uint32_t i = 0, most = host.level ? host.level() : 0; i < std::size(LEVELS); i++) if (LEVELS[i] <= most) v[0] |= 1 << i;
    break;
  case OPTIONS: // level 11.1 is refused without the first
    v[0] = feature<D3D11_FEATURE_DATA_D3D11_OPTIONS>(D3D11_FEATURE_D3D11_OPTIONS).OutputMergerLogicOp;
    size = 8;
    break;
  case MIN_PRECISION: size = 8; break;
  case ARCHITECTURE:
  case TILED_RESOURCES: break; // the entries for them are not written
  case LAYER_ANYWHERE: v[0] = feature<D3D11_FEATURE_DATA_D3D11_OPTIONS3>(D3D11_FEATURE_D3D11_OPTIONS3).VPAndRTArrayIndexFromAnyShaderFeedingRasterizer; break;
  case ADDRESS_BITS: v[0] = 32; break; // as WARP, and DXVK
  default:
    if (c->type < MARKERS || c->type > LAST || c->size > sizeof v) {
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
