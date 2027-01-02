#include "parts.h"

using namespace ddi;

// What goes to vkd3d-proton as it came has to have its layout. The offsets are checked where the members
// are not all of one size.
static_assert(sizeof(RootParameter) == sizeof(D3D12_ROOT_PARAMETER1) &&
              offsetof(RootParameter, table) == offsetof(D3D12_ROOT_PARAMETER1, DescriptorTable) &&
              offsetof(RootParameter, visibility) == offsetof(D3D12_ROOT_PARAMETER1, ShaderVisibility));
static_assert(sizeof(Range) == sizeof(D3D12_DESCRIPTOR_RANGE1) && sizeof(StaticSampler) == sizeof(D3D12_STATIC_SAMPLER_DESC1));
static_assert(sizeof(Blend::Target) == sizeof(D3D12_RENDER_TARGET_BLEND_DESC) &&
              offsetof(Blend::Target, write_mask) == offsetof(D3D12_RENDER_TARGET_BLEND_DESC, RenderTargetWriteMask));

D3D12_BLEND_DESC blend_desc(const Blend &b) {
  D3D12_BLEND_DESC d;
  d.AlphaToCoverageEnable = b.alpha_to_coverage;
  d.IndependentBlendEnable = b.independent;
  static_assert(sizeof b.targets == sizeof d.RenderTarget);
  memcpy(d.RenderTarget, b.targets, sizeof b.targets);
  return d;
}

D3D12_DEPTH_STENCIL_DESC2 depth_stencil_desc(const DepthStencil &s) {
  auto face = [](const DepthStencil::Face &f, uint8_t read, uint8_t write) {
    return D3D12_DEPTH_STENCILOP_DESC1{D3D12_STENCIL_OP(f.fail), D3D12_STENCIL_OP(f.depth_fail), D3D12_STENCIL_OP(f.pass),
                                       D3D12_COMPARISON_FUNC(f.comparison), read, write};
  };
  D3D12_DEPTH_STENCIL_DESC2 d;
  d.DepthEnable = s.depth;
  d.DepthWriteMask = D3D12_DEPTH_WRITE_MASK(s.depth_write);
  d.DepthFunc = D3D12_COMPARISON_FUNC(s.depth_comparison);
  d.StencilEnable = s.stencil;
  d.FrontFace = face(s.front, s.read_mask, s.write_mask);
  d.BackFace = face(s.back, s.back_read_mask, s.back_write_mask);
  d.DepthBoundsTestEnable = s.depth_bounds;
  return d;
}

D3D12_RASTERIZER_DESC2 rasterizer_desc(const Rasterizer &r) {
  return {D3D12_FILL_MODE(r.fill),
          D3D12_CULL_MODE(r.cull),
          BOOL(r.front_counter_clockwise),
          r.depth_bias,
          r.depth_bias_clamp,
          r.slope_scaled_depth_bias,
          BOOL(r.depth_clip),
          D3D12_LINE_RASTERIZATION_MODE(r.lines),
          r.forced_samples,
          D3D12_CONSERVATIVE_RASTERIZATION_MODE(r.conservative)};
}

const char *fill_layout(const CreateElementLayout &c, ElementLayout &l) {
  l.count = 0;
  if (c.count > D3D12_IA_VERTEX_INPUT_STRUCTURE_ELEMENT_COUNT) return "too many elements of a vertex";
  if (c.count && !c.elements) return "a layout without elements";
  for (uint32_t i = 0; i < c.count; i++) {
    const InputElement &e = c.elements[i];
    if (e.input_register >= D3D12_VS_INPUT_REGISTER_COUNT || e.slot >= D3D12_IA_VERTEX_INPUT_RESOURCE_SLOT_COUNT)
      return "a register or buffer of a vertex that does not exist";
    l.elements[i] = {ELEMENT,
                     element_index(e.input_register, 1), // an element of a vertex begins its register
                     DXGI_FORMAT(e.format),
                     e.slot,
                     e.offset,
                     D3D12_INPUT_CLASSIFICATION(e.per_instance),
                     e.step_rate};
  }
  l.count = c.count;
  return nullptr;
}

// --- Root signatures

namespace {

constexpr uint32_t MOST_COST = D3D12_MAX_ROOT_COST; // in units of 4 bytes, and each parameter has one at least
constexpr uint32_t MOST_RANGES = 1 << 16, MOST_SAMPLERS = 2048;

const char *check(const RootSignatureDesc &d) {
  if (d.count > MOST_COST || d.sampler_count > MOST_SAMPLERS) return "too many parameters";
  if ((d.count && !d.parameters) || (d.sampler_count && !d.samplers)) return "missing parameters";
  uint32_t cost = 0, ranges = 0;
  for (uint32_t i = 0; i < d.count; i++) {
    const RootParameter &p = d.parameters[i];
    if (p.visibility > D3D12_SHADER_VISIBILITY_MESH) return "a stage that does not exist";
    switch (p.type) {
    case RootParameter::TABLE:
      cost += 1;
      if (p.table.count > MOST_RANGES - ranges) return "too many ranges";
      if (p.table.count && !p.table.ranges) return "missing ranges";
      ranges += p.table.count;
      for (uint32_t k = 0; k < p.table.count; k++)
        if (p.table.ranges[k].type > D3D12_DESCRIPTOR_RANGE_TYPE_SAMPLER) return "a range of another kind";
      break;
    case RootParameter::CONSTANTS:
      if (p.constants.count > MOST_COST) return "too many constants";
      cost += p.constants.count;
      break;
    case RootParameter::CONSTANT_BUFFER:
    case RootParameter::SHADER_RESOURCE:
    case RootParameter::UNORDERED_ACCESS:
      cost += 2;
      break;
    default:
      return "a parameter of another kind";
    }
    if (cost > MOST_COST) return "too large";
  }
  return nullptr;
}

} // namespace

const char *make_root_signature(ID3D12Device *device, const CreateRootSignature &c, ID3D12RootSignature **out, HRESULT &result) {
  result = E_INVALIDARG;
  if (c.version != ROOT_SIGNATURE_1_2) return "another version";
  if (!c.desc) return "no description";
  if (const char *wrong = check(*c.desc)) return wrong;
  D3D12_VERSIONED_ROOT_SIGNATURE_DESC v;
  v.Version = D3D_ROOT_SIGNATURE_VERSION_1_2;
  v.Desc_1_2 = {c.desc->count, reinterpret_cast<const D3D12_ROOT_PARAMETER1 *>(c.desc->parameters), c.desc->sampler_count,
                reinterpret_cast<const D3D12_STATIC_SAMPLER_DESC1 *>(c.desc->samplers), D3D12_ROOT_SIGNATURE_FLAGS(c.desc->flags)};
  ID3DBlob *blob = nullptr, *error = nullptr;
  result = vkd3d_serialize_versioned_root_signature(&v, &blob, &error);
  if (error) error->Release();
  if (result >= 0) result = device->CreateRootSignature(0, blob->GetBufferPointer(), blob->GetBufferSize(), IID_ID3D12RootSignature, reinterpret_cast<void **>(out));
  if (blob) blob->Release();
  return nullptr;
}

// --- Pipelines

namespace {

// One after another in memory, each with its number and aligned as a pointer: a pipeline state stream.
template <D3D12_PIPELINE_STATE_SUBOBJECT_TYPE TYPE, class T> struct alignas(void *) Part {
  D3D12_PIPELINE_STATE_SUBOBJECT_TYPE type = TYPE;
  T value{};
};
#define PART(name, T) Part<D3D12_PIPELINE_STATE_SUBOBJECT_TYPE_##name, T>
struct Graphics {
  PART(ROOT_SIGNATURE, ID3D12RootSignature *) root;
  PART(VS, D3D12_SHADER_BYTECODE) vertex;
  PART(PS, D3D12_SHADER_BYTECODE) pixel;
  PART(DS, D3D12_SHADER_BYTECODE) domain;
  PART(HS, D3D12_SHADER_BYTECODE) hull;
  PART(GS, D3D12_SHADER_BYTECODE) geometry;
  PART(BLEND, D3D12_BLEND_DESC) blend;
  PART(SAMPLE_MASK, UINT) sample_mask;
  PART(RASTERIZER2, D3D12_RASTERIZER_DESC2) rasterizer;
  PART(DEPTH_STENCIL2, D3D12_DEPTH_STENCIL_DESC2) depth_stencil;
  PART(INPUT_LAYOUT, D3D12_INPUT_LAYOUT_DESC) layout;
  PART(IB_STRIP_CUT_VALUE, D3D12_INDEX_BUFFER_STRIP_CUT_VALUE) strip_cut;
  PART(PRIMITIVE_TOPOLOGY, D3D12_PRIMITIVE_TOPOLOGY_TYPE) topology;
  PART(RENDER_TARGET_FORMATS, D3D12_RT_FORMAT_ARRAY) targets;
  PART(DEPTH_STENCIL_FORMAT, DXGI_FORMAT) depth_format;
  PART(SAMPLE_DESC, DXGI_SAMPLE_DESC) samples;
  PART(VIEW_INSTANCING, D3D12_VIEW_INSTANCING_DESC) views;
};
struct Compute {
  PART(ROOT_SIGNATURE, ID3D12RootSignature *) root;
  PART(CS, D3D12_SHADER_BYTECODE) compute;
};
#undef PART

// Puts a shader into its place, if there is one.
const char *use(const Shader *s, Stage stage, D3D12_SHADER_BYTECODE &out, HRESULT &result) {
  if (!s) return nullptr;
  if (s->broken < 0) return result = s->broken, "one of its shaders is not good";
  if (s->stage != stage) return "a shader in the wrong place";
  out = {s->container.data(), s->container.size() * 4};
  return nullptr;
}

// Vulkan's drivers take the number as it is, so one that they do not have must not reach them.
bool has_samples(ID3D12Device *device, const CreatePipelineState &c) {
  // Without targets there are others, and vkd3d-proton would ignore what it does not have and draw something else.
  D3D12_FEATURE_DATA_D3D12_OPTIONS19 o = {};
  device->CheckFeatureSupport(D3D12_FEATURE_D3D12_OPTIONS19, &o, sizeof o);
  auto without_targets = [&](uint32_t count) { return count <= 1 || (count & o.SupportedSampleCountsWithNoOutputs) == count; };
  if (!without_targets(c.rasterizer->desc.ForcedSampleCount)) return false;
  if (!c.target_count && !c.depth_format) return without_targets(c.samples);
  if (c.samples <= 1) return true;
  if (c.samples > D3D12_MAX_MULTISAMPLE_SAMPLE_COUNT || c.samples & (c.samples - 1)) return false;
  auto has = [&](uint32_t format) {
    D3D12_FEATURE_DATA_MULTISAMPLE_QUALITY_LEVELS q = {DXGI_FORMAT(format), c.samples, D3D12_MULTISAMPLE_QUALITY_LEVELS_FLAG_NONE, 0};
    return device->CheckFeatureSupport(D3D12_FEATURE_MULTISAMPLE_QUALITY_LEVELS, &q, sizeof q) >= 0 && q.NumQualityLevels;
  };
  for (uint32_t i = 0; i < c.target_count; i++)
    if (c.target_formats[i] && !has(c.target_formats[i])) return false;
  return !c.depth_format || has(c.depth_format);
}

} // namespace

const char *make_pipeline(ID3D12Device2 *device, const CreatePipelineState &c, ID3D12PipelineState **out, HRESULT &result) {
  result = E_INVALIDARG;
  auto make = [&](auto &parts) {
    D3D12_PIPELINE_STATE_STREAM_DESC stream = {sizeof parts, &parts};
    result = device->CreatePipelineState(&stream, IID_ID3D12PipelineState, reinterpret_cast<void **>(out));
  };
  if (!c.root || !c.root->p) return "no root signature";
  if (c.compute) {
    Compute p;
    p.root.value = c.root->p;
    if (const char *wrong = use(c.compute, Stage::COMPUTE, p.compute.value, result)) return wrong;
    return make(p), nullptr;
  }
  if (c.mesh || c.amplification) return result = E_NOTIMPL, "mesh shaders";
  Graphics p;
  p.root.value = c.root->p;
  struct {
    const Shader *shader;
    Stage stage;
    D3D12_SHADER_BYTECODE &place;
  } shaders[] = {{c.vertex, Stage::VERTEX, p.vertex.value},
                 {c.pixel, Stage::PIXEL, p.pixel.value},
                 {c.domain, Stage::DOMAIN_, p.domain.value},
                 {c.hull, Stage::HULL, p.hull.value},
                 {c.geometry, Stage::GEOMETRY, p.geometry.value}};
  for (auto &s : shaders)
    if (const char *wrong = use(s.shader, s.stage, s.place, result)) return wrong;
  if (!c.vertex) return "no vertex shader";
  if (!c.blend || !c.rasterizer || !c.depth_stencil) return "a part is missing";
  if (c.target_count > D3D12_SIMULTANEOUS_RENDER_TARGET_COUNT) return "too many render targets";
  if (c.views.count > D3D12_MAX_VIEW_INSTANCE_COUNT || (c.views.count && !c.views.locations)) return "views that do not exist";
  if (!has_samples(device, c)) return "a number of samples that the device does not have";
  p.blend.value = c.blend->desc;
  p.sample_mask.value = c.sample_mask;
  p.rasterizer.value = c.rasterizer->desc;
  p.depth_stencil.value = c.depth_stencil->desc;
  if (c.layout) {
    if (c.layout->broken < 0) return result = c.layout->broken, "its layout of vertices is not good";
    p.layout.value = {c.layout->elements, c.layout->count};
  }
  p.strip_cut.value = D3D12_INDEX_BUFFER_STRIP_CUT_VALUE(c.strip_cut);
  p.topology.value = D3D12_PRIMITIVE_TOPOLOGY_TYPE(c.topology);
  p.targets.value.NumRenderTargets = c.target_count;
  for (uint32_t i = 0; i < c.target_count; i++) p.targets.value.RTFormats[i] = DXGI_FORMAT(c.target_formats[i]);
  p.depth_format.value = DXGI_FORMAT(c.depth_format);
  p.samples.value = {c.samples, c.sample_quality};
  p.views.value = {c.views.count, static_cast<const D3D12_VIEW_INSTANCE_LOCATION *>(c.views.locations),
                   D3D12_VIEW_INSTANCING_FLAGS(c.views.flags)};
  return make(p), nullptr;
}
