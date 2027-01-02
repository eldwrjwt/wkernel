// What the runtime asks before it has a device: which interface, what the GPU can do, and the tables.
#include <array>
#include <new>

#include "api.h"
#include "core.h"
#include "log.h"

using namespace ddi;

// The questions are answered by a device of vkd3d-proton's, which the first device of the program then is.
struct ddi::Adapter {
  ID3D12Device *api;
  Device *newest; // whose tables the runtime fills next
};

namespace {

template <D3D12_FEATURE KIND, class T> T ask(ID3D12Device *d) {
  T t = {};
  if (d->CheckFeatureSupport(KIND, &t, sizeof t) < 0) t = {};
  return t;
}
#define ASK(d, n) ask<D3D12_FEATURE_D3D12_OPTIONS##n, D3D12_FEATURE_DATA_D3D12_OPTIONS##n>(d)

// Level 12.0 wants tiled resources, which are not written yet.
uint32_t level(ID3D12Device *d) {
  constexpr D3D_FEATURE_LEVEL ALL[] = {D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_11_1};
  constexpr uint32_t LEVEL_11_0 = 10, LEVEL_11_1 = 11;
  D3D12_FEATURE_DATA_FEATURE_LEVELS f = {2, ALL, {}};
  d->CheckFeatureSupport(D3D12_FEATURE_FEATURE_LEVELS, &f, sizeof f);
  return f.MaxSupportedFeatureLevel >= D3D_FEATURE_LEVEL_11_1 ? LEVEL_11_1 : LEVEL_11_0;
}

// What is 0 here is not written yet, if the GPU has it or not.
Options options(ID3D12Device *d) {
  auto o = ASK(d, );
  auto o2 = ASK(d, 2);
  auto o3 = ASK(d, 3);
  Options r = {};
  r.binding_tier = o.ResourceBindingTier;
  r.conservative_tier = o.ConservativeRasterizationTier;
  r.layer_anywhere = o.VPAndRTArrayIndexFromAnyShaderFeedingRasterizerSupportedWithoutGSEmulation;
  r.logic_operations = o.OutputMergerLogicOp;
  r.heap_tier = o.ResourceHeapTier;
  r.depth_bounds = o2.DepthBoundsTestSupported;
  r.copy_queue_timestamps = o3.CopyQueueTimestampQueriesSupported;
  // Without these the runtime refuses the call, and the list with it.
  auto writes = o3.WriteBufferImmediateSupportFlags;
  r.write_immediate_queues = (writes & D3D12_COMMAND_LIST_SUPPORT_FLAG_DIRECT ? QUEUE_3D : 0) | (writes & D3D12_COMMAND_LIST_SUPPORT_FLAG_COMPUTE ? QUEUE_COMPUTE : 0) |
                             (writes & D3D12_COMMAND_LIST_SUPPORT_FLAG_COPY ? QUEUE_COPY : 0);
  r.barycentrics = o3.BarycentricsSupported;
  r.barriers = 1; // the only ones that are written. The runtime makes them of the older ones too
  return r;
}
uint32_t highest_model(ID3D12Device *d) {
  for (uint32_t model = D3D_SHADER_MODEL_6_8; model >= D3D_SHADER_MODEL_6_0; model--) {
    D3D12_FEATURE_DATA_SHADER_MODEL s = {D3D_SHADER_MODEL(model)};
    if (d->CheckFeatureSupport(D3D12_FEATURE_SHADER_MODEL, &s, sizeof s) >= 0) return s.HighestShaderModel; // else it does not know the number
  }
  return D3D_SHADER_MODEL_5_1;
}
ShaderCaps shaders(ID3D12Device *d) {
  auto o = ASK(d, );
  auto o1 = ASK(d, 1);
  auto o9 = ASK(d, 9);
  ShaderCaps r = {};
  r.min_precision = o.MinPrecisionSupport;
  r.doubles = o.DoublePrecisionFloatShaderOps;
  r.stencil_from_pixels = o.PSSpecifiedStencilRefSupported;
  r.load_more_formats = o.TypedUAVLoadAdditionalFormats;
  r.ordered_views = o.ROVsSupported;
  r.waves = o1.WaveOps, r.fewest_lanes = o1.WaveLaneCountMin, r.most_lanes = o1.WaveLaneCountMax, r.all_lanes = o1.TotalLaneCount;
  r.int64 = o1.Int64ShaderOps;
  r.native_16_bit = ASK(d, 4).Native16BitShaderOpsSupported;
  // Observed: with an older model the runtime takes a driver that has these for broken.
  if (highest_model(d) < D3D_SHADER_MODEL_6_6) return r;
  r.atomic64_typed = o9.AtomicInt64OnTypedResourceSupported;
  r.atomic64_shared = o9.AtomicInt64OnGroupSharedSupported;
  r.atomic64_heap = ASK(d, 11).AtomicInt64OnDescriptorHeapResourceSupported;
  return r;
}
MemoryCaps memory(ID3D12Device *d) {
  auto a = ask<D3D12_FEATURE_ARCHITECTURE, D3D12_FEATURE_DATA_ARCHITECTURE>(d);
  return {uint32_t(a.UMA), 1, uint32_t(a.CacheCoherentUMA), 0, 0};
}

// From the highest to 5.1, in the interface's numbers: 6.5 is 60055, and the last 5 says that it is finished.
Result models(ID3D12Device *d, ShaderModels *m) {
  uint32_t highest = highest_model(d);
  uint32_t n = 0, room = m->models ? *m->count : 0;
  auto add = [&](uint32_t model) {
    if (n < room) m->models[n] = (model & 0xf0) << 12 | (model & 15) << 4 | 5;
    n++;
  };
  for (uint32_t model = highest; model >= D3D_SHADER_MODEL_6_0; model--) add(model);
  add(D3D_SHADER_MODEL_5_1);
  return *m->count = room ? (n < room ? n : room) : n, OK;
}

// Observed: with this interface the runtime takes a driver for broken that has less than these, and
// vkd3d-proton has less: 2048 samplers in a heap, and no promise about the samples. So we have to say more than is
// true. A heap or pipeline that is too much then fails when it is made.
LargeHeaps large_heaps(ID3D12Device *d) {
  constexpr uint32_t ALL_COUNTS = 0x1f, SAMPLERS = 4000;
  auto o = ASK(d, 19);
  LargeHeaps h = {o.SupportedSampleCountsWithNoOutputs, o.MaxSamplerDescriptorHeapSize, o.MaxSamplerDescriptorHeapSizeWithStaticSamplers, o.MaxViewDescriptorHeapSize};
  if (h.samplers < SAMPLERS || (h.sample_counts_without_targets & ALL_COUNTS) != ALL_COUNTS)
    log("the runtime wants %u samplers in a heap and any number of samples without targets; there are %u and %x", SAMPLERS, h.samplers, h.sample_counts_without_targets);
  h.samplers = h.samplers < SAMPLERS ? SAMPLERS : h.samplers;
  h.sample_counts_without_targets |= ALL_COUNTS;
  return h;
}

template <class T> Result give(const GetCaps *c, const T &t) {
  if (!c->data || c->size != sizeof t) return log("question %u to the adapter: %u bytes, not %u", c->type, c->size, unsigned(sizeof t)), INVALID;
  return memcpy(c->data, &t, sizeof t), OK;
}

Result get_caps(Adapter *a, const GetCaps *c) {
  ID3D12Device *d = a->api;
  constexpr uint32_t NONE = 0;
  switch (c->type) {
  case PIPELINE: return give(c, level(d));
  case OPTIONS: return give(c, options(d));
  case SHADER: return give(c, shaders(d));
  case MEMORY: return give(c, memory(d));
  case SHADER_MODELS: return c->data && c->size == sizeof(ShaderModels) ? models(d, static_cast<ShaderModels *>(c->data)) : INVALID;
  case ADDRESS_BITS:
    return give(c, ask<D3D12_FEATURE_GPU_VIRTUAL_ADDRESS_SUPPORT, D3D12_FEATURE_DATA_GPU_VIRTUAL_ADDRESS_SUPPORT>(d).MaxGPUVirtualAddressBitsPerResource);
  case ARCHITECTURE: return give(c, ask<D3D12_FEATURE_ARCHITECTURE, D3D12_FEATURE_DATA_ARCHITECTURE>(d).TileBasedRenderer);
  case RELAXED_CASTING: return give(c, ASK(d, 12).RelaxedFormatCastingSupported);
  case LOOSE_ALIGNMENT: {
    auto o = ASK(d, 13);
    return give(c, std::array<BOOL, 4>{o.UnrestrictedBufferTextureCopyPitchSupported, o.UnrestrictedVertexElementAlignmentSupported,
                                       o.InvertedViewportHeightFlipsYSupported, o.InvertedViewportDepthFlipsZSupported});
  }
  case TEXTURE_OPERATIONS: {
    auto o = ASK(d, 14);
    return give(c, std::array<BOOL, 2>{o.AdvancedTextureOpsSupported, o.WriteableMSAATexturesSupported});
  }
  case EXECUTE_INDIRECT: return give(c, D3D12_EXECUTE_INDIRECT_TIER_1_0);
  case MODEL_6_8: {
    auto o = ASK(d, 21);
    uint32_t both = o.SampleCmpGradientAndBiasSupported && o.ExtendedCommandInfoSupported; // which is which we have not seen
    const uint32_t answer[] = {both, both};
    return give(c, answer);
  }
  case LARGE_HEAPS: return give(c, large_heaps(d));
  case ROW_LAYOUTS: {
    static constexpr RowLayouts ANSWER = {{0xffff, D3D12_TEXTURE_DATA_PLACEMENT_ALIGNMENT, D3D12_TEXTURE_DATA_PITCH_ALIGNMENT, D3D12_TEXTURE_DATA_PITCH_ALIGNMENT}, {0xffff, 0, 0, 0}, 1};
    auto *i = static_cast<const uint32_t *>(c->info);
    return i && i[0] == ROWS && !i[1] ? give(c, ANSWER) : UNKNOWN; // as WARP does
  }
  case TEXTURE_LAYOUTS: return give(c, std::array<uint32_t, 5>{});
  case WORK_GRAPHS:
  case PAGE_TABLES:
  case QUEUE_PRIORITY:
  case HARDWARE_SCHEDULING:
  case BATCHED_MARKERS:
  case OPTIONS_0109: return give(c, NONE);
  }
  log("the runtime asks %u, which we do not know", c->type);
  return UNKNOWN;
}

Result supported_versions(Adapter *, uint32_t *count, uint64_t *versions) {
  if (versions && *count) *versions = INTERFACE_12;
  return *count = 1, OK;
}
Result optional_tables(Adapter *, uint32_t *count, void *) { return *count = 0, OK; }

template <class T> Result give_table(const T &t, void *table, size_t size) {
  if (size != sizeof t) return refuse("table", "another size", INVALID);
  return memcpy(table, &t, sizeof t), OK;
}
// The runtime fills the tables of a device after it has made it.
Result fill_table(Adapter *a, uint32_t type, void *table, size_t size, uint32_t number, void *runtime_table) {
  switch (type) {
  case DEVICE_TABLE: return give_table(device_table, table, size);
  case COMMAND_LIST_TABLE: // there are two, for drivers that want another table for some lists
    if (!number && a->newest) set_list_table(a->newest, runtime_table);
    return give_table(command_list_table, table, size);
  case COMMAND_QUEUE_TABLE: return give_table(command_queue_table, table, size);
  case TABLE_27: return give_table(table_27, table, size);
  }
  log("the runtime asks for table %u, which we do not have", type);
  return NOT_IMPLEMENTED;
}

size_t size_of_device(Adapter *, const DeviceSize *) { return device_size(); }
Result create(Adapter *a, const CreateDevice *c) {
  if ((uint64_t(c->interface_) << 32 | c->version) != INTERFACE_12) return refuse("device", "another interface", INVALID);
  // One that was lost stays so, and a program makes another then.
  if (a->api->GetDeviceRemovedReason() < 0) {
    ID3D12Device *fresh;
    if (Result r = say("device of vkd3d-proton", host.create(&fresh)); r < 0) return r;
    a->api->Release(), a->api = fresh;
  }
  Result r = create_device(a->api, *c);
  a->newest = r < 0 ? nullptr : c->device;
  if (r >= 0) log("device: made by wkgpu12 with vkd3d-proton");
  return r;
}
Result close(Adapter *a) { return a->api->Release(), delete a, OK; }

constexpr AdapterTable TABLE = {size_of_device, create, close, supported_versions, get_caps, optional_tables, fill_table, destroy_device};

} // namespace

// This fails where Vulkan cannot do what Direct3D 12 needs. The program then sees no adapter with it.
Result open_adapter(OpenAdapter *o) {
  auto *a = new (std::nothrow) Adapter();
  if (!a) return OUT_OF_MEMORY;
  if (Result r = say("device of vkd3d-proton", host.create(&a->api)); r < 0) return delete a, r;
  return o->adapter = a, *o->table = TABLE, OK;
}
