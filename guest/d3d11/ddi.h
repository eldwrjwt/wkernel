// What a Direct3D 11 driver and Windows's d3d11.dll know of each other. Declarations of our own,
// written from the public documentation on learn.microsoft.com (d3d10umddi.h); only what is used.
// The documentation has most names without their numbers. Those marked "observed" were seen at run
// time, where d3d11.dll talks to WARP. There is no Windows header here: the core also runs on Linux.
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace ddi {

using Result = int32_t; // HRESULT
constexpr Result OK = 0, NOT_IMPLEMENTED = int32_t(0x80004001), INVALID = int32_t(0x80070057);

// Interface, build and revision in one number, as GetSupportedVersions has them. Observed: with this
// one the table of the device is the documented D3DWDDM2_2DDI_DEVICEFUNCS, 174 entries without the
// two reserved ones, pfnResetPrimitiveID and pfnSetVertexPipelineOutput; and it is the first with the
// types of registers in the signatures of shaders. Others that d3d11.dll takes: 000B0010'0001 (164
// entries, WDDM 1.3), 0020'0009 (168, 2.0), 0022'0002 (170, 2.1), 0027'0004 (176, 2.6).
constexpr uint64_t WDDM_2_2 = 0x000B0023'0005'0000;

// D3D10_2DDICAPS_TYPE. Observed, with the sizes of their structures.
enum Caps : uint32_t {
  THREADING = 128,      // 4 bytes: D3D11DDICAPS_*
  SHADER = 129,         // 4: D3D11DDICAPS_SHADER_*
  PIPELINE = 130,       // 4: one bit for each D3D11DDI_3DPIPELINELEVEL
  OPTIONS = 131,        // 2 BOOLs: logic operations when blending, debug binaries
  ARCHITECTURE = 132,   // BOOL: draws in tiles
  MIN_PRECISION = 134,  // 2 UINTs: fewer bits in pixel shaders, in the others
  TILED_RESOURCES = 136, // 4: how far they are supported
  // What these mean is observed: one answer changed, and what CheckFeatureSupport says then. Of 151 and 155
  // nothing was seen. All may be 0, for no, but ADDRESS_BITS.
  MARKERS = 137,       // 4: 2 for yes
  MEMORY = 145,        // 2 UINTs: shared with the processor, not known
  LAYER_ANYWHERE = 152, // BOOL: every stage before the pixels chooses slice and viewport
  ADDRESS_BITS = 153,  // 4: of the largest resource
  LAST = 156           // 4 UINTs, the third for the standard swizzle
};
constexpr uint32_t FREE_THREADED = 1;     // D3D11DDICAPS_FREETHREADED
// For SHADER. The second is what level 11.0 must have; the last three are observed.
constexpr uint32_t DOUBLES = 1, COMPUTE_AND_RAW = 2, STENCIL_FROM_PIXELS = 0x10, LOAD_MORE_FORMATS = 0x20, ORDERED_VIEWS = 0x40;
enum Level : uint32_t { LEVEL_10_0, LEVEL_10_1, LEVEL_11_0, LEVEL_11_1 };

struct GetCaps {
  Caps type;
  const void *info;
  void *data;
  uint32_t size;
};
struct CalcPrivateDeviceSize {
  uint32_t version, build, flags;
};
// Flags of a device: that, and its Level. The first is D3D11_CREATE_DEVICE_PREVENT_INTERNAL_THREADING_OPTIMIZATIONS.
constexpr uint32_t NO_EXTRA_THREADS = 1, LEVEL_SHIFT = 1, LEVEL_MASK = 7;
struct Device;
// What the runtime does with the kernel for a driver: D3DDDI_DEVICECALLBACKS. Each function has the
// runtime's device and one structure.
struct NewAllocation { // D3DDDI_ALLOCATIONINFO2
  uint32_t allocation; // out
  const void *memory;
  void *data; // for the driver of the kernel
  uint32_t size, screen, flags;
  uint64_t gpu_address, reserved[8];
};
struct Allocate {
  void *data;
  uint32_t size;
  void *resource; // the runtime's
  uint32_t kernel_resource, count;
  NewAllocation *allocations;
};
struct Deallocate {
  void *resource; // the runtime's: with all its allocations
  uint32_t count;
  const uint32_t *allocations;
};
struct Lock2 {
  uint32_t allocation, flags;
  void *data;
};
struct Unlock2 {
  uint32_t allocation;
};
struct CreateContextVirtual {
  uint32_t node, affinity, flags;
  void *data;
  uint32_t data_size;
  void *context; // out
};
struct DestroyContext {
  void *context;
};
constexpr uint32_t MONITORED_FENCE = 5; // D3DDDI_SYNCHRONIZATIONOBJECT_TYPE, observed
struct CreateFence { // D3DDDICB_CREATESYNCHRONIZATIONOBJECT2 for a fence of that kind
  uint32_t type, flags;
  uint64_t initial;
  const volatile uint64_t *value; // out: where the processor sees it
  uint64_t gpu_address;
  uint32_t affinity, padding;
  uint64_t reserved[4];
  uint32_t shared, end_of_info;
  uint32_t fence; // out
};
struct DestroyFence {
  uint32_t fence;
};
struct WaitFromCpu {
  uint32_t count;
  const uint32_t *fences;
  const uint64_t *values;
  void *event; // null: the call waits
  uint32_t flags;
};
struct SignalFromCpu {
  uint32_t count;
  const uint32_t *fences;
  const uint64_t *values;
  uint32_t flags;
};
struct ContextFences { // both waiting and signalling, in the order of a context's work
  void *context;
  uint32_t count;
  const uint32_t *fences;
  const uint64_t *values;
  uint64_t reserved[7];
};
struct SyncToken {
  void *token; // the runtime's
  uint32_t count;
  void *const *contexts;
};
// Work of the memory manager's, with a fence of its own.
struct CreatePagingQueue {
  uint32_t priority;
  uint32_t queue, fence; // out
  const volatile uint64_t *value;
  uint32_t adapter;
};
struct DestroyPagingQueue {
  uint32_t queue;
};
struct MakeResident { // PENDING: it is when the queue's fence has `value`
  uint32_t queue, count;
  const uint32_t *allocations, *priorities;
  uint32_t flags;
  uint64_t value, too_much; // out
};
constexpr Result PENDING = Result(0x8000000A);
struct KernelCallbacks {
  template <class T> using Call = Result (*)(void *runtime, T *);
  Call<Allocate> allocate;
  Call<Deallocate> deallocate;
  void *unused2[13];
  Call<DestroyContext> destroy_context;
  void *unused16;
  Call<DestroyFence> destroy_fence;
  void *unused18[6];
  Call<CreateFence> create_fence;
  void *unused25[4];
  Call<MakeResident> make_resident;
  void *unused30;
  Call<WaitFromCpu> wait_from_cpu;
  Call<SignalFromCpu> signal_from_cpu;
  Call<ContextFences> wait_from_gpu, signal_from_gpu;
  Call<CreatePagingQueue> create_paging_queue;
  Call<DestroyPagingQueue> destroy_paging_queue;
  Call<Lock2> lock2;
  Call<Unlock2> unlock2;
  void *unused39[5];
  Call<CreateContextVirtual> create_context_virtual;
  void *unused45[8];
  Call<SyncToken> acquire_resource, release_resource;
};
static_assert(offsetof(KernelCallbacks, destroy_fence) == 17 * 8 && offsetof(KernelCallbacks, create_fence) == 24 * 8);
static_assert(offsetof(KernelCallbacks, make_resident) == 29 * 8 && offsetof(MakeResident, value) == 32);
static_assert(offsetof(KernelCallbacks, wait_from_cpu) == 31 * 8 && offsetof(KernelCallbacks, lock2) == 37 * 8);
static_assert(offsetof(KernelCallbacks, create_context_virtual) == 44 * 8);
static_assert(offsetof(KernelCallbacks, release_resource) == 54 * 8);
static_assert(sizeof(NewAllocation) == 0x70 && offsetof(Allocate, allocations) == 32);
static_assert(offsetof(CreateFence, fence) == 80 && offsetof(CreateContextVirtual, context) == 32);

struct CoreCallbacks {
  void (*set_error)(void *core_layer, Result); // for functions that return nothing
};
struct PresentByKernel { // DXGIDDICB_PRESENT
  uint32_t from, to; // allocations
  void *dxgi, *context;
  uint32_t others;
  void *other_contexts[64];
  uint32_t *other_from, *other_to;
  uint32_t size;
  void *data;
  uint8_t for_composition;
  int32_t new_interval[2];
};
struct DxgiCallbacks {
  Result (*present)(void *runtime, PresentByKernel *);
};
struct CreateDevice {
  void *runtime;
  uint32_t version, build;
  const KernelCallbacks *kernel;
  struct DeviceTable *table;
  Device *device; // memory of the size we asked for
  const DxgiCallbacks *dxgi_callbacks;
  struct DxgiTable *dxgi_table;
  void *core_layer;
  const CoreCallbacks *core_callbacks;
  uint32_t flags;
  void *sub_objects;
};
// DXGI1_3_DDI_BASE_FUNCTIONS, observed to be the one that belongs to WDDM_2_2. Each function has one
// argument, a structure that begins with the device.
struct Resource;
struct OfferResources {
  Device *device;
  Resource *const *resources;
  uint32_t count, priority;
};
struct ReclaimResources {
  Device *device;
  Resource *const *resources;
  int32_t *discarded; // one for each, or null
  uint32_t count;
};
struct RotateResources { // each has then what the next one had, and the last what the first had
  Device *device;
  Resource *const *resources;
  uint32_t count;
};
struct PresentedSurface {
  Resource *resource;
  uint32_t index;
};
struct PresentResource {
  Device *device;
  const PresentedSurface *from;
  uint32_t count;
  Resource *to; // null: the kernel knows where to
  uint32_t to_index;
  void *dxgi;
  uint32_t flags, interval;
};
constexpr uint32_t PRESENT_BLT = 1;
struct ResolveResource {
  Device *device;
  Resource *resource;
};
struct DxgiTable {
  using Missing = Result(Device *const *);
  Missing *present, *get_gamma_caps, *set_display_mode, *set_resource_priority, *query_resource_residency;
  Result (*rotate_resource_identities)(RotateResources *);
  Missing *blt;
  Result (*resolve_shared_resource)(ResolveResource *);
  Missing *blt1;
  Result (*offer_resources)(OfferResources *);
  Result (*reclaim_resources)(ReclaimResources *);
  Missing *get_multiplane_overlay_caps, *get_multiplane_overlay_group_caps, *reserved1, *present_multiplane_overlay,
      *reserved2;
  Result (*present1)(PresentResource *);
  Missing *check_present_duration_support;
};
constexpr unsigned DXGI_ENTRIES = 18;
static_assert(sizeof(DxgiTable) == DXGI_ENTRIES * sizeof(void *));
struct Adapter;
struct AdapterTable {
  size_t (*calc_private_device_size)(Adapter *, const CalcPrivateDeviceSize *);
  Result (*create_device)(Adapter *, CreateDevice *);
  Result (*close_adapter)(Adapter *);
  Result (*get_supported_versions)(Adapter *, uint32_t *count, uint64_t *versions);
  Result (*get_caps)(Adapter *, const GetCaps *);
};
struct OpenAdapter {
  void *runtime;
  Adapter *adapter;
  uint32_t version, build;
  const void *callbacks;
  AdapterTable *table;
};

static_assert(sizeof(void *) == 8 && offsetof(OpenAdapter, table) == 32);
static_assert(offsetof(GetCaps, data) == 16 && sizeof(GetCaps) == 32);
static_assert(offsetof(CreateDevice, table) == 24 && offsetof(CreateDevice, device) == 32);
static_assert(offsetof(CreateDevice, core_callbacks) == 64 && sizeof(CreateDevice) == 88);


// The device. Handles are pointers to memory that the runtime has allocated, of the size we asked for;
// what is in it is the core's affair. The runtime's own handles are not needed.
struct Resource;
struct RenderTargetView;
struct DepthStencilView;
struct ShaderResourceView;
struct UnorderedAccessView;
struct ElementLayout;
struct BlendState;
struct DepthStencilState;
struct RasterizerState;
struct Sampler;
struct Shader;
struct Query;
template <class T> using Destroy = void(Device *, T *);
template <class Desc, class T> using Create = void(Device *, const Desc *, T *, void *runtime);
using PrivateSize = size_t(Device *, const void *desc);

// D3D10DDIRESOURCE_TYPE, observed.
enum Dimension : uint32_t { BUFFER = 1, TEXTURE1D, TEXTURE2D, TEXTURE3D, TEXTURECUBE, RAW_BUFFER };
// Binding and mapping of a resource, observed. Other bits for binding are those of Direct3D 11.
constexpr uint32_t BIND_PRESENT = 0x80, BIND_UNORDERED_ACCESS = 0x100, MAP_WRITE = 1, MAP_READ = 2;
// Observed: what a resource is for besides, with the numbers of D3D11_RESOURCE_MISC_FLAG. A cube has
// a dimension of its own instead. Of swap chains only: what was presented may be lost; rows of pixels
// that two adapters can read. Of what is shared it does not say whether it has a mutex or handles of NT.
constexpr uint32_t MISC_GENERATE_MIPS = 1, MISC_SHARED = 2, MISC_DISCARD_ON_PRESENT = 8, MISC_INDIRECT = 0x10,
                   MISC_RAW = 0x20, MISC_STRUCTURED = 0x40, MISC_TWO_ADAPTERS = 0x2000;

struct MipInfo {
  uint32_t width, height, depth, physical_width, physical_height, physical_depth;
};
struct CreateResource {
  const MipInfo *mips;
  const void *data; // as D3D11_SUBRESOURCE_DATA
  Dimension dimension;
  uint32_t usage, bind, map, misc, format, samples, quality, mip_levels, array_size;
  void *primary; // not null: to be shown on a screen
  uint32_t stride, decoder_buffer, layout;
};
struct OpenedAllocation {
  uint32_t allocation;
  const void *data; // what the driver of the kernel said of it
  uint32_t size;
};
struct OpenResource {
  uint32_t count;
  const OpenedAllocation *allocations;
  uint32_t kernel_resource;
  const void *data;
  uint32_t size;
};
struct CreateRenderTargetView {
  Resource *resource;
  uint32_t format;
  Dimension dimension;
  union {
    struct { uint32_t mip, first, count; } texture; // slices of an array or of a volume
    struct { uint32_t first, count; } buffer;       // elements
  };
};
struct CreateDepthStencilView {
  Resource *resource;
  uint32_t format;
  Dimension dimension;
  uint32_t flags, mip, first, count; // flags: as D3D11_DSV_FLAG, observed
};
struct CreateShaderResourceView {
  Resource *resource;
  uint32_t format;
  Dimension dimension;
  union {
    struct { uint32_t first, count, flags; } buffer; // flags: of a RAW_BUFFER only
    struct { uint32_t mip, first, mips, count; } texture; // 1D and 2D
    struct { uint32_t mip, mips; } volume;
    struct { uint32_t mip, mips, first, count; } cube; // first is a face, count is of cubes
  };
};
struct CreateUnorderedAccessView {
  Resource *resource;
  uint32_t format;
  Dimension dimension;
  union {
    struct { uint32_t first, count, flags; } buffer; // flags: as D3D11_BUFFER_UAV_FLAG
    struct { uint32_t mip, first, count; } texture;  // slices of an array or of a volume
  };
};
struct StencilOp {
  uint32_t fail, depth_fail, pass, function;
};
// Of the descriptions of states only this one is not as in Direct3D 11. The others, observed:
// D3D11_BLEND_DESC1, D3D11_RASTERIZER_DESC1, D3D11_SAMPLER_DESC.
struct DepthStencilDesc {
  uint32_t depth, depth_write, depth_function, stencil, front_enabled, back_enabled;
  uint8_t read_mask, write_mask;
  StencilOp front, back;
};
struct Rect {
  int32_t left, top, right, bottom;
};
struct Box {
  int32_t left, top, front, right, bottom, back;
};
struct InputElement {
  uint32_t slot, offset, format, per_instance, step_rate, input_register;
};
struct CreateElementLayout {
  const InputElement *elements;
  uint32_t count;
};
// Registers, as the tokens of a shader number system values and types.
struct SignatureEntry {
  uint32_t system_value, register_id;
  uint8_t mask;
  uint32_t type, min_precision;
};
struct Signatures {
  const SignatureEntry *input;
  uint32_t input_count;
  const SignatureEntry *output;
  uint32_t output_count;
};
struct TessellationSignatures {
  Signatures stage;
  const SignatureEntry *patch;
  uint32_t patch_count;
};
// What a vertex leaves in a buffer, piece by piece. Observed: NO_REGISTER for a gap.
struct StreamEntry {
  uint32_t stream, slot, register_id;
  uint8_t mask;
};
constexpr uint32_t NO_REGISTER = ~0u;
// Its signature has inputs only (observed): without a geometry shader, what the stage before gives.
struct StreamOutput {
  const uint32_t *tokens; // null without a geometry shader
  const StreamEntry *entries;
  uint32_t count;
  const uint32_t *strides;
  uint32_t stride_count, rasterized;
};
// D3D10DDI_QUERY. The documentation has the order only. What they answer is as in Direct3D 11.
enum QueryKind : uint32_t { EVENT, OCCLUSION, TIMESTAMP, TIMESTAMP_DISJOINT, PIPELINE_10, OCCLUSION_PREDICATE, STREAM_STATISTICS,
                            STREAM_OVERFLOW, PIPELINE_11, STREAM_STATISTICS_0, STREAM_OVERFLOW_0 = STREAM_STATISTICS_0 + 4, QUERY_KINDS = STREAM_OVERFLOW_0 + 4 };
struct CreateQuery {
  QueryKind kind;
  uint32_t flags; // as D3D11_QUERY_MISC_FLAG
};
constexpr Result STILL_DRAWING = Result(0x887B0001); // DXGI_DDI_ERR_WASSTILLDRAWING, observed
struct Mapped {
  void *data;
  uint32_t row_pitch, depth_pitch;
};
struct Viewport {
  float x, y, width, height, min_depth, max_depth;
};
static_assert(offsetof(CreateResource, primary) == 56 && offsetof(CreateResource, layout) == 72);
static_assert(offsetof(CreateDepthStencilView, mip) == 20 && offsetof(CreateShaderResourceView, cube) == 16);
static_assert(offsetof(DepthStencilDesc, front) == 28 && sizeof(DepthStencilDesc) == 60);
static_assert(offsetof(StreamEntry, mask) == 12 && offsetof(StreamOutput, rasterized) == 36 && offsetof(TessellationSignatures, patch) == 32);
static_assert(offsetof(CreateRenderTargetView, texture) == 16 && sizeof(SignatureEntry) == 20);

using PrivateShaderSize = size_t(Device *, const uint32_t *tokens, const Signatures *);
using CreateShader = void(Device *, const uint32_t *tokens, Shader *, void *runtime, const Signatures *);
using PrivateTessellationSize = size_t(Device *, const uint32_t *tokens, const TessellationSignatures *);
using CreateTessellationShader = void(Device *, const uint32_t *tokens, Shader *, void *runtime, const TessellationSignatures *);
using PrivateStreamSize = size_t(Device *, const StreamOutput *, const Signatures *);
using CreateStreamShader = void(Device *, const StreamOutput *, Shader *, void *runtime, const Signatures *);
using CreateComputeShader = void(Device *, const uint32_t *tokens, Shader *, void *runtime);
using DestroyDevice = void(Device *);
using Draw = void(Device *, uint32_t count, uint32_t first);
using DrawIndexed = void(Device *, uint32_t count, uint32_t first, int32_t base);
using DrawInstanced = void(Device *, uint32_t count, uint32_t instances, uint32_t first, uint32_t first_instance);
using DrawIndexedInstanced = void(Device *, uint32_t count, uint32_t instances, uint32_t first, int32_t base,
                                  uint32_t first_instance);
using DrawAuto = void(Device *);
using Indirect = void(Device *, Resource *arguments, uint32_t offset); // drawing or dispatching
using Dispatch = void(Device *, uint32_t x, uint32_t y, uint32_t z);
// `kind` is a D3D11_MAP. What the runtime has different functions for is the same to us.
using Map = void(Device *, Resource *, uint32_t index, uint32_t kind, uint32_t flags, Mapped *);
using Unmap = void(Device *, Resource *, uint32_t index);
using SetConstantBuffers = void(Device *, uint32_t start, uint32_t count, Resource *const *,
                                const uint32_t *first, const uint32_t *constants);
using SetShader = void(Device *, Shader *);
using SetShaderResources = void(Device *, uint32_t start, uint32_t count, ShaderResourceView *const *);
using SetSamplers = void(Device *, uint32_t start, uint32_t count, Sampler *const *);
using SetInputLayout = void(Device *, ElementLayout *);
using SetVertexBuffers = void(Device *, uint32_t start, uint32_t count, Resource *const *,
                              const uint32_t *strides, const uint32_t *offsets);
using SetIndexBuffer = void(Device *, Resource *, uint32_t format, uint32_t offset);
using SetTopology = void(Device *, uint32_t); // a D3D11_PRIMITIVE_TOPOLOGY
using SetRenderTargets = void(Device *, RenderTargetView *const *, uint32_t count, uint32_t cleared,
                              DepthStencilView *, UnorderedAccessView *const *, const uint32_t *counters,
                              uint32_t first_uav, uint32_t uav_count, uint32_t range_start, uint32_t range_size);
using SetBlendState = void(Device *, BlendState *, const float *factor, uint32_t samples);
using SetDepthStencilState = void(Device *, DepthStencilState *, uint32_t reference);
using SetRasterizerState = void(Device *, RasterizerState *);
using SetScissorRects = void(Device *, uint32_t count, uint32_t cleared, const Rect *);
using SetViewports = void(Device *, uint32_t count, uint32_t cleared, const Viewport *);
using ClearRenderTargetView = void(Device *, RenderTargetView *, const float *color);
// `what` is of D3D11_CLEAR_FLAG, observed: the documentation has these two the other way round in its text.
using ClearDepthStencilView = void(Device *, DepthStencilView *, uint32_t what, float depth, uint8_t stencil);
using ResourceCopy = void(Device *, Resource *to, Resource *from);
// `flags` are of D3D11_COPY_FLAGS.
using ResourceCopyRegion = void(Device *, Resource *to, uint32_t to_index, uint32_t x, uint32_t y, uint32_t z,
                                Resource *from, uint32_t from_index, const Box *, uint32_t flags);
using UpdateSubresource = void(Device *, Resource *, uint32_t index, const Box *, const void *data,
                               uint32_t row_pitch, uint32_t depth_pitch, uint32_t flags);
using ResolveSubresource = void(Device *, Resource *to, uint32_t to_index, Resource *from, uint32_t from_index,
                                uint32_t format);
using GenMips = void(Device *, ShaderResourceView *);
using ResourceHazard = void(Device *, Resource *);
using ViewHazard = void(Device *, ShaderResourceView *, Resource *);
using SetStreamTargets = void(Device *, uint32_t count, uint32_t cleared, Resource *const *, const uint32_t *offsets);
using SetUnorderedAccessViews = void(Device *, uint32_t start, uint32_t count, UnorderedAccessView *const *,
                                     const uint32_t *counters);
template <class T> using ClearUnorderedAccessView = void(Device *, UnorderedAccessView *, const T *value);
using CopyStructureCount = void(Device *, Resource *to, uint32_t offset, UnorderedAccessView *from);
// `kind` says which of the views it is. No rectangles: all of it.
using ClearView = void(Device *, uint32_t kind, void *view, const float *color, const Rect *, uint32_t count);
using SetMinLod = void(Device *, Resource *, float);
using QueryStep = void(Device *, Query *);
using QueryGetData = void(Device *, Query *, void *data, uint32_t size, uint32_t flags); // flags: as D3D11_ASYNC_GETDATA_FLAG
using IsStagingBusy = int32_t(Device *, Resource *);
using SetPredication = void(Device *, Query *, int32_t value);
using Flush = int32_t(Device *, uint32_t flags);
// As Direct3D 11 answers programs, but for the numbers; observed by offering each bit to the runtime.
// The rest of what a program is told, the runtime adds itself.
using CheckFormatSupport = void(Device *, uint32_t format, uint32_t *support);
constexpr uint32_t FORMAT_SAMPLE = 1, FORMAT_TARGET = 2, FORMAT_BLEND = 4, FORMAT_MULTISAMPLED_TARGET = 8,
                   FORMAT_MULTISAMPLED_LOAD = 0x10, FORMAT_VERTICES = 0x100, FORMAT_UNORDERED_ACCESS = 0x200,
                   FORMAT_BUFFER = 0x400, FORMAT_GATHER = 0x4000, FORMAT_TYPED_LOAD = 0x20000; // the last is observed
using CheckMultisample = void(Device *, uint32_t format, uint32_t samples, uint32_t flags, uint32_t *levels);
struct CounterInfo {
  uint32_t last, at_once;
  uint8_t units;
};
using CheckCounterInfo = void(Device *, CounterInfo *);
// Between other users of what is shared and us: our work after the first waits until they are done,
// theirs after the second until we are. The resource may be null.
using Synchronize = Result(Device *, Resource *, void *token, void *unused);
using RelocateFuncs = void(Device *, struct DeviceTable *);
// What a resource or view has in those rectangles, or all of it, is not needed any more.
using Discard = void(Device *, uint32_t kind, void *object, const void *rects, uint32_t count);
using Missing = size_t(Device *); // not written yet

// D3DWDDM2_2DDI_DEVICEFUNCS
struct DeviceTable {
  UpdateSubresource *default_constant_buffer_update_subresource_up;
  SetConstantBuffers *vs_set_constant_buffers;
  SetShaderResources *ps_set_shader_resources;
  SetShader *ps_set_shader;
  SetSamplers *ps_set_samplers;
  SetShader *vs_set_shader;
  DrawIndexed *draw_indexed;
  Draw *draw;
  Map *dynamic_ia_buffer_map_no_overwrite;
  Unmap *dynamic_ia_buffer_unmap;
  Map *dynamic_constant_buffer_map_discard;
  Map *dynamic_ia_buffer_map_discard;
  Unmap *dynamic_constant_buffer_unmap;
  SetConstantBuffers *ps_set_constant_buffers;
  SetInputLayout *ia_set_input_layout;
  SetVertexBuffers *ia_set_vertex_buffers;
  SetIndexBuffer *ia_set_index_buffer;
  DrawIndexedInstanced *draw_indexed_instanced;
  DrawInstanced *draw_instanced;
  Map *dynamic_resource_map_discard;
  Unmap *dynamic_resource_unmap;
  SetConstantBuffers *gs_set_constant_buffers;
  SetShader *gs_set_shader;
  SetTopology *ia_set_topology;
  Map *staging_resource_map;
  Unmap *staging_resource_unmap;
  SetShaderResources *vs_set_shader_resources;
  SetSamplers *vs_set_samplers;
  SetShaderResources *gs_set_shader_resources;
  SetSamplers *gs_set_samplers;
  SetRenderTargets *set_render_targets;
  ViewHazard *shader_resource_view_read_after_write_hazard;
  ResourceHazard *resource_read_after_write_hazard;
  SetBlendState *set_blend_state;
  SetDepthStencilState *set_depth_stencil_state;
  SetRasterizerState *set_rasterizer_state;
  QueryStep *query_end, *query_begin;
  ResourceCopyRegion *resource_copy_region;
  UpdateSubresource *resource_update_subresource_up;
  SetStreamTargets *so_set_targets;
  DrawAuto *draw_auto;
  SetViewports *set_viewports;
  SetScissorRects *set_scissor_rects;
  ClearRenderTargetView *clear_render_target_view;
  ClearDepthStencilView *clear_depth_stencil_view;
  SetPredication *set_predication;
  QueryGetData *query_get_data;
  Flush *flush;
  GenMips *gen_mips;
  ResourceCopy *resource_copy;
  ResolveSubresource *resource_resolve_subresource;
  Map *resource_map;
  Unmap *resource_unmap;
  IsStagingBusy *resource_is_staging_busy;
  RelocateFuncs *relocate_device_funcs;
  PrivateSize *calc_private_resource_size;
  PrivateSize *calc_private_opened_resource_size;
  Create<CreateResource, Resource> *create_resource;
  Create<OpenResource, Resource> *open_resource;
  Destroy<Resource> *destroy_resource;
  PrivateSize *calc_private_shader_resource_view_size;
  Create<CreateShaderResourceView, ShaderResourceView> *create_shader_resource_view;
  Destroy<ShaderResourceView> *destroy_shader_resource_view;
  PrivateSize *calc_private_render_target_view_size;
  Create<CreateRenderTargetView, RenderTargetView> *create_render_target_view;
  Destroy<RenderTargetView> *destroy_render_target_view;
  PrivateSize *calc_private_depth_stencil_view_size;
  Create<CreateDepthStencilView, DepthStencilView> *create_depth_stencil_view;
  Destroy<DepthStencilView> *destroy_depth_stencil_view;
  PrivateSize *calc_private_element_layout_size;
  Create<CreateElementLayout, ElementLayout> *create_element_layout;
  Destroy<ElementLayout> *destroy_element_layout;
  PrivateSize *calc_private_blend_state_size;
  Create<void, BlendState> *create_blend_state;
  Destroy<BlendState> *destroy_blend_state;
  PrivateSize *calc_private_depth_stencil_state_size;
  Create<DepthStencilDesc, DepthStencilState> *create_depth_stencil_state;
  Destroy<DepthStencilState> *destroy_depth_stencil_state;
  PrivateSize *calc_private_rasterizer_state_size;
  Create<void, RasterizerState> *create_rasterizer_state;
  Destroy<RasterizerState> *destroy_rasterizer_state;
  PrivateShaderSize *calc_private_shader_size;
  CreateShader *create_vertex_shader;
  CreateShader *create_geometry_shader;
  CreateShader *create_pixel_shader;
  PrivateStreamSize *calc_private_geometry_shader_with_stream_output;
  CreateStreamShader *create_geometry_shader_with_stream_output;
  Destroy<Shader> *destroy_shader;
  PrivateSize *calc_private_sampler_size;
  Create<void, Sampler> *create_sampler;
  Destroy<Sampler> *destroy_sampler;
  PrivateSize *calc_private_query_size;
  Create<CreateQuery, Query> *create_query;
  Destroy<Query> *destroy_query;
  CheckFormatSupport *check_format_support;
  CheckMultisample *check_multisample_quality_levels;
  CheckCounterInfo *check_counter_info;
  Missing *check_counter;
  DestroyDevice *destroy_device;
  Missing *set_text_filter_size;
  ResourceCopy *resource_convert;
  ResourceCopyRegion *resource_convert_region;
  Indirect *draw_indexed_instanced_indirect, *draw_instanced_indirect;
  Missing *command_list_execute;
  SetShaderResources *hs_set_shader_resources;
  SetShader *hs_set_shader;
  SetSamplers *hs_set_samplers;
  SetConstantBuffers *hs_set_constant_buffers;
  SetShaderResources *ds_set_shader_resources;
  SetShader *ds_set_shader;
  SetSamplers *ds_set_samplers;
  SetConstantBuffers *ds_set_constant_buffers;
  CreateTessellationShader *create_hull_shader, *create_domain_shader;
  Missing *check_deferred_context_handle_sizes,
      *calc_deferred_context_handle_size, *calc_private_deferred_context_size,
      *create_deferred_context, *abandon_command_list, *calc_private_command_list_size,
      *create_command_list, *destroy_command_list;
  PrivateTessellationSize *calc_private_tessellation_shader_size;
  Missing *ps_set_shader_with_ifaces, *vs_set_shader_with_ifaces, *gs_set_shader_with_ifaces,
      *hs_set_shader_with_ifaces, *ds_set_shader_with_ifaces, *cs_set_shader_with_ifaces;
  CreateComputeShader *create_compute_shader;
  SetShader *cs_set_shader;
  SetShaderResources *cs_set_shader_resources;
  SetSamplers *cs_set_samplers;
  SetConstantBuffers *cs_set_constant_buffers;
  PrivateSize *calc_private_unordered_access_view_size;
  Create<CreateUnorderedAccessView, UnorderedAccessView> *create_unordered_access_view;
  Destroy<UnorderedAccessView> *destroy_unordered_access_view;
  ClearUnorderedAccessView<uint32_t> *clear_unordered_access_view_uint;
  ClearUnorderedAccessView<float> *clear_unordered_access_view_float;
  SetUnorderedAccessViews *cs_set_unordered_access_views;
  Dispatch *dispatch;
  Indirect *dispatch_indirect;
  SetMinLod *set_resource_min_lod;
  CopyStructureCount *copy_structure_count;
  Missing *recycle_command_list,
      *recycle_create_command_list, *recycle_create_deferred_context, *recycle_destroy_command_list;
  Discard *discard;
  Missing *assign_debug_binary;
  Map *dynamic_constant_buffer_map_no_overwrite;
  Missing *check_direct_flip_support;
  ClearView *clear_view;
  Missing *update_tile_mappings, *copy_tile_mappings,
      *copy_tiles, *update_tiles, *tiled_resource_barrier, *get_mip_packing, *resize_tile_pool,
      *set_marker, *set_marker_mode, *set_hardware_protection, *get_resource_layout,
      *retrieve_shader_comment, *set_hardware_protection_state;
  Synchronize *acquire_resource, *release_resource;
  Missing *calc_private_shader_cache_session_size, *create_shader_cache_session,
      *destroy_shader_cache_session, *set_shader_cache_session;
};
constexpr unsigned ENTRIES = 174;
static_assert(sizeof(DeviceTable) == ENTRIES * sizeof(void *));
static_assert(offsetof(DeviceTable, draw) == 7 * 8 && offsetof(DeviceTable, create_resource) == 58 * 8);
static_assert(offsetof(DeviceTable, acquire_resource) == 168 * 8);
static_assert(offsetof(DeviceTable, destroy_device) == 99 * 8 && offsetof(DeviceTable, dispatch) == 142 * 8);
static_assert(offsetof(DeviceTable, discard) == 150 * 8);

} // namespace ddi
