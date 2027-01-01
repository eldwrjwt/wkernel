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
  // Their names are not known. All may be 0, for no, but the one of them that must not.
  MARKER_OR_LATER = 137,
  NOT_ZERO = 153, // 4: WARP has 32
  LAST = 156
};
constexpr uint32_t FREE_THREADED = 1;     // D3D11DDICAPS_FREETHREADED
constexpr uint32_t COMPUTE_AND_RAW = 2;   // what level 11.0 must have
enum Level : uint32_t { LEVEL_10_0, LEVEL_10_1, LEVEL_11_0 };

struct GetCaps {
  Caps type;
  const void *info;
  void *data;
  uint32_t size;
};
struct CalcPrivateDeviceSize {
  uint32_t version, build, flags;
};
constexpr uint32_t LEVEL_SHIFT = 1, LEVEL_MASK = 7;
struct Device;
struct CoreCallbacks {
  void (*set_error)(void *core_layer, Result); // for functions that return nothing
};
struct CreateDevice {
  void *runtime;
  uint32_t version, build;
  const void *kernel; // D3DDDI_DEVICECALLBACKS
  struct DeviceTable *table;
  Device *device; // memory of the size we asked for
  const void *dxgi_callbacks;
  void *dxgi_table;
  void *core_layer;
  const CoreCallbacks *core_callbacks;
  uint32_t flags; // FLAG_*, level << LEVEL_SHIFT
  void *sub_objects;
};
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
struct UnorderedAccessView;
struct ElementLayout;
struct Shader;
template <class T> using Destroy = void(Device *, T *);
template <class Desc, class T> using Create = void(Device *, const Desc *, T *, void *runtime);
using PrivateSize = size_t(Device *, const void *desc);

// D3D10DDIRESOURCE_TYPE, observed.
enum Dimension : uint32_t { BUFFER = 1, TEXTURE1D, TEXTURE2D, TEXTURE3D, TEXTURECUBE };
// Binding and mapping of a resource, observed. Other bits for binding are those of Direct3D 11.
constexpr uint32_t BIND_PRESENT = 0x80, BIND_UNORDERED_ACCESS = 0x100, MAP_WRITE = 1, MAP_READ = 2;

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
struct CreateRenderTargetView {
  Resource *resource;
  uint32_t format;
  Dimension dimension;
  uint32_t mip, first, count; // elements of a buffer, slices of an array or of a volume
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
struct Mapped {
  void *data;
  uint32_t row_pitch, depth_pitch;
};
struct Viewport {
  float x, y, width, height, min_depth, max_depth;
};
static_assert(offsetof(CreateResource, primary) == 56 && offsetof(CreateResource, layout) == 72);
static_assert(offsetof(CreateRenderTargetView, mip) == 16 && sizeof(SignatureEntry) == 20);

using PrivateShaderSize = size_t(Device *, const uint32_t *tokens, const Signatures *);
using CreateShader = void(Device *, const uint32_t *tokens, Shader *, void *runtime, const Signatures *);
using DestroyDevice = void(Device *);
using Draw = void(Device *, uint32_t count, uint32_t first);
// `kind` is a D3D11_MAP. What the runtime has different functions for is the same to us.
using Map = void(Device *, Resource *, uint32_t index, uint32_t kind, uint32_t flags, Mapped *);
using Unmap = void(Device *, Resource *, uint32_t index);
using SetConstantBuffers = void(Device *, uint32_t start, uint32_t count, Resource *const *,
                                const uint32_t *first, const uint32_t *constants);
using SetShader = void(Device *, Shader *);
using SetInputLayout = void(Device *, ElementLayout *);
using SetVertexBuffers = void(Device *, uint32_t start, uint32_t count, Resource *const *,
                              const uint32_t *strides, const uint32_t *offsets);
using SetTopology = void(Device *, uint32_t); // a D3D11_PRIMITIVE_TOPOLOGY
using SetRenderTargets = void(Device *, RenderTargetView *const *, uint32_t count, uint32_t cleared,
                              DepthStencilView *, UnorderedAccessView *const *, const uint32_t *counters,
                              uint32_t first_uav, uint32_t uav_count, uint32_t range_start, uint32_t range_size);
using SetViewports = void(Device *, uint32_t count, uint32_t cleared, const Viewport *);
using ClearRenderTargetView = void(Device *, RenderTargetView *, const float *color);
using ResourceCopy = void(Device *, Resource *to, Resource *from);
using Flush = int32_t(Device *, uint32_t flags);
using Missing = size_t(Device *); // not written yet

// D3DWDDM2_2DDI_DEVICEFUNCS
struct DeviceTable {
  Missing *default_constant_buffer_update_subresource_up;
  SetConstantBuffers *vs_set_constant_buffers;
  Missing *ps_set_shader_resources;
  SetShader *ps_set_shader;
  Missing *ps_set_samplers;
  SetShader *vs_set_shader;
  Missing *draw_indexed;
  Draw *draw;
  Map *dynamic_ia_buffer_map_no_overwrite;
  Unmap *dynamic_ia_buffer_unmap;
  Map *dynamic_constant_buffer_map_discard;
  Map *dynamic_ia_buffer_map_discard;
  Unmap *dynamic_constant_buffer_unmap;
  SetConstantBuffers *ps_set_constant_buffers;
  SetInputLayout *ia_set_input_layout;
  SetVertexBuffers *ia_set_vertex_buffers;
  Missing *ia_set_index_buffer, *draw_indexed_instanced, *draw_instanced;
  Map *dynamic_resource_map_discard;
  Unmap *dynamic_resource_unmap;
  Missing *gs_set_constant_buffers, *gs_set_shader;
  SetTopology *ia_set_topology;
  Map *staging_resource_map;
  Unmap *staging_resource_unmap;
  Missing *vs_set_shader_resources, *vs_set_samplers, *gs_set_shader_resources, *gs_set_samplers;
  SetRenderTargets *set_render_targets;
  Missing *shader_resource_view_read_after_write_hazard, *resource_read_after_write_hazard,
      *set_blend_state, *set_depth_stencil_state, *set_rasterizer_state, *query_end, *query_begin,
      *resource_copy_region, *resource_update_subresource_up, *so_set_targets, *draw_auto;
  SetViewports *set_viewports;
  Missing *set_scissor_rects;
  ClearRenderTargetView *clear_render_target_view;
  Missing *clear_depth_stencil_view, *set_predication, *query_get_data;
  Flush *flush;
  Missing *gen_mips;
  ResourceCopy *resource_copy;
  Missing *resource_resolve_subresource;
  Map *resource_map;
  Unmap *resource_unmap;
  Missing *resource_is_staging_busy, *relocate_device_funcs;
  PrivateSize *calc_private_resource_size;
  Missing *calc_private_opened_resource_size;
  Create<CreateResource, Resource> *create_resource;
  Missing *open_resource;
  Destroy<Resource> *destroy_resource;
  Missing *calc_private_shader_resource_view_size, *create_shader_resource_view,
      *destroy_shader_resource_view;
  PrivateSize *calc_private_render_target_view_size;
  Create<CreateRenderTargetView, RenderTargetView> *create_render_target_view;
  Destroy<RenderTargetView> *destroy_render_target_view;
  Missing *calc_private_depth_stencil_view_size, *create_depth_stencil_view,
      *destroy_depth_stencil_view;
  PrivateSize *calc_private_element_layout_size;
  Create<CreateElementLayout, ElementLayout> *create_element_layout;
  Destroy<ElementLayout> *destroy_element_layout;
  Missing *calc_private_blend_state_size, *create_blend_state, *destroy_blend_state,
      *calc_private_depth_stencil_state_size, *create_depth_stencil_state,
      *destroy_depth_stencil_state, *calc_private_rasterizer_state_size, *create_rasterizer_state,
      *destroy_rasterizer_state;
  PrivateShaderSize *calc_private_shader_size;
  CreateShader *create_vertex_shader;
  Missing *create_geometry_shader;
  CreateShader *create_pixel_shader;
  Missing *calc_private_geometry_shader_with_stream_output,
      *create_geometry_shader_with_stream_output;
  Destroy<Shader> *destroy_shader;
  Missing *calc_private_sampler_size, *create_sampler, *destroy_sampler, *calc_private_query_size,
      *create_query, *destroy_query, *check_format_support, *check_multisample_quality_levels,
      *check_counter_info, *check_counter;
  DestroyDevice *destroy_device;
  Missing *set_text_filter_size, *resource_convert, *resource_convert_region,
      *draw_indexed_instanced_indirect, *draw_instanced_indirect, *command_list_execute,
      *hs_set_shader_resources, *hs_set_shader, *hs_set_samplers, *hs_set_constant_buffers,
      *ds_set_shader_resources, *ds_set_shader, *ds_set_samplers, *ds_set_constant_buffers,
      *create_hull_shader, *create_domain_shader, *check_deferred_context_handle_sizes,
      *calc_deferred_context_handle_size, *calc_private_deferred_context_size,
      *create_deferred_context, *abandon_command_list, *calc_private_command_list_size,
      *create_command_list, *destroy_command_list, *calc_private_tessellation_shader_size,
      *ps_set_shader_with_ifaces, *vs_set_shader_with_ifaces, *gs_set_shader_with_ifaces,
      *hs_set_shader_with_ifaces, *ds_set_shader_with_ifaces, *cs_set_shader_with_ifaces,
      *create_compute_shader, *cs_set_shader, *cs_set_shader_resources, *cs_set_samplers,
      *cs_set_constant_buffers, *calc_private_unordered_access_view_size,
      *create_unordered_access_view, *destroy_unordered_access_view,
      *clear_unordered_access_view_uint, *clear_unordered_access_view_float,
      *cs_set_unordered_access_views, *dispatch, *dispatch_indirect, *set_resource_min_lod,
      *copy_structure_count, *recycle_command_list, *recycle_create_command_list,
      *recycle_create_deferred_context, *recycle_destroy_command_list, *discard,
      *assign_debug_binary;
  Map *dynamic_constant_buffer_map_no_overwrite;
  Missing *check_direct_flip_support, *clear_view, *update_tile_mappings, *copy_tile_mappings,
      *copy_tiles, *update_tiles, *tiled_resource_barrier, *get_mip_packing, *resize_tile_pool,
      *set_marker, *set_marker_mode, *set_hardware_protection, *get_resource_layout,
      *retrieve_shader_comment, *set_hardware_protection_state, *acquire_resource,
      *release_resource, *calc_private_shader_cache_session_size, *create_shader_cache_session,
      *destroy_shader_cache_session, *set_shader_cache_session;
};
constexpr unsigned ENTRIES = 174;
static_assert(sizeof(DeviceTable) == ENTRIES * sizeof(void *));
static_assert(offsetof(DeviceTable, draw) == 7 * 8 && offsetof(DeviceTable, create_resource) == 58 * 8);
static_assert(offsetof(DeviceTable, destroy_device) == 99 * 8 && offsetof(DeviceTable, dispatch) == 142 * 8);

} // namespace ddi
