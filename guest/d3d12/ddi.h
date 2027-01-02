// What a Direct3D 12 driver and Windows's D3D12Core.dll know of each other. Declarations of our own,
// written from Microsoft's public documentation (d3d12umddi.h); only what is used.
// The documentation has most names without their numbers, and no members for the newest structures.
// What is marked "observed" was seen at run time, where the runtime talks to WARP, with a value of its
// own in each member. There is no Windows header here: the core also runs on Linux.
//
// Everything that is not an array in here has the layout that the same thing has in the API, unless it
// says otherwise. Observed for blend, samplers, root parameters, views of vertex buffers, rectangles.
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace ddi {

using Result = int32_t; // HRESULT
constexpr Result OK = 0, NOT_IMPLEMENTED = int32_t(0x80004001), INVALID = int32_t(0x80070057), OUT_OF_MEMORY = int32_t(0x8007000E);

// A handle is a pointer to memory of the runtime's, as large as the driver said. What is in it is ours.
struct Device;
struct RootSignature;
struct Shader;
struct BlendState;
struct DepthStencilState;
struct RasterizerState;
struct ElementLayout;
struct PipelineState;
struct Heap;
struct Resource;
struct DescriptorHeap;
struct CommandQueue;
struct CommandPool;
struct CommandRecorder;
struct CommandList;

// --- Shaders

// One element of a signature. Names stay with the runtime. Observed.
struct SignatureEntry {
  uint32_t system_value; // as D3D_NAME, but each tessellation factor has its own: 11 to 22. 0 for targets and depth too
  uint32_t register_id;
  uint8_t mask;
  uint32_t type, min_precision;
};
constexpr uint32_t NO_REGISTER = ~0u; // depth and others that a pixel shader gives
static_assert(sizeof(SignatureEntry) == 20);

struct Signature {
  const SignatureEntry *entries;
  uint32_t count;
};
// D3D12DDIARG_STAGE_IO_SIGNATURES, D3D12DDIARG_TESSELLATION_IO_SIGNATURES. Observed.
struct Signatures {
  Signature input, output;
  Signature patch; // of hull and domain shaders only: for the others this is not there
};

struct LibraryReference { // D3D12DDI_LIBRARY_REFERENCE_0010
  void *library;
  uint32_t index;
};

struct CreateShader { // D3D12DDIARG_CREATE_SHADER_0026
  RootSignature *root;
  // The program part of the container alone: a token for version and kind, the length in tokens, the
  // code. Observed: this is DXIL also where the program gave DXBC.
  const uint32_t *code;
  const Signatures *signatures;
  uint32_t flags;
  LibraryReference library;
  uint32_t hash[4];
};
static_assert(offsetof(CreateShader, library) == 32 && sizeof(CreateShader) == 64);

struct StreamEntry; // not used yet
struct CreateShaderWithStreams { // Observed
  CreateShader shader; // its code is null if the vertices come from the stage before
  const StreamEntry *entries;
  uint32_t count;
  const uint32_t *strides;
  uint32_t stride_count, rasterized;
};

// --- Root signatures

struct Range { // D3D12DDI_DESCRIPTOR_RANGE, of version 1.1
  uint32_t type, count, base_register, space, flags, offset;
};
struct RootParameter {
  enum Type : uint32_t { TABLE, CONSTANTS, CONSTANT_BUFFER, SHADER_RESOURCE, UNORDERED_ACCESS } type;
  union {
    struct {
      uint32_t count;
      const Range *ranges;
    } table;
    struct {
      uint32_t base_register, space, count;
    } constants;
    struct {
      uint32_t base_register, space, flags;
    } descriptor;
  };
  uint32_t visibility;
};
struct StaticSampler { // of version 1.2
  uint32_t filter, address[3];
  float lod_bias;
  uint32_t anisotropy, comparison, border;
  float min_lod, max_lod;
  uint32_t base_register, space, visibility, flags;
};
struct RootSignatureDesc {
  uint32_t count;
  const RootParameter *parameters;
  uint32_t sampler_count;
  const StaticSampler *samplers;
  uint32_t flags;
};
struct CreateRootSignature { // Observed. Version 3 is 1.2: the runtime makes it of 1.0 and 1.1 too
  uint32_t version;
  const RootSignatureDesc *desc;
  uint32_t node_mask;
};
constexpr uint32_t ROOT_SIGNATURE_1_2 = 3;

// --- The parts of a pipeline

struct InputElement { // Observed
  uint32_t slot, offset, format, per_instance, step_rate, input_register;
};
struct CreateElementLayout { // D3D12DDIARG_CREATEELEMENTLAYOUT_0010
  const InputElement *elements;
  uint32_t count;
};
struct Blend {
  struct Target {
    uint32_t blend, logic, source, destination, op, source_alpha, destination_alpha, op_alpha, logic_op;
    uint8_t write_mask;
  };
  uint32_t alpha_to_coverage, independent;
  Target targets[8]; // all filled, also if they are not independent
  LibraryReference library;
};
// D3D12DDI_DEPTH_STENCIL_DESC_0025, and observed: the last, which version 0095 added.
struct DepthStencil {
  struct Face {
    uint32_t fail, depth_fail, pass, comparison;
  };
  uint32_t depth, depth_write, depth_comparison, stencil, front_enable, back_enable;
  uint8_t read_mask, write_mask;
  Face front, back;
  LibraryReference library;
  uint32_t depth_bounds;
  uint8_t back_read_mask, back_write_mask;
};
struct Rasterizer { // version 0102. Observed
  uint32_t fill, cull, front_counter_clockwise;
  float depth_bias, depth_bias_clamp, slope_scaled_depth_bias;
  uint32_t depth_clip;
  uint32_t scissor; // always 1: the API cannot switch it off
  uint32_t lines;   // as D3D12_LINE_RASTERIZATION_MODE
  uint32_t forced_samples, conservative;
  LibraryReference library;
};
struct ViewInstancing { // D3D12DDI_VIEW_INSTANCING_DESC
  uint32_t count;
  const void *locations;
  uint32_t flags;
};
struct CreatePipelineState { // D3D12DDIARG_CREATE_PIPELINE_STATE_0075; that of 0099 looks the same. Observed
  Shader *compute, *vertex, *pixel, *domain, *hull, *geometry;
  RootSignature *root;
  BlendState *blend;
  uint32_t sample_mask;
  RasterizerState *rasterizer;
  DepthStencilState *depth_stencil;
  ElementLayout *layout;
  uint32_t strip_cut, topology, target_count, target_formats[8], depth_format, samples, sample_quality, node_mask;
  LibraryReference library;
  ViewInstancing views;
  Shader *mesh, *amplification;
};
static_assert(offsetof(CreatePipelineState, target_formats) == 108 && offsetof(CreatePipelineState, library) == 160 &&
              offsetof(CreatePipelineState, mesh) == 200);

// --- Memory

struct CreateHeap { // D3D12DDIARG_CREATEHEAP_0001
  uint64_t size, alignment;
  uint32_t pool, cpu_page, flags, creation_node, visible_nodes;
};
// D3D12DDI_MEMORY_POOL and D3D12DDI_CPU_PAGE_PROPERTY. Observed: the two zeros, and WRITE_BACK for what
// a program writes or reads back. WARP says that its memory is the processor's; POOL_1 and
// WRITE_COMBINED are taken to follow the order of the names.
constexpr uint32_t POOL_0 = 0, POOL_1 = 1, NOT_AVAILABLE = 0, WRITE_COMBINED = 1, WRITE_BACK = 2;

// The place of a resource in another: a heap has one that is as large as itself. Observed.
struct Placement {
  Resource *resource;
  union {
    uint64_t offset;      // in a buffer
    uint32_t subresource; // in an image
  };
};
struct CreateResource { // D3D12DDIARG_CREATERESOURCE_0088
  Placement reuse;
  uint32_t type; // as D3D12_RESOURCE_DIMENSION. Observed
  uint64_t width;
  uint32_t height;
  uint16_t depth_or_slices, mips;
  uint32_t format, samples, sample_quality, layout, flags, barrier_layout;
  const void *row_major;
  uint32_t feedback_region[3];
  uint32_t cast_count;
  const uint32_t *cast_formats;
};
// D3D12DDI_RESOURCE_FLAGS_0003. Observed: the API's flags with other numbers, and READ_BY_SHADERS for what
// the API forbids with a flag instead. Buffers have UNORDERED always.
constexpr uint32_t RENDER_TARGET = 1, DEPTH_STENCIL = 2, READ_BY_SHADERS = 0x10, UNORDERED = 0x80;
struct ClearValue {
  uint32_t format;
  float color[4];
};
struct HeapAndResourceSizes {
  size_t heap, resource;
};

struct CreateDescriptorHeap { // Observed
  uint32_t type, count, flags, node_mask;
};
constexpr uint32_t SHADER_VISIBLE = 2; // Observed. All heaps have 1
struct CreateRenderTargetView { // Observed for images of two dimensions
  Resource *resource;
  uint32_t format, type;
  uint32_t mip, first_slice, slices, plane;
};

// --- Commands

// D3D12DDI_COMMAND_QUEUE_FLAGS. Observed: 7 for a queue that can do all. The names are in this order.
constexpr uint32_t QUEUE_3D = 1, QUEUE_COMPUTE = 2, QUEUE_COPY = 4;
struct CreateCommandQueue { // D3D12DDIARG_CREATECOMMANDQUEUE_0050
  uint32_t queue_flags, node_mask, creation_flags;
  void *scheduling_group;
};
struct CreateCommandPool { // D3D12DDIARG_CREATE_COMMAND_POOL_0040
  uint32_t flags;
};
struct CreateCommandRecorder { // D3D12DDIARG_CREATE_COMMAND_RECORDER_0040
  uint32_t queue_flags, recorder_flags;
};
struct CreateCommandList { // D3D12DDIARG_CREATE_COMMAND_LIST_0040
  uint32_t type, queue_flags;
  uint64_t id;
  uint32_t list_flags, node_mask;
};
struct ResetCommandList { // D3D12DDIARG_RESETCOMMANDLIST_0040. Observed: the recorder; not what follows it
  CommandRecorder *recorder;
};
struct TextureBarrier { // D3D12DDI_TEXTURE_BARRIER_0088
  uint32_t sync_before, sync_after, access_before, access_after, layout_before, layout_after;
  Resource *resource;
  uint32_t mip_or_index, mips, first_slice, slices, first_plane, planes; // mips 0: mip_or_index is a subresource or all
  uint32_t flags;
};
struct Barrier { // D3D12DDIARG_BARRIER_0094
  enum Type : uint32_t { GLOBAL, TEXTURE, BUFFER } type; // as in the API. Observed: TEXTURE
  union {
    TextureBarrier texture;
    uint64_t largest[10]; // others are not used yet
  };
};
// D3D12DDI_BARRIER_LAYOUT is the API's, and has more for what comes of the older ResourceBarrier.
// Observed: these, for its states copy source, copy destination and pixel shader resource.
constexpr uint32_t FROM_COPY_SOURCE = 0x80000000, FROM_COPY_DEST = 0x80000001, FROM_PIXEL_RESOURCE = 0x80000003;

struct Footprint {
  uint32_t format, width, height, depth, row_pitch;
  uint32_t size; // of all. Observed
};
// How a Placement is laid out. Observed: with ROWS there is a footprint, and the place is an offset.
struct Arrangement {
  uint32_t layout;
  const Footprint *footprint;
};
constexpr uint32_t ROWS = 1;
struct Box {
  uint32_t left, top, front, right, bottom, back;
};
struct VertexBufferView {
  uint64_t address;
  uint32_t size, stride;
};
struct Viewport {
  float x, y, width, height, min_depth, max_depth;
};
struct Rect {
  int32_t left, top, right, bottom;
};

// What the runtime does for a driver: D3D12DDI_CORELAYER_DEVICECALLBACKS_0062.
struct Callbacks {
  void (*set_error)(void *runtime_device, Result);
  void (*set_command_list_error)(void *runtime_list, Result);
  void *others[26];
};

// D3D12DDI_DEVICE_FUNCS_CORE_0109. What has no type is not written yet.
struct DeviceTable {
  void *check_format_support, *check_multisample_quality_levels, *get_mip_packing;
  size_t (*element_layout_size)(Device *, const CreateElementLayout *);
  void (*create_element_layout)(Device *, const CreateElementLayout *, ElementLayout *);
  void (*destroy_element_layout)(Device *, ElementLayout *);
  size_t (*blend_state_size)(Device *, const Blend *);
  void (*create_blend_state)(Device *, const Blend *, BlendState *);
  void (*destroy_blend_state)(Device *, BlendState *);
  size_t (*depth_stencil_state_size)(Device *, const DepthStencil *);
  void (*create_depth_stencil_state)(Device *, const DepthStencil *, DepthStencilState *);
  void (*destroy_depth_stencil_state)(Device *, DepthStencilState *);
  size_t (*rasterizer_state_size)(Device *, const Rasterizer *);
  void (*create_rasterizer_state)(Device *, const Rasterizer *, RasterizerState *);
  void (*destroy_rasterizer_state)(Device *, RasterizerState *);
  size_t (*shader_size)(Device *, const CreateShader *);
  void (*create_vertex_shader)(Device *, const CreateShader *, Shader *);
  void (*create_pixel_shader)(Device *, const CreateShader *, Shader *);
  void (*create_geometry_shader)(Device *, const CreateShader *, Shader *);
  void (*create_compute_shader)(Device *, const CreateShader *, Shader *);
  size_t (*shader_with_streams_size)(Device *, const CreateShaderWithStreams *);
  void (*create_shader_with_streams)(Device *, const CreateShaderWithStreams *, Shader *);
  size_t (*tessellation_shader_size)(Device *, const CreateShader *);
  void (*create_hull_shader)(Device *, const CreateShader *, Shader *);
  void (*create_domain_shader)(Device *, const CreateShader *, Shader *);
  void (*destroy_shader)(Device *, Shader *);
  size_t (*command_queue_size)(Device *, const CreateCommandQueue *);
  Result (*create_command_queue)(Device *, const CreateCommandQueue *, CommandQueue *, void *runtime);
  void (*destroy_command_queue)(Device *, CommandQueue *);
  size_t (*command_pool_size)(Device *, const CreateCommandPool *);
  Result (*create_command_pool)(Device *, const CreateCommandPool *, CommandPool *);
  void (*destroy_command_pool)(Device *, CommandPool *);
  void (*reset_command_pool)(Device *, CommandPool *);
  size_t (*pipeline_state_size)(Device *, const CreatePipelineState *);
  Result (*create_pipeline_state)(Device *, const CreatePipelineState *, PipelineState *);
  void (*destroy_pipeline_state)(Device *, PipelineState *);
  size_t (*command_list_size)(Device *, const CreateCommandList *);
  Result (*create_command_list)(Device *, const CreateCommandList *, CommandList *, void *runtime);
  void (*destroy_command_list)(Device *, CommandList *);
  void *fence_size, *create_fence, *destroy_fence;
  size_t (*descriptor_heap_size)(Device *, const CreateDescriptorHeap *);
  Result (*create_descriptor_heap)(Device *, const CreateDescriptorHeap *, DescriptorHeap *);
  void (*destroy_descriptor_heap)(Device *, DescriptorHeap *);
  uint32_t (*descriptor_size)(Device *, uint32_t type);
  size_t (*cpu_descriptor_start)(Device *, DescriptorHeap *);
  uint64_t (*gpu_descriptor_start)(Device *, DescriptorHeap *);
  void *create_shader_resource_view, *create_constant_buffer_view, *create_sampler, *create_unordered_access_view;
  void (*create_render_target_view)(Device *, const CreateRenderTargetView *, size_t descriptor);
  void *create_depth_stencil_view;
  size_t (*root_signature_size)(Device *, const CreateRootSignature *);
  Result (*create_root_signature)(Device *, const CreateRootSignature *, RootSignature *);
  void (*destroy_root_signature)(Device *, RootSignature *);
  Result (*map_heap)(Device *, Heap *, void **);
  void (*unmap_heap)(Device *, Heap *);
  HeapAndResourceSizes (*heap_and_resource_sizes)(Device *, const CreateHeap *, const CreateResource *, void *session);
  Result (*create_heap_and_resource)(Device *, const CreateHeap *, Heap *, void *runtime, const CreateResource *, const ClearValue *,
                                     void *session, Resource *);
  void (*destroy_heap_and_resource)(Device *, Heap *, Resource *);
  void *make_resident, *evict, *opened_heap_and_resource_sizes, *open_heap_and_resource, *copy_descriptors, *copy_descriptors_simple;
  void *query_heap_size, *create_query_heap, *destroy_query_heap, *command_signature_size, *create_command_signature,
      *destroy_command_signature;
  uint64_t (*resource_address)(Device *, Resource *);
  void *resource_allocation_info, *subresource_info, *existing_resource_allocation_info, *offer_resources, *reclaim_resources,
      *implicit_adapter_mask, *present_data_size, *query_node_map, *shader_comment, *resource_allocation_handle;
  void *pipeline_library_size, *create_pipeline_library, *destroy_pipeline_library, *add_pipeline_to_library, *serialized_library_size,
      *serialize_library, *debug_allocation_info;
  size_t (*command_recorder_size)(Device *, const CreateCommandRecorder *);
  Result (*create_command_recorder)(Device *, const CreateCommandRecorder *, CommandRecorder *);
  void (*destroy_command_recorder)(Device *, CommandRecorder *);
  void (*set_command_pool)(Device *, CommandRecorder *, CommandPool *);
  void *scheduling_group_size, *create_scheduling_group, *destroy_scheduling_group;
  void *meta_commands[6], *state_objects[3], *ray_tracing[6], *background_processing, *add_to_state_object[2], *create_feedback_view,
      *create_amplification_shader, *create_mesh_shader, *mesh_shader_size, *shader_cache_control, *program_identifier,
      *work_graph_memory;
};
static_assert(sizeof(DeviceTable) == 124 * sizeof(void *));

// D3D12DDI_COMMAND_LIST_FUNCS_3D_0108.
struct CommandListTable {
  void (*close)(CommandList *);
  void (*reset)(CommandList *, const ResetCommandList *);
  void (*draw)(CommandList *, uint32_t vertices, uint32_t instances, uint32_t first_vertex, uint32_t first_instance);
  void *draw_indexed, *dispatch, *clear_unordered_uint, *clear_unordered_float;
  void (*clear_render_target)(CommandList *, size_t descriptor, const float *color, uint32_t count, const Rect *);
  void *clear_depth_stencil, *discard;
  void (*copy_texture_region)(CommandList *, const Placement *to, const Arrangement *, uint32_t x, uint32_t y, uint32_t z,
                              const Placement *from, const Arrangement *, const Box *);
  void *copy_resource, *copy_tiles, *copy_buffer_region, *resolve, *execute_bundle, *execute_indirect, *old_barrier, *blt, *present,
      *begin_query, *end_query, *resolve_query_data, *set_predication;
  void (*set_topology)(CommandList *, uint32_t);
  void (*set_viewports)(CommandList *, uint32_t count, const Viewport *);
  void (*set_scissors)(CommandList *, uint32_t count, const Rect *);
  void *set_blend_factor, *set_stencil_ref;
  void (*set_pipeline_state)(CommandList *, PipelineState *);
  void *set_descriptor_heaps, *set_compute_root_signature;
  void (*set_graphics_root_signature)(CommandList *, RootSignature *);
  void *set_compute_table, *set_graphics_table, *set_compute_constant, *set_graphics_constant, *set_compute_constants;
  void (*set_graphics_constants)(CommandList *, uint32_t parameter, uint32_t count, const void *, uint32_t offset);
  void *set_root_views[6], *set_index_buffer;
  void (*set_vertex_buffers)(CommandList *, uint32_t first, uint32_t count, const VertexBufferView *);
  void *set_stream_targets;
  void (*set_render_targets)(CommandList *, uint32_t count, const size_t *descriptors, uint32_t in_a_row, const size_t *depth_stencil);
  void *set_marker, *clear_root_arguments, *atomic_copy, *set_depth_bounds, *set_sample_positions, *resolve_region, *set_protected_session,
      *write_immediate, *set_view_instances, *initialize_meta_command, *execute_meta_command, *build_acceleration, *emit_acceleration,
      *copy_acceleration, *set_state_object, *dispatch_rays, *set_shading_rate, *set_shading_rate_image, *dispatch_mesh;
  void (*barrier)(CommandList *, uint32_t count, const Barrier *);
  void *set_alpha_blend_factor, *set_two_stencil_refs, *set_depth_bias, *set_strip_cut, *set_program, *dispatch_graph;
};
static_assert(sizeof(CommandListTable) == 75 * sizeof(void *));

struct CommandQueueTable { // Observed: of its 7 only this one is used
  void (*execute)(CommandQueue *, uint32_t count, CommandList *const *);
  void *others[6];
};

} // namespace ddi
