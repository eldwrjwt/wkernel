// What a Direct3D 12 driver and Windows's D3D12Core.dll know of each other. Declarations of our own,
// written from Microsoft's public documentation (d3d12umddi.h); only what is used.
// The documentation has most names without their numbers, and no members for the newest structures.
// What is marked "observed" was seen at run time, where the runtime talks to WARP, with a value of its
// own in each member. There is no Windows header here: the core also runs on Linux.
//
// Everything that is not an array in here has the layout that the same thing has in the API, unless it
// says otherwise. Observed for blend, samplers, root parameters, views of vertex buffers, rectangles.
#pragma once
#include "../kernel.h"

namespace ddi {

constexpr Result OK = 0, NOT_IMPLEMENTED = int32_t(0x80004001), INVALID = int32_t(0x80070057), OUT_OF_MEMORY = int32_t(0x8007000E),
                 UNKNOWN = int32_t(0x8000FFFF);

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
struct QueryHeap;
struct CommandSignature;
struct CommandQueue;
struct CommandPool;
struct CommandRecorder;
struct CommandList;
struct Fence;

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
// D3D12DDI_MEMORY_POOL and D3D12DDI_CPU_PAGE_PROPERTY.
constexpr uint32_t POOL_0 = 0, POOL_1 = 1, NOT_AVAILABLE = 0, WRITE_COMBINED = 1, WRITE_BACK = 2;

// What may be in a heap. Observed: always all of it, as the adapter says that heaps are for everything.
constexpr uint32_t HAS_BUFFERS = 2, HAS_OTHER_IMAGES = 4, HAS_TARGETS = 0x20;

// The place of a resource in another: a heap has one that is as large as itself. Observed.
// Some functions have it by value. On x64 that is an address, as for a pointer, and on ARM64 two registers.
// Observed there: the copying of buffers and indirect drawing have it so, the copying of images has a pointer.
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

struct OpenHeap { // D3D12DDIARG_OPENHEAP_0003. Observed
  uint32_t count;
  const OpenedAllocation *allocations; // more than one is not written
  uint32_t kernel_resource;
  const void *data;
  uint32_t size;
};
struct AllocationInfo { // D3D12DDI_RESOURCE_ALLOCATION_INFO_0022
  uint64_t size, header_size, more_size;
  uint32_t alignment, header_alignment, more_alignment;
  uint32_t layout;
  uint8_t mips_change_swizzle[5], planes_change_swizzle[2];
};
static_assert(sizeof(AllocationInfo) == 48);
struct SubresourceInfo { // D3D12DDI_SUBRESOURCE_INFO. Observed
  uint64_t offset, row_pitch, depth_pitch;
};
struct MakeObjectsResident { // D3D12DDIARG_MAKERESIDENT_0001
  uint32_t adapter_count;
  void *const *paging_queues;
  uint32_t count;
  const void *objects; // each with a handle and a kind
  uint32_t flags;
  uint64_t *fence_values;
  uint32_t wait_mask; // out: for which queues there is something to wait for
};

struct CreateDescriptorHeap { // Observed
  uint32_t type, count, flags, node_mask;
};
constexpr uint32_t SHADER_VISIBLE = 2; // Observed. All heaps have 1
struct CreateQueryHeap { // Observed. The types of a heap and of a query are those of the API.
  uint32_t type, count, node_mask;
};
struct IndirectArgument { // D3D12DDI_INDIRECT_ARGUMENT_DESC
  uint32_t type, values[3];
};
struct CreateCommandSignature { // Observed
  uint32_t stride, count;
  const IndirectArgument *arguments;
  RootSignature *root; // null if the arguments are none of its
  uint32_t node_mask;
};
// What a view is of. The numbers of D3D12_RESOURCE_DIMENSION, and one more. Observed for all views below.
// A view without a resource is allowed.
enum ViewType : uint32_t { BUFFER = 1, IMAGE_1D, IMAGE_2D, IMAGE_3D, CUBE };
struct Slices { // of depth for an image of three dimensions
  uint32_t first_slice, slices;
};
struct CreateShaderResourceView {
  Resource *resource;
  uint32_t format, type;
  uint32_t components; // as Shader4ComponentMapping
  union {
    struct {
      uint64_t first;
      uint32_t count, stride, flags; // the flags of the API
    } buffer;
    struct {
      uint32_t mip, first_slice, mips, slices;
      float least_mip;
    } line;
    struct {
      uint32_t mip, first_slice, mips, slices, plane;
      float least_mip;
    } image; // with samples too, which nothing says
    struct {
      uint32_t mip, mips;
      float least_mip;
    } volume;
    struct {
      uint32_t mip, mips, first_face, cubes;
      float least_mip;
    } cube;
  };
};
static_assert(offsetof(CreateShaderResourceView, buffer) == 24 && offsetof(CreateShaderResourceView, image) == 24);
struct ViewedImage {
  uint32_t mip;
  Slices slices;
  uint32_t plane;
};
struct CreateUnorderedAccessView {
  Resource *resource;
  uint32_t format, type;
  union {
    struct {
      Resource *counter;
      uint64_t first;
      uint32_t count, stride;
      uint64_t counter_offset;
      uint32_t flags; // the flags of the API
    } buffer;
    ViewedImage image;
  };
};
static_assert(sizeof(CreateUnorderedAccessView) == 56);
struct CreateRenderTargetView { // not for buffers
  Resource *resource;
  uint32_t format, type;
  ViewedImage image;
};
struct CreateDepthStencilView { // Observed
  Resource *resource;
  uint32_t format, type;
  uint32_t flags; // the flags of the API
  uint32_t mip;
  Slices slices;
};
static_assert(sizeof(CreateDepthStencilView) == 32);
struct ConstantBufferView {
  uint64_t address;
  uint32_t size;
};
struct Sampler { // as D3D12_SAMPLER_DESC2
  uint32_t filter, address[3];
  float lod_bias;
  uint32_t anisotropy, comparison;
  uint32_t border[4]; // or numbers of four bytes, which the flags say
  float min_lod, max_lod;
  uint32_t flags;
};
struct CreateSampler {
  const Sampler *sampler;
};

// --- Commands

// D3D12DDI_COMMAND_QUEUE_FLAGS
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
  enum Type : uint32_t { DIRECT, BUNDLE } type;
  uint32_t queue_flags;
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
struct BufferBarrier { // D3D12DDI_BUFFER_BARRIER_0088, and D3D12DDI_GLOBAL_BARRIER_0088 without the resource
  uint32_t sync_before, sync_after, access_before, access_after;
  Resource *resource;
};
struct Barrier { // D3D12DDIARG_BARRIER_0094
  enum Type : uint32_t { GLOBAL, TEXTURE, BUFFER } type; // as in the API. Observed
  union {
    TextureBarrier texture;
    BufferBarrier buffer;
  };
};
static_assert(sizeof(Barrier) == 72); // observed where there are more than one
// Observed: what the older barriers say of writing to buffers includes these of ray tracing.
constexpr uint32_t SYNC_RAY_TRACING = 0x01804100, ACCESS_RAY_TRACING = 0xC000;
// D3D12DDI_BARRIER_LAYOUT is the API's, and has more for what comes of the older ResourceBarrier.
// Observed: these, for its states copy source, copy destination, non pixel shader resource and pixel shader resource.
constexpr uint32_t FROM_COPY_SOURCE = 0x80000000, FROM_COPY_DEST = 0x80000001, FROM_OTHER_RESOURCE = 0x80000002,
                   FROM_PIXEL_RESOURCE = 0x80000003;

struct Footprint {
  uint32_t format, width, height, depth, row_pitch;
  uint32_t size; // of all. Observed
};
// How a Placement is laid out. Observed: with ROWS there is a footprint, and the place is an offset. It is
// passed by value: as an address on x64, in two registers on ARM64.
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
struct IndexBufferView {
  uint64_t address;
  uint32_t size, format;
};
struct StreamBufferView {
  uint64_t address, size, filled_size_address;
};
struct Viewport {
  float x, y, width, height, min_depth, max_depth;
};
struct Rect {
  int32_t left, top, right, bottom;
};

struct Deallocate12 { // D3D12DDICB_DEALLOCATE_0022
  void *resource; // the runtime's: with all its allocations
  uint32_t count;
  const uint32_t *allocations;
  uint32_t flags;
};

// D3DDDIERR_DEVICEREMOVED. The runtime takes another number for a mistake of the driver's.
constexpr Result DEVICE_REMOVED = int32_t(0x88760870);
// What the runtime does for a driver: D3D12DDI_CORELAYER_DEVICECALLBACKS_0062. Observed: without the
// entries that the documentation calls reserved, so it has 18.
struct Callbacks {
  void (*set_error)(void *runtime_device, Result);
  void (*set_command_list_error)(void *runtime_list, Result);
  // The runtime calls a list through a table of its own, and the driver says which. Observed: a list without
  // one records nothing, and ending it is a call of 0.
  void (*set_command_list_table)(void *runtime_list, void *runtime_table);
  void *create_context;
  // Of the kernel, for the work of a queue: what a program lets the queue wait for and signal goes there.
  Result (*create_context_virtual)(void *runtime_queue, CreateContextVirtual *);
  void *others5[8];
  // Not the one of KernelCallbacks: the runtime's handle of a resource means nothing to that here.
  Result (*deallocate)(void *runtime_device, const Deallocate12 *);
  void *others14[4];
};
static_assert(sizeof(Callbacks) == 18 * sizeof(void *));

// D3D12DDI_DEVICE_FUNCS_CORE_0109. What has no type is not written yet.
struct DeviceTable {
  void (*check_format_support)(Device *, uint32_t format, uint32_t *);
  void (*check_multisample_quality_levels)(Device *, uint32_t format, uint32_t samples, uint32_t flags, uint32_t *levels);
  void *get_mip_packing;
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
  size_t (*fence_size)(Device *, const void *);
  Result (*create_fence)(Device *, Fence *, const void *);
  void (*destroy_fence)(Device *, Fence *);
  size_t (*descriptor_heap_size)(Device *, const CreateDescriptorHeap *);
  Result (*create_descriptor_heap)(Device *, const CreateDescriptorHeap *, DescriptorHeap *);
  void (*destroy_descriptor_heap)(Device *, DescriptorHeap *);
  uint32_t (*descriptor_size)(Device *, uint32_t type);
  size_t (*cpu_descriptor_start)(Device *, DescriptorHeap *);
  uint64_t (*gpu_descriptor_start)(Device *, DescriptorHeap *);
  void (*create_shader_resource_view)(Device *, const CreateShaderResourceView *, size_t descriptor);
  void (*create_constant_buffer_view)(Device *, const ConstantBufferView *, size_t descriptor);
  void (*create_sampler)(Device *, const CreateSampler *, size_t descriptor);
  void (*create_unordered_access_view)(Device *, const CreateUnorderedAccessView *, size_t descriptor);
  void (*create_render_target_view)(Device *, const CreateRenderTargetView *, size_t descriptor);
  void (*create_depth_stencil_view)(Device *, const CreateDepthStencilView *, size_t descriptor);
  size_t (*root_signature_size)(Device *, const CreateRootSignature *);
  Result (*create_root_signature)(Device *, const CreateRootSignature *, RootSignature *);
  void (*destroy_root_signature)(Device *, RootSignature *);
  Result (*map_heap)(Device *, Heap *, void **);
  void (*unmap_heap)(Device *, Heap *);
  HeapAndResourceSizes (*heap_and_resource_sizes)(Device *, const CreateHeap *, const CreateResource *, void *session);
  Result (*create_heap_and_resource)(Device *, const CreateHeap *, Heap *, void *runtime, const CreateResource *, const ClearValue *,
                                     void *session, Resource *);
  void (*destroy_heap_and_resource)(Device *, Heap *, Resource *);
  Result (*make_resident)(Device *, MakeObjectsResident *);
  Result (*evict)(Device *, const void *);
  HeapAndResourceSizes (*opened_heap_and_resource_sizes)(Device *, const void *, void *session);
  Result (*open_heap_and_resource)(Device *, const OpenHeap *, Heap *, void *runtime, void *session, Resource *);
  // Ranges of one list go to ranges of the other. Without sizes each has one descriptor.
  void (*copy_descriptors)(Device *, uint32_t to_count, const size_t *to, const uint32_t *to_sizes, uint32_t from_count, const size_t *from,
                           const uint32_t *from_sizes, uint32_t type);
  void (*copy_descriptors_simple)(Device *, uint32_t count, size_t to, size_t from, uint32_t type);
  size_t (*query_heap_size)(Device *, const CreateQueryHeap *);
  Result (*create_query_heap)(Device *, const CreateQueryHeap *, QueryHeap *);
  void (*destroy_query_heap)(Device *, QueryHeap *);
  size_t (*command_signature_size)(Device *, const CreateCommandSignature *);
  Result (*create_command_signature)(Device *, const CreateCommandSignature *, CommandSignature *);
  void (*destroy_command_signature)(Device *, CommandSignature *);
  uint64_t (*resource_address)(Device *, Resource *);
  void (*resource_allocation_info)(Device *, const CreateResource *, uint32_t optimization, uint32_t alignment, uint32_t nodes, AllocationInfo *);
  void (*subresource_info)(Device *, Resource *, uint32_t index, SubresourceInfo *);
  void (*existing_resource_allocation_info)(Device *, Resource *, AllocationInfo *);
  void *offer_resources, *reclaim_resources;
  uint32_t (*implicit_adapter_mask)(Device *);
  void *present_data_size;
  void (*query_node_map)(Device *, uint32_t count, uint32_t *map);
  void *shader_comment, *resource_allocation_handle;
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
  void (*draw_indexed)(CommandList *, uint32_t indices, uint32_t instances, uint32_t first_index, int32_t add, uint32_t first_instance);
  void (*dispatch)(CommandList *, uint32_t x, uint32_t y, uint32_t z);
  // The same view in the heap that shaders see, and in another.
  void (*clear_unordered_uint)(CommandList *, uint64_t seen, size_t descriptor, Resource *, const uint32_t *values, uint32_t count, const Rect *);
  void (*clear_unordered_float)(CommandList *, uint64_t seen, size_t descriptor, Resource *, const float *values, uint32_t count, const Rect *);
  void (*clear_render_target)(CommandList *, size_t descriptor, const float *color, uint32_t count, const Rect *);
  // flags: as in the API, which of both
  void (*clear_depth_stencil)(CommandList *, size_t descriptor, uint32_t flags, float depth, uint32_t stencil, uint32_t count, const Rect *);
  // region: as in the API, null for all. What comes after it was seen as 1 and 5, and is not understood.
  void (*discard)(CommandList *, Resource *, const void *region);
  void (*copy_texture_region)(CommandList *, const Placement *to, Arrangement, uint32_t x, uint32_t y, uint32_t z,
                              const Placement *from, Arrangement, const Box *);
  void (*copy_resource)(CommandList *, Resource *to, Resource *from);
  void *copy_tiles;
  void (*copy_buffer_region)(CommandList *, Placement to, Placement from, uint64_t size);
  void (*resolve)(CommandList *, Resource *to, uint32_t to_subresource, Resource *from, uint32_t from_subresource, uint32_t format);
  void (*execute_bundle)(CommandList *, CommandList *bundle);
  // Observed: count has no resource if there is none.
  void (*execute_indirect)(CommandList *, CommandSignature *, uint32_t most, Placement arguments, Placement count);
  void *old_barrier, *blt, *present;
  void (*begin_query)(CommandList *, QueryHeap *, uint32_t type, uint32_t index);
  void (*end_query)(CommandList *, QueryHeap *, uint32_t type, uint32_t index);
  void (*resolve_query_data)(CommandList *, QueryHeap *, uint32_t type, uint32_t first, uint32_t count, Resource *to, uint64_t offset);
  void (*set_predication)(CommandList *, Resource *, uint64_t offset, uint32_t operation);
  void (*set_topology)(CommandList *, uint32_t);
  void (*set_viewports)(CommandList *, uint32_t count, const Viewport *);
  void (*set_scissors)(CommandList *, uint32_t count, const Rect *);
  void (*set_blend_factor)(CommandList *, const float *);
  void (*set_stencil_ref)(CommandList *, uint32_t);
  void (*set_pipeline_state)(CommandList *, PipelineState *);
  void (*set_descriptor_heaps)(CommandList *, uint32_t count, DescriptorHeap *const *);
  void (*set_compute_root_signature)(CommandList *, RootSignature *);
  void (*set_graphics_root_signature)(CommandList *, RootSignature *);
  void (*set_compute_table)(CommandList *, uint32_t parameter, uint64_t descriptor);
  void (*set_graphics_table)(CommandList *, uint32_t parameter, uint64_t descriptor);
  void (*set_compute_constant)(CommandList *, uint32_t parameter, uint32_t value, uint32_t offset);
  void (*set_graphics_constant)(CommandList *, uint32_t parameter, uint32_t value, uint32_t offset);
  void (*set_compute_constants)(CommandList *, uint32_t parameter, uint32_t count, const void *, uint32_t offset);
  void (*set_graphics_constants)(CommandList *, uint32_t parameter, uint32_t count, const void *, uint32_t offset);
  void (*set_compute_constant_buffer)(CommandList *, uint32_t parameter, uint64_t address);
  void (*set_graphics_constant_buffer)(CommandList *, uint32_t parameter, uint64_t address);
  void (*set_compute_shader_resource)(CommandList *, uint32_t parameter, uint64_t address);
  void (*set_graphics_shader_resource)(CommandList *, uint32_t parameter, uint64_t address);
  void (*set_compute_unordered_access)(CommandList *, uint32_t parameter, uint64_t address);
  void (*set_graphics_unordered_access)(CommandList *, uint32_t parameter, uint64_t address);
  void (*set_index_buffer)(CommandList *, const IndexBufferView *);
  void (*set_vertex_buffers)(CommandList *, uint32_t first, uint32_t count, const VertexBufferView *);
  void (*set_stream_targets)(CommandList *, uint32_t first, uint32_t count, const StreamBufferView *);
  void (*set_render_targets)(CommandList *, uint32_t count, const size_t *descriptors, uint32_t in_a_row, const size_t *depth_stencil);
  void *set_marker;
  void (*clear_root_arguments)(CommandList *);
  void *atomic_copy;
  void (*set_depth_bounds)(CommandList *, float min, float max);
  void *set_sample_positions;
  void (*resolve_region)(CommandList *, Resource *to, uint32_t to_subresource, uint32_t x, uint32_t y, Resource *from, uint32_t from_subresource,
                         const Rect *, uint32_t format, uint32_t mode); // as in the API
  void *set_protected_session;
  void (*write_immediate)(CommandList *, uint32_t count, const void *what, const void *modes); // as in the API
  void *set_view_instances, *initialize_meta_command, *execute_meta_command, *build_acceleration, *emit_acceleration,
      *copy_acceleration, *set_state_object, *dispatch_rays;
  void (*set_shading_rate)(CommandList *, uint32_t rate, const uint32_t *combiners);
  void *set_shading_rate_image, *dispatch_mesh;
  void (*barrier)(CommandList *, uint32_t count, const Barrier *);
  void *set_alpha_blend_factor;
  void (*set_two_stencil_refs)(CommandList *, uint32_t front, uint32_t back);
  void *set_depth_bias, *set_strip_cut, *set_program, *dispatch_graph;
};
static_assert(sizeof(CommandListTable) == 75 * sizeof(void *));

struct CommandQueueTable { // Observed: of its 7 only this one is used
  void (*execute)(CommandQueue *, uint32_t count, CommandList *const *);
  void *others[6];
};

// Observed: no device comes to be without this table. We do not know its name or what its functions are for.
// The first is called once with each new device. WARP gives 0 and changes nothing that could be seen, and with
// an error the device is lost.
struct TableOf27 {
  Result (*device_is_made)(); // whatever it passes is not looked at
  void *others[3];
};

// --- The adapter

// Interface and version in one number, as GetSupportedVersions has them. Observed: the tables above are
// those that go with this one.
constexpr uint64_t INTERFACE_12 = 0x000C0050'006E0000;

struct Adapter;
struct CreateDevice { // D3D12DDIARG_CREATEDEVICE_0003
  void *runtime;
  uint32_t interface_, version;
  const KernelCallbacks *kernel;
  Device *device;
  const Callbacks *callbacks;
  uint32_t flags;
};
struct DeviceSize { // Observed
  uint32_t interface_, version;
};
struct GetCaps { // Observed
  uint32_t type;
  const void *info; // what exactly is asked, where a kind needs that
  void *data;
  uint32_t size; // of the data
};
// D3D12DDICAPS_TYPE. Observed, with the sizes of their structures. What these leave out we do not know,
// as WARP does not either of some: then the runtime takes it for a no.
enum Caps : uint32_t {
  MEMORY = 1002,
  ROW_LAYOUTS = 1003, // for one layout
  SHADER = 1004,
  ARCHITECTURE = 1005, // BOOL: draws in tiles
  OPTIONS = 1006,
  PIPELINE = 1007,     // 4: the highest D3D12DDI_3DPIPELINELEVEL
  ADDRESS_BITS = 1009, // 4: of one resource
  SHADER_MODELS = 1012,
  WORK_GRAPHS = 1013,     // 4: how far
  PAGE_TABLES = 1059,     // 4: where the processor may see pages that it must not
  TEXTURE_LAYOUTS = 1060, // five numbers of layouts that programs could name
  QUEUE_PRIORITY = 1062,  // BOOL: the driver has priorities of its own
  HARDWARE_SCHEDULING = 1067, // 4
  BATCHED_MARKERS = 1071,     // BOOL
  RELAXED_CASTING = 1077,     // BOOL
  LOOSE_ALIGNMENT = 1078,     // four BOOLs: pitches, elements of vertices, viewports upside down in y and z
  TEXTURE_OPERATIONS = 1079,  // two BOOLs: the advanced ones, multisampled targets that shaders write to
  LARGE_HEAPS = 1082,
  OPTIONS_0109 = 1087,     // 4
  EXECUTE_INDIRECT = 1088, // 4: a D3D12_EXECUTE_INDIRECT_TIER
  MODEL_6_8 = 1091,        // two BOOLs: comparing with gradient or bias, the first vertex and instance
};
struct MemoryCaps { // D3D12DDI_MEMORY_ARCHITECTURE_CAPS_0041
  uint32_t shared, io_coherent, cache_coherent, heap_serialization, resource_serialization;
};
struct ShaderCaps { // D3D12DDI_SHADER_CAPS_0084
  uint32_t min_precision, doubles, stencil_from_pixels, load_more_formats, ordered_views;
  uint32_t waves, fewest_lanes, most_lanes, all_lanes, int64, native_16_bit, atomic64_typed, atomic64_shared;
  uint32_t derivatives_in_mesh, wave_matrices, atomic64_heap;
};
struct Options { // D3D12DDI_D3D12_OPTIONS_DATA_0089
  uint32_t binding_tier, conservative_tier, tiled_tier, cross_node_tier, layer_anywhere, logic_operations, heap_tier, depth_bounds;
  uint32_t sample_positions_tier, copy_queue_timestamps, write_immediate_queues, view_instancing_tier, barycentrics;
  uint32_t reserved_buffer_placement, deterministic_swizzle, tiled_tier3_for_reading, render_pass_tier, ray_tracing_tier;
  uint32_t shading_rate_tier, shading_rate_per_primitive, more_shading_rates, shading_rate_tile, background_processing, mesh_tier;
  uint32_t feedback_tier, own_shader_cache, mesh_all_layers, shading_rate_sum, mesh_shading_rate, culled_primitives, barriers;
};
struct ShaderModels { // Observed: without room only the count is asked
  uint32_t *count;
  uint32_t *models; // D3D12DDI_SHADER_MODEL
};
struct LargeHeaps { // Observed
  uint32_t sample_counts_without_targets, samplers, samplers_with_static, views;
};
struct RowLayouts { // What these are for is taken from their values. Observed: the last of the four may be 256 at most
  struct Alignment {
    uint16_t largest_element, offset, row_pitch, depth_pitch;
  } first, second; // for larger elements, if there are any
  uint32_t flags;
};
static_assert(sizeof(RowLayouts) == 20 && sizeof(MemoryCaps) == 20 && sizeof(ShaderCaps) == 64 && sizeof(Options) == 124);

enum Table : uint32_t { DEVICE_TABLE = 0, COMMAND_LIST_TABLE = 1, COMMAND_QUEUE_TABLE = 2, TABLE_27 = 27 }; // D3D12DDI_TABLE_TYPE

struct AdapterTable { // D3D12DDI_ADAPTERFUNCS. The order is observed
  size_t (*device_size)(Adapter *, const DeviceSize *);
  Result (*create_device)(Adapter *, const CreateDevice *);
  Result (*close)(Adapter *);
  Result (*supported_versions)(Adapter *, uint32_t *count, uint64_t *versions); // without room only the count is asked
  Result (*get_caps)(Adapter *, const GetCaps *);
  Result (*optional_tables)(Adapter *, uint32_t *count, void *);
  Result (*fill_table)(Adapter *, uint32_t type, void *table, size_t size, uint32_t number, void *runtime_table);
  void (*destroy_device)(Device *);
};
struct OpenAdapter { // D3D12DDIARG_OPENADAPTER
  void *runtime;
  Adapter *adapter; // out
  const void *callbacks;
  AdapterTable *table;
};

} // namespace ddi
