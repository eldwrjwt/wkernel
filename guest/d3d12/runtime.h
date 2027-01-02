// For draw_test: the scenes' way through the tables of the driver. It makes of a call of the API what
// Microsoft's runtime was seen to make of it, as far as the scenes need that.
#pragma once
#include "container_reader.h"
#include "core.h"
#include "scenes.h"

// X is the test's Driver, which has the tables and makes things with them.
template <class X> struct DriverWay {
  // The scenes only pass on a resource or a heap, so that these can stand in the place of the API's objects.
  struct Made {
    ddi::Heap *heap;
    ddi::Resource *resource;
    bool buffer;
    uint64_t at; // in the heap
  };
  static Made *of(ID3D12Resource *r) { return reinterpret_cast<Made *>(r); }
  static ddi::Resource *resource_of(ID3D12Resource *r) { return r ? of(r)->resource : nullptr; }
  static ddi::DescriptorHeap *of(ID3D12DescriptorHeap *h) { return reinterpret_cast<ddi::DescriptorHeap *>(h); }

  // What goes into the table of a device, and then of a list.
  struct Views {
    X &x;
    void CreateShaderResourceView(ID3D12Resource *r, const D3D12_SHADER_RESOURCE_VIEW_DESC *v, D3D12_CPU_DESCRIPTOR_HANDLE at) {
      ddi::CreateShaderResourceView c = {};
      c.resource = resource_of(r), c.format = v->Format, c.components = v->Shader4ComponentMapping;
      switch (v->ViewDimension) {
      case D3D12_SRV_DIMENSION_BUFFER: c.type = ddi::BUFFER, c.buffer = {v->Buffer.FirstElement, v->Buffer.NumElements, v->Buffer.StructureByteStride, v->Buffer.Flags}; break;
      case D3D12_SRV_DIMENSION_TEXTURE1D: c.type = ddi::IMAGE_1D, c.line = {v->Texture1D.MostDetailedMip, 0, v->Texture1D.MipLevels, 1, v->Texture1D.ResourceMinLODClamp}; break;
      case D3D12_SRV_DIMENSION_TEXTURE1DARRAY: {
        auto &a = v->Texture1DArray;
        c.type = ddi::IMAGE_1D, c.line = {a.MostDetailedMip, a.FirstArraySlice, a.MipLevels, a.ArraySize, a.ResourceMinLODClamp};
        break;
      }
      case D3D12_SRV_DIMENSION_TEXTURE2D: c.type = ddi::IMAGE_2D, c.image = {v->Texture2D.MostDetailedMip, 0, v->Texture2D.MipLevels, 1, v->Texture2D.PlaneSlice, v->Texture2D.ResourceMinLODClamp}; break;
      case D3D12_SRV_DIMENSION_TEXTURE2DARRAY: {
        auto &a = v->Texture2DArray;
        c.type = ddi::IMAGE_2D, c.image = {a.MostDetailedMip, a.FirstArraySlice, a.MipLevels, a.ArraySize, a.PlaneSlice, a.ResourceMinLODClamp};
        break;
      }
      case D3D12_SRV_DIMENSION_TEXTURE3D: c.type = ddi::IMAGE_3D, c.volume = {v->Texture3D.MostDetailedMip, v->Texture3D.MipLevels, v->Texture3D.ResourceMinLODClamp}; break;
      case D3D12_SRV_DIMENSION_TEXTURECUBE: c.type = ddi::CUBE, c.cube = {v->TextureCube.MostDetailedMip, v->TextureCube.MipLevels, 0, 1, v->TextureCube.ResourceMinLODClamp}; break;
      case D3D12_SRV_DIMENSION_TEXTURECUBEARRAY: {
        auto &a = v->TextureCubeArray;
        c.type = ddi::CUBE, c.cube = {a.MostDetailedMip, a.MipLevels, a.First2DArrayFace, a.NumCubes, a.ResourceMinLODClamp};
        break;
      }
      default: printf("FAILED: a view that no scene had before\n"), exit(1);
      }
      x.t.create_shader_resource_view(x.d, &c, at.ptr);
    }
    void CreateRenderTargetView(ID3D12Resource *r, const D3D12_RENDER_TARGET_VIEW_DESC *v, D3D12_CPU_DESCRIPTOR_HANDLE at) {
      ddi::CreateRenderTargetView c = {resource_of(r), uint32_t(v->Format), ddi::IMAGE_2D, {v->Texture2D.MipSlice, {0, 1}, v->Texture2D.PlaneSlice}};
      x.t.create_render_target_view(x.d, &c, at.ptr);
    }
    void CreateUnorderedAccessView(ID3D12Resource *r, ID3D12Resource *counter, const D3D12_UNORDERED_ACCESS_VIEW_DESC *v, D3D12_CPU_DESCRIPTOR_HANDLE at) {
      ddi::CreateUnorderedAccessView c = {};
      c.resource = resource_of(r), c.format = v->Format;
      switch (v->ViewDimension) {
      case D3D12_UAV_DIMENSION_BUFFER: {
        auto &b = v->Buffer;
        c.type = ddi::BUFFER, c.buffer = {resource_of(counter), b.FirstElement, b.NumElements, b.StructureByteStride, b.CounterOffsetInBytes, b.Flags};
        break;
      }
      case D3D12_UAV_DIMENSION_TEXTURE2D: c.type = ddi::IMAGE_2D, c.image = {v->Texture2D.MipSlice, {0, 1}, v->Texture2D.PlaneSlice}; break;
      case D3D12_UAV_DIMENSION_TEXTURE2DARRAY: {
        auto &a = v->Texture2DArray;
        c.type = ddi::IMAGE_2D, c.image = {a.MipSlice, {a.FirstArraySlice, a.ArraySize}, a.PlaneSlice};
        break;
      }
      case D3D12_UAV_DIMENSION_TEXTURE3D: c.type = ddi::IMAGE_3D, c.image = {v->Texture3D.MipSlice, {v->Texture3D.FirstWSlice, v->Texture3D.WSize}, 0}; break;
      default: printf("FAILED: a view that no scene had before\n"), exit(1);
      }
      x.t.create_unordered_access_view(x.d, &c, at.ptr);
    }
    void CreateDepthStencilView(ID3D12Resource *r, const D3D12_DEPTH_STENCIL_VIEW_DESC *v, D3D12_CPU_DESCRIPTOR_HANDLE at) {
      ddi::CreateDepthStencilView c = {resource_of(r), uint32_t(v->Format), ddi::IMAGE_2D, uint32_t(v->Flags), v->Texture2D.MipSlice, {0, 1}};
      if (v->ViewDimension == D3D12_DSV_DIMENSION_TEXTURE2DARRAY) c.slices = {v->Texture2DArray.FirstArraySlice, v->Texture2DArray.ArraySize};
      x.t.create_depth_stencil_view(x.d, &c, at.ptr);
    }
    void CreateConstantBufferView(const D3D12_CONSTANT_BUFFER_VIEW_DESC *v, D3D12_CPU_DESCRIPTOR_HANDLE at) {
      ddi::ConstantBufferView c = {v->BufferLocation, v->SizeInBytes};
      x.t.create_constant_buffer_view(x.d, &c, at.ptr);
    }
    void CreateSampler(const D3D12_SAMPLER_DESC *v, D3D12_CPU_DESCRIPTOR_HANDLE at) {
      ddi::Sampler s = {uint32_t(v->Filter), {uint32_t(v->AddressU), uint32_t(v->AddressV), uint32_t(v->AddressW)}, v->MipLODBias, v->MaxAnisotropy, uint32_t(v->ComparisonFunc), {}, v->MinLOD, v->MaxLOD, 0};
      memcpy(s.border, v->BorderColor, sizeof s.border);
      ddi::CreateSampler c = {&s};
      x.t.create_sampler(x.d, &c, at.ptr);
    }
    void CopyDescriptors(UINT to_count, const D3D12_CPU_DESCRIPTOR_HANDLE *to, const UINT *to_sizes, UINT from_count, const D3D12_CPU_DESCRIPTOR_HANDLE *from, const UINT *from_sizes,
                         D3D12_DESCRIPTOR_HEAP_TYPE type) {
      x.t.copy_descriptors(x.d, to_count, &to->ptr, to_sizes, from_count, &from->ptr, from_sizes, type);
    }
    void CopyDescriptorsSimple(UINT count, D3D12_CPU_DESCRIPTOR_HANDLE to, D3D12_CPU_DESCRIPTOR_HANDLE from, D3D12_DESCRIPTOR_HEAP_TYPE type) {
      x.t.copy_descriptors_simple(x.d, count, to.ptr, from.ptr, type);
    }
  };

  struct List {
    X &x;
    ddi::CommandList *l;
    void CopyTextureRegion(const D3D12_TEXTURE_COPY_LOCATION *to, UINT tx, UINT ty, UINT tz, const D3D12_TEXTURE_COPY_LOCATION *from, const D3D12_BOX *box) {
      ddi::Footprint prints[2];
      ddi::Placement places[2];
      ddi::Arrangement as[2];
      const D3D12_TEXTURE_COPY_LOCATION *both[] = {to, from};
      for (int i = 0; i < 2; i++) {
        places[i] = {resource_of(both[i]->pResource), {0}}, as[i] = {0x40, nullptr};
        if (both[i]->Type == D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT) {
          const D3D12_SUBRESOURCE_FOOTPRINT &f = both[i]->PlacedFootprint.Footprint;
          prints[i] = {uint32_t(f.Format), f.Width, f.Height, f.Depth, f.RowPitch, f.RowPitch * f.Height * f.Depth};
          places[i].offset = both[i]->PlacedFootprint.Offset, as[i] = {ddi::ROWS, prints + i};
        } else {
          places[i].subresource = both[i]->SubresourceIndex;
        }
      }
      ddi::Box part;
      if (box) memcpy(&part, box, sizeof part);
      x.c.copy_texture_region(l, places, as, tx, ty, tz, places + 1, as + 1, box ? &part : nullptr);
    }
    void CopyResource(ID3D12Resource *to, ID3D12Resource *from) { x.c.copy_resource(l, resource_of(to), resource_of(from)); }
    void CopyBufferRegion(ID3D12Resource *to, UINT64 at, ID3D12Resource *from, UINT64 from_at, UINT64 size) {
      ddi::Placement t = {resource_of(to), {at}}, f = {resource_of(from), {from_at}};
      x.c.copy_buffer_region(l, &t, &f, size);
    }
    void ResolveSubresource(ID3D12Resource *to, UINT i, ID3D12Resource *from, UINT k, DXGI_FORMAT format) { x.c.resolve(l, resource_of(to), i, resource_of(from), k, format); }
    void ResolveSubresourceRegion(ID3D12Resource *to, UINT i, UINT tx, UINT ty, ID3D12Resource *from, UINT k, const D3D12_RECT *r, DXGI_FORMAT format, D3D12_RESOLVE_MODE mode) {
      x.c.resolve_region(l, resource_of(to), i, tx, ty, resource_of(from), k, reinterpret_cast<const ddi::Rect *>(r), format, mode);
    }
    void ExecuteBundle(List *bundle) { x.c.execute_bundle(l, bundle->l); }
    void ExecuteIndirect(ID3D12CommandSignature *s, UINT most, ID3D12Resource *arguments, uint64_t at, ID3D12Resource *count, uint64_t count_at) {
      ddi::Placement a = {resource_of(arguments), {at}}, n = {resource_of(count), {count_at}};
      x.c.execute_indirect(l, reinterpret_cast<ddi::CommandSignature *>(s), most, &a, &n);
    }
    void BeginQuery(ID3D12QueryHeap *h, D3D12_QUERY_TYPE type, UINT i) { x.c.begin_query(l, reinterpret_cast<ddi::QueryHeap *>(h), type, i); }
    void EndQuery(ID3D12QueryHeap *h, D3D12_QUERY_TYPE type, UINT i) { x.c.end_query(l, reinterpret_cast<ddi::QueryHeap *>(h), type, i); }
    void ResolveQueryData(ID3D12QueryHeap *h, D3D12_QUERY_TYPE type, UINT first, UINT count, ID3D12Resource *to, uint64_t offset) {
      x.c.resolve_query_data(l, reinterpret_cast<ddi::QueryHeap *>(h), type, first, count, resource_of(to), offset);
    }
    void SetPredication(ID3D12Resource *r, uint64_t offset, D3D12_PREDICATION_OP op) { x.c.set_predication(l, resource_of(r), offset, op); }
    void DiscardResource(ID3D12Resource *r, const D3D12_DISCARD_REGION *region) { x.c.discard(l, resource_of(r), region); }
    void WriteBufferImmediate(UINT count, const D3D12_WRITEBUFFERIMMEDIATE_PARAMETER *what, const D3D12_WRITEBUFFERIMMEDIATE_MODE *modes) { x.c.write_immediate(l, count, what, modes); }
    // What the runtime makes of each state. Observed.
    struct State {
      uint32_t state, sync, access, layout;
    };
    static State state(D3D12_RESOURCE_STATES s) {
      static constexpr State ALL[] = {{D3D12_RESOURCE_STATE_COMMON, 1, 0, 0},
                                      {D3D12_RESOURCE_STATE_COPY_DEST, 0x200, 0x400, ddi::FROM_COPY_DEST},
                                      {D3D12_RESOURCE_STATE_COPY_SOURCE, 0x200, 0x800, ddi::FROM_COPY_SOURCE},
                                      {D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE, 0x10, 0x80, ddi::FROM_PIXEL_RESOURCE},
                                      {D3D12_RESOURCE_STATE_NON_PIXEL_SHADER_RESOURCE, 0x188, 0x80, ddi::FROM_OTHER_RESOURCE},
                                      {D3D12_RESOURCE_STATE_UNORDERED_ACCESS, 0x9000, 0x10, 3},
                                      {D3D12_RESOURCE_STATE_DEPTH_WRITE, 0x20, 0x20, 4},
                                      {uint32_t(D3D12_RESOURCE_STATE_DEPTH_READ) | uint32_t(D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE), 0x30, 0xc0, 0x13},
                                      {D3D12_RESOURCE_STATE_PREDICATION, 0x800, 0x200, ~0u}, // and for indirect arguments
                                      {D3D12_RESOURCE_STATE_RESOLVE_DEST, 0x400, 0x1000, 10},
                                      {D3D12_RESOURCE_STATE_RESOLVE_SOURCE, 0x400, 0x2000, 9},
                                      {D3D12_RESOURCE_STATE_RENDER_TARGET, 0x40, 8, 2}};
      for (auto &a : ALL)
        if (a.state == uint32_t(s)) return a;
      printf("FAILED: a state that no scene had before\n"), exit(1);
    }
    void ResourceBarrier(UINT count, const D3D12_RESOURCE_BARRIER *b) {
      std::vector<ddi::Barrier> all(count);
      // Observed: buffers are said to be written to by ray tracing too.
      constexpr uint32_t BUFFER_SYNC = 0x180D000, BUFFER_ACCESS = 0xC010;
      for (UINT i = 0; i < count; i++) {
        if (b[i].Type == D3D12_RESOURCE_BARRIER_TYPE_ALIASING) {
          all[i].type = ddi::Barrier::GLOBAL, all[i].buffer = {1, 1, 0, 0, nullptr};
          continue;
        }
        bool change = b[i].Type == D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
        ID3D12Resource *r = change ? b[i].Transition.pResource : b[i].UAV.pResource;
        if (!r || of(r)->buffer) {
          ddi::BufferBarrier &o = all[i].buffer;
          o = {BUFFER_SYNC, BUFFER_SYNC, BUFFER_ACCESS, BUFFER_ACCESS, resource_of(r)};
          if (change) {
            State from = state(b[i].Transition.StateBefore), to = state(b[i].Transition.StateAfter);
            if (from.access != 0x10) o.sync_before = from.sync;
            if (to.access != 0x10) o.sync_after = to.sync;
            o.access_before = from.access, o.access_after = to.access;
          }
          all[i].type = r ? ddi::Barrier::BUFFER : ddi::Barrier::GLOBAL;
          continue;
        }
        State from = state(change ? b[i].Transition.StateBefore : D3D12_RESOURCE_STATE_UNORDERED_ACCESS);
        State to = change ? state(b[i].Transition.StateAfter) : from;
        all[i].type = ddi::Barrier::TEXTURE;
        all[i].texture = {from.sync, to.sync, from.access, to.access, from.layout, to.layout, resource_of(r), change ? b[i].Transition.Subresource : ~0u, 0, 0, 0, 0, 0, 0};
      }
      x.c.barrier(l, count, all.data());
    }
    void OMSetRenderTargets(UINT count, const D3D12_CPU_DESCRIPTOR_HANDLE *targets, BOOL in_a_row, const D3D12_CPU_DESCRIPTOR_HANDLE *depth) {
      x.c.set_render_targets(l, count, targets ? &targets->ptr : nullptr, in_a_row, depth ? &depth->ptr : nullptr);
    }
    void ClearRenderTargetView(D3D12_CPU_DESCRIPTOR_HANDLE v, const float *color, UINT count, const D3D12_RECT *r) { x.c.clear_render_target(l, v.ptr, color, count, reinterpret_cast<const ddi::Rect *>(r)); }
    void ClearDepthStencilView(D3D12_CPU_DESCRIPTOR_HANDLE v, D3D12_CLEAR_FLAGS flags, float depth, UINT8 stencil, UINT count, const D3D12_RECT *r) {
      x.c.clear_depth_stencil(l, v.ptr, flags, depth, stencil, count, reinterpret_cast<const ddi::Rect *>(r));
    }
    void OMSetStencilRef(UINT value) { x.c.set_stencil_ref(l, value); }
    void RSSetViewports(UINT count, const D3D12_VIEWPORT *v) { x.c.set_viewports(l, count, reinterpret_cast<const ddi::Viewport *>(v)); }
    void RSSetScissorRects(UINT count, const D3D12_RECT *r) { x.c.set_scissors(l, count, reinterpret_cast<const ddi::Rect *>(r)); }
    void IASetPrimitiveTopology(D3D12_PRIMITIVE_TOPOLOGY t) { x.c.set_topology(l, t); }
    void SetPipelineState(ID3D12PipelineState *p) { x.c.set_pipeline_state(l, reinterpret_cast<ddi::PipelineState *>(p)); }
    void SetDescriptorHeaps(UINT count, ID3D12DescriptorHeap *const *h) { x.c.set_descriptor_heaps(l, count, reinterpret_cast<ddi::DescriptorHeap *const *>(h)); }
    void SetGraphicsRootSignature(ID3D12RootSignature *r) { x.c.set_graphics_root_signature(l, reinterpret_cast<ddi::RootSignature *>(r)); }
    void SetGraphicsRootDescriptorTable(UINT p, D3D12_GPU_DESCRIPTOR_HANDLE g) { x.c.set_graphics_table(l, p, g.ptr); }
    void SetGraphicsRootConstantBufferView(UINT p, uint64_t a) { x.c.set_graphics_constant_buffer(l, p, a); }
    void SetGraphicsRootShaderResourceView(UINT p, uint64_t a) { x.c.set_graphics_shader_resource(l, p, a); }
    void SetGraphicsRoot32BitConstant(UINT p, UINT value, UINT at) { x.c.set_graphics_constant(l, p, value, at); }
    void SetComputeRootSignature(ID3D12RootSignature *r) { x.c.set_compute_root_signature(l, reinterpret_cast<ddi::RootSignature *>(r)); }
    void SetComputeRootDescriptorTable(UINT p, D3D12_GPU_DESCRIPTOR_HANDLE g) { x.c.set_compute_table(l, p, g.ptr); }
    void SetComputeRootConstantBufferView(UINT p, uint64_t a) { x.c.set_compute_constant_buffer(l, p, a); }
    void SetComputeRootShaderResourceView(UINT p, uint64_t a) { x.c.set_compute_shader_resource(l, p, a); }
    void SetComputeRootUnorderedAccessView(UINT p, uint64_t a) { x.c.set_compute_unordered_access(l, p, a); }
    void SetComputeRoot32BitConstant(UINT p, UINT value, UINT at) { x.c.set_compute_constant(l, p, value, at); }
    void SetComputeRoot32BitConstants(UINT p, UINT count, const void *values, UINT at) { x.c.set_compute_constants(l, p, count, values, at); }
    void Dispatch(UINT a, UINT b, UINT c) { x.c.dispatch(l, a, b, c); }
    void ClearUnorderedAccessViewUint(D3D12_GPU_DESCRIPTOR_HANDLE g, D3D12_CPU_DESCRIPTOR_HANDLE c, ID3D12Resource *r, const UINT *values, UINT count, const D3D12_RECT *rects) {
      x.c.clear_unordered_uint(l, g.ptr, c.ptr, resource_of(r), values, count, reinterpret_cast<const ddi::Rect *>(rects));
    }
    void ClearUnorderedAccessViewFloat(D3D12_GPU_DESCRIPTOR_HANDLE g, D3D12_CPU_DESCRIPTOR_HANDLE c, ID3D12Resource *r, const float *values, UINT count, const D3D12_RECT *rects) {
      x.c.clear_unordered_float(l, g.ptr, c.ptr, resource_of(r), values, count, reinterpret_cast<const ddi::Rect *>(rects));
    }
    void IASetVertexBuffers(UINT first, UINT count, const D3D12_VERTEX_BUFFER_VIEW *v) { x.c.set_vertex_buffers(l, first, count, reinterpret_cast<const ddi::VertexBufferView *>(v)); }
    void IASetIndexBuffer(const D3D12_INDEX_BUFFER_VIEW *v) { x.c.set_index_buffer(l, reinterpret_cast<const ddi::IndexBufferView *>(v)); }
    void DrawIndexedInstanced(UINT indices, UINT instances, UINT first, INT add, UINT first_instance) { x.c.draw_indexed(l, indices, instances, first, add, first_instance); }
    void DrawInstanced(UINT vertices, UINT instances, UINT first, UINT first_instance) { x.c.draw(l, vertices, instances, first, first_instance); }
  };

  X &x;
  Views views;
  List list;
  Views *d = &views;
  List *l = &list;
  ddi::CommandQueue *q;

  explicit DriverWay(X &driver) : x(driver), views{driver}, list{driver, nullptr} {
    auto &t = x.t;
    constexpr uint32_t ALL = ddi::QUEUE_3D | ddi::QUEUE_COMPUTE | ddi::QUEUE_COPY;
    q = x.make(ddi::CreateCommandQueue{ALL, 1, 0, nullptr}, t.command_queue_size, t.create_command_queue, t.destroy_command_queue);
    auto *pool = x.make(ddi::CreateCommandPool{0}, t.command_pool_size, t.create_command_pool, t.destroy_command_pool);
    auto *recorder = x.make(ddi::CreateCommandRecorder{ALL, 0}, t.command_recorder_size, t.create_command_recorder, t.destroy_command_recorder);
    list.l = x.make(ddi::CreateCommandList{ddi::CreateCommandList::DIRECT, ALL, 0, 0, 1}, t.command_list_size, t.create_command_list, t.destroy_command_list);
    t.set_command_pool(x.d, recorder, pool);
    ddi::ResetCommandList with = {recorder};
    x.c.reset(list.l, &with);
    x.defaults(list.l);
  }
  static ddi::CreateResource described(const D3D12_RESOURCE_DESC &desc, uint32_t layout) {
    ddi::CreateResource c = {};
    bool buffer = desc.Dimension == D3D12_RESOURCE_DIMENSION_BUFFER;
    c.type = desc.Dimension, c.width = desc.Width, c.height = desc.Height, c.depth_or_slices = desc.DepthOrArraySize, c.mips = desc.MipLevels;
    c.format = desc.Format, c.samples = desc.SampleDesc.Count, c.layout = 1;
    bool target = desc.Flags & D3D12_RESOURCE_FLAG_ALLOW_RENDER_TARGET;
    c.flags = ddi::READ_BY_SHADERS | (desc.Flags & D3D12_RESOURCE_FLAG_ALLOW_DEPTH_STENCIL ? ddi::DEPTH_STENCIL : 0) | (target ? ddi::RENDER_TARGET : 0) | (buffer || desc.Flags & D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS ? ddi::UNORDERED : 0);
    c.barrier_layout = layout;
    return c;
  }
  static uint32_t layout(D3D12_RESOURCE_STATES s) { return s == D3D12_RESOURCE_STATE_GENERIC_READ ? 31 : List::state(s).layout; }
  Made *keep(const Made &m) {
    auto *made = new Made(m);
    x.all.push_back([=] { delete made; });
    return made;
  }
  Made *resource(D3D12_HEAP_TYPE where, const ddi::CreateResource &c, const D3D12_CLEAR_VALUE *clear) {
    auto m = x.resource(c, where == D3D12_HEAP_TYPE_DEFAULT ? ddi::NOT_AVAILABLE : ddi::WRITE_BACK, reinterpret_cast<const ddi::ClearValue *>(clear));
    return keep({m.heap, m.resource, c.type == D3D12_RESOURCE_DIMENSION_BUFFER, 0});
  }
  ID3D12Resource *resource(D3D12_HEAP_TYPE where, const D3D12_RESOURCE_DESC &desc, D3D12_RESOURCE_STATES state, const D3D12_CLEAR_VALUE *clear = nullptr) {
    return reinterpret_cast<ID3D12Resource *>(resource(where, described(desc, layout(state)), clear));
  }
  // The runtime makes a heap with a buffer as large as itself, and names that as the place of what goes into it.
  ID3D12Heap *memory(D3D12_HEAP_TYPE where, uint64_t size) { return reinterpret_cast<ID3D12Heap *>(resource(where, described(scenes::buffer_desc(size), 0), nullptr)); }
  ID3D12Resource *placed(ID3D12Heap *in, uint64_t at, const D3D12_RESOURCE_DESC &desc, D3D12_RESOURCE_STATES state) {
    auto *whole = reinterpret_cast<Made *>(in);
    ddi::CreateResource c = described(desc, layout(state));
    c.reuse = {whole->resource, {at}};
    return reinterpret_cast<ID3D12Resource *>(keep({whole->heap, x.placed(c, desc.Alignment ? uint32_t(desc.Alignment) : 65536), c.type == D3D12_RESOURCE_DIMENSION_BUFFER, at}));
  }
  void *map(ID3D12Resource *r) {
    void *p;
    return scenes::must("map", x.t.map_heap(x.d, of(r)->heap, &p)), static_cast<char *>(p) + of(r)->at;
  }
  void unmap(ID3D12Resource *r) { x.t.unmap_heap(x.d, of(r)->heap); }
  uint64_t address(ID3D12Resource *r) { return x.t.resource_address(x.d, of(r)->resource); }
  ID3D12DescriptorHeap *heap(D3D12_DESCRIPTOR_HEAP_TYPE type, uint32_t count, bool visible) {
    ddi::CreateDescriptorHeap c = {uint32_t(type), count, 1u | (visible ? ddi::SHADER_VISIBLE : 0), 1};
    return reinterpret_cast<ID3D12DescriptorHeap *>(x.make(c, x.t.descriptor_heap_size, x.t.create_descriptor_heap, x.t.destroy_descriptor_heap));
  }
  ID3D12QueryHeap *queries(D3D12_QUERY_HEAP_TYPE type, uint32_t count) {
    return reinterpret_cast<ID3D12QueryHeap *>(x.make(ddi::CreateQueryHeap{uint32_t(type), count, 1}, x.t.query_heap_size, x.t.create_query_heap, x.t.destroy_query_heap));
  }
  ID3D12CommandSignature *signature(uint32_t stride, const D3D12_INDIRECT_ARGUMENT_DESC &argument) {
    ddi::CreateCommandSignature c = {stride, 1, reinterpret_cast<const ddi::IndirectArgument *>(&argument), nullptr, 1};
    return reinterpret_cast<ID3D12CommandSignature *>(x.make(c, x.t.command_signature_size, x.t.create_command_signature, x.t.destroy_command_signature));
  }
  ID3D12CommandSignature *changing(uint32_t stride, uint32_t count, const D3D12_INDIRECT_ARGUMENT_DESC *arguments, ID3D12RootSignature *root) {
    ddi::CreateCommandSignature c = {stride, count, reinterpret_cast<const ddi::IndirectArgument *>(arguments), reinterpret_cast<ddi::RootSignature *>(root), 1};
    auto *s = x.template memory<ddi::CommandSignature>(x.t.command_signature_size(x.d, &c));
    ddi::Result r = x.t.create_command_signature(x.d, &c, s);
    if (r >= 0) return x.destroy(s, x.t.destroy_command_signature), reinterpret_cast<ID3D12CommandSignature *>(s);
    if (r != ddi::OUT_OF_MEMORY) printf("FAILED: indirect arguments: %08x\n", unsigned(r)), exit(1);
    return x.t.destroy_command_signature(x.d, s), free(s), nullptr;
  }
  D3D12_CPU_DESCRIPTOR_HANDLE cpu(ID3D12DescriptorHeap *h, D3D12_DESCRIPTOR_HEAP_TYPE type, uint32_t i) { return {x.t.cpu_descriptor_start(x.d, of(h)) + i * x.t.descriptor_size(x.d, type)}; }
  D3D12_GPU_DESCRIPTOR_HANDLE gpu(ID3D12DescriptorHeap *h, D3D12_DESCRIPTOR_HEAP_TYPE type, uint32_t i) { return {x.t.gpu_descriptor_start(x.d, of(h)) + i * x.t.descriptor_size(x.d, type)}; }

  ID3D12RootSignature *root(const D3D12_ROOT_SIGNATURE_DESC &desc) {
    std::vector<std::vector<ddi::Range>> ranges(desc.NumParameters);
    std::vector<ddi::RootParameter> all(desc.NumParameters);
    for (UINT i = 0; i < desc.NumParameters; i++) {
      const D3D12_ROOT_PARAMETER &p = desc.pParameters[i];
      all[i].type = ddi::RootParameter::Type(p.ParameterType), all[i].visibility = p.ShaderVisibility;
      // What may change after it was set is said to do so: the old version of root signatures promises nothing.
      if (p.ParameterType == D3D12_ROOT_PARAMETER_TYPE_DESCRIPTOR_TABLE) {
        for (UINT k = 0; k < p.DescriptorTable.NumDescriptorRanges; k++) {
          const D3D12_DESCRIPTOR_RANGE &r = p.DescriptorTable.pDescriptorRanges[k];
          ranges[i].push_back({uint32_t(r.RangeType), r.NumDescriptors, r.BaseShaderRegister, r.RegisterSpace, r.RangeType == D3D12_DESCRIPTOR_RANGE_TYPE_SAMPLER ? 1u : 3u, r.OffsetInDescriptorsFromTableStart});
        }
        all[i].table = {uint32_t(ranges[i].size()), ranges[i].data()};
      } else if (p.ParameterType == D3D12_ROOT_PARAMETER_TYPE_32BIT_CONSTANTS) {
        all[i].constants = {p.Constants.ShaderRegister, p.Constants.RegisterSpace, p.Constants.Num32BitValues};
      } else {
        all[i].descriptor = {p.Descriptor.ShaderRegister, p.Descriptor.RegisterSpace, 2};
      }
    }
    std::vector<ddi::StaticSampler> samplers;
    for (UINT i = 0; i < desc.NumStaticSamplers; i++) {
      samplers.push_back({});
      static_assert(offsetof(ddi::StaticSampler, flags) == sizeof(D3D12_STATIC_SAMPLER_DESC));
      memcpy(&samplers.back(), desc.pStaticSamplers + i, sizeof(D3D12_STATIC_SAMPLER_DESC));
    }
    ddi::RootSignatureDesc made = {desc.NumParameters, all.data(), desc.NumStaticSamplers, samplers.data(), uint32_t(desc.Flags)};
    return reinterpret_cast<ID3D12RootSignature *>(
        x.make(ddi::CreateRootSignature{ddi::ROOT_SIGNATURE_1_2, &made, 1}, x.t.root_signature_size, x.t.create_root_signature, x.t.destroy_root_signature));
  }
  ID3D12PipelineState *pipeline(const D3D12_GRAPHICS_PIPELINE_STATE_DESC &desc) {
    auto &t = x.t;
    auto *root = reinterpret_cast<ddi::RootSignature *>(desc.pRootSignature);
    ddi::CreatePipelineState p = x.parts(root, false, false);
    ddi::Blend blend = {};
    static_assert(sizeof blend.targets == sizeof desc.BlendState.RenderTarget);
    memcpy(blend.targets, desc.BlendState.RenderTarget, sizeof blend.targets);
    p.blend = x.make(blend, t.blend_state_size, t.create_blend_state, t.destroy_blend_state);
    if (desc.DSVFormat) {
      auto &z = desc.DepthStencilState;
      auto face = [](const D3D12_DEPTH_STENCILOP_DESC &f) { return ddi::DepthStencil::Face{uint32_t(f.StencilFailOp), uint32_t(f.StencilDepthFailOp), uint32_t(f.StencilPassOp), uint32_t(f.StencilFunc)}; };
      ddi::DepthStencil s = {uint32_t(z.DepthEnable), uint32_t(z.DepthWriteMask), uint32_t(z.DepthFunc), uint32_t(z.StencilEnable), 1, 1, z.StencilReadMask, z.StencilWriteMask,
                             face(z.FrontFace), face(z.BackFace), {}, 0, z.StencilReadMask, z.StencilWriteMask};
      p.depth_stencil = x.make(s, t.depth_stencil_state_size, t.create_depth_stencil_state, t.destroy_depth_stencil_state);
    }
    p.target_count = desc.NumRenderTargets, p.target_formats[0] = desc.RTVFormats[0], p.depth_format = desc.DSVFormat;
    // The compiler gives each element a register, in their order.
    std::vector<ddi::InputElement> elements;
    for (UINT i = 0; i < desc.InputLayout.NumElements; i++) {
      const D3D12_INPUT_ELEMENT_DESC &e = desc.InputLayout.pInputElementDescs[i];
      elements.push_back({e.InputSlot, e.AlignedByteOffset, uint32_t(e.Format), uint32_t(e.InputSlotClass), e.InstanceDataStepRate, i});
    }
    p.samples = desc.SampleDesc.Count;
    p.strip_cut = desc.IBStripCutValue;
    p.layout = x.make(ddi::CreateElementLayout{elements.data(), uint32_t(elements.size())}, t.element_layout_size, t.create_element_layout, t.destroy_element_layout);
    p.vertex = x.shader(static_cast<const unsigned char *>(desc.VS.pShaderBytecode), root, t.create_vertex_shader);
    if (desc.PS.pShaderBytecode) p.pixel = x.shader(static_cast<const unsigned char *>(desc.PS.pShaderBytecode), root, t.create_pixel_shader);
    return reinterpret_cast<ID3D12PipelineState *>(x.make(p, t.pipeline_state_size, t.create_pipeline_state, t.destroy_pipeline_state));
  }
  ID3D12PipelineState *pipeline(const D3D12_COMPUTE_PIPELINE_STATE_DESC &desc) {
    auto &t = x.t;
    ddi::CreatePipelineState p = {};
    p.root = reinterpret_cast<ddi::RootSignature *>(desc.pRootSignature);
    p.compute = x.shader(static_cast<const unsigned char *>(desc.CS.pShaderBytecode), p.root, t.create_compute_shader);
    return reinterpret_cast<ID3D12PipelineState *>(x.make(p, t.pipeline_state_size, t.create_pipeline_state, t.destroy_pipeline_state));
  }
  List *bundle(auto record) {
    auto &t = x.t;
    constexpr uint32_t ALL = ddi::QUEUE_3D | ddi::QUEUE_COMPUTE | ddi::QUEUE_COPY;
    auto *pool = x.make(ddi::CreateCommandPool{0}, t.command_pool_size, t.create_command_pool, t.destroy_command_pool);
    auto *recorder = x.make(ddi::CreateCommandRecorder{ALL, 0}, t.command_recorder_size, t.create_command_recorder, t.destroy_command_recorder);
    auto *b = new List{x, x.make(ddi::CreateCommandList{ddi::CreateCommandList::BUNDLE, ALL, 0, 0, 1}, t.command_list_size, t.create_command_list, t.destroy_command_list)};
    x.all.push_back([=] { delete b; });
    t.set_command_pool(x.d, recorder, pool);
    ddi::ResetCommandList with = {recorder};
    x.c.reset(b->l, &with);
    x.c.set_pipeline_state(b->l, nullptr), x.c.set_topology(b->l, 0), x.c.set_descriptor_heaps(b->l, 0, nullptr);
    record(b);
    return x.c.close(b->l), b;
  }
  void run() {
    x.c.close(list.l);
    x.u.execute(q, 1, &list.l);
    x.wait(q);
  }
};
