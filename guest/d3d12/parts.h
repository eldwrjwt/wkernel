// Root signatures and pipelines as vkd3d-proton wants them, from the parts that a driver gets.
#pragma once
#include "api.h"
#include "shader.h"

struct ddi::RootSignature {
  ID3D12RootSignature *p;
};
struct ddi::Shader {
  std::vector<uint32_t> container;
  Stage stage;
  // Creating a shader cannot fail in the interface, so what makes one of this does instead.
  Result broken;
};
struct ddi::BlendState {
  D3D12_BLEND_DESC desc;
};
struct ddi::DepthStencilState {
  D3D12_DEPTH_STENCIL_DESC2 desc;
};
struct ddi::RasterizerState {
  D3D12_RASTERIZER_DESC2 desc;
};
struct ddi::ElementLayout {
  D3D12_INPUT_ELEMENT_DESC elements[D3D12_IA_VERTEX_INPUT_STRUCTURE_ELEMENT_COUNT];
  uint32_t count;
  ddi::Result broken; // as with a shader
};

D3D12_BLEND_DESC blend_desc(const ddi::Blend &);
D3D12_DEPTH_STENCIL_DESC2 depth_stencil_desc(const ddi::DepthStencil &);
D3D12_RASTERIZER_DESC2 rasterizer_desc(const ddi::Rasterizer &);

// Each gives null or what is wrong with the arguments, which come from a program. What is not wrong by
// itself may still be refused by vkd3d-proton: that is in `result`.
const char *fill_layout(const ddi::CreateElementLayout &, ddi::ElementLayout &);
const char *make_root_signature(ID3D12Device *, const ddi::CreateRootSignature &, ID3D12RootSignature **, HRESULT &result);
const char *make_pipeline(ID3D12Device2 *, const ddi::CreatePipelineState &, ID3D12PipelineState **, HRESULT &result);
