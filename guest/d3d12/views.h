// What a view says, in the words of the API. The interface does not say all that the API would: whether a
// view was one of an array, and whether the image has samples, is taken from the resource.
#pragma once
#include "api.h"
#include "ddi.h"

struct Viewed {
  bool multisampled, array, cubes; // cubes: more slices than one has
};

// Each gives false for a kind of resource that it does not know.
bool shader_resource_desc(const ddi::CreateShaderResourceView &, Viewed, D3D12_SHADER_RESOURCE_VIEW_DESC &);
bool unordered_access_desc(const ddi::CreateUnorderedAccessView &, Viewed, D3D12_UNORDERED_ACCESS_VIEW_DESC &);
bool depth_stencil_desc(const ddi::CreateDepthStencilView &, Viewed, D3D12_DEPTH_STENCIL_VIEW_DESC &);
bool render_target_desc(const ddi::CreateRenderTargetView &, Viewed, D3D12_RENDER_TARGET_VIEW_DESC &);
