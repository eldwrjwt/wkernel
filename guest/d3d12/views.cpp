#include "views.h"

using namespace ddi;

namespace {
// A view of one slice of an array stays one of an array, which a shader may also read as a single image.
bool is_array(const Viewed &r, const Slices &s) { return r.array || s.first_slice || s.slices != 1; }
}

bool shader_resource_desc(const CreateShaderResourceView &c, Viewed r, D3D12_SHADER_RESOURCE_VIEW_DESC &v) {
  v = {};
  v.Format = DXGI_FORMAT(c.format);
  v.Shader4ComponentMapping = c.components;
  switch (c.type) {
  case BUFFER:
    v.ViewDimension = D3D12_SRV_DIMENSION_BUFFER;
    v.Buffer = {c.buffer.first, c.buffer.count, c.buffer.stride, D3D12_BUFFER_SRV_FLAGS(c.buffer.flags)};
    return true;
  case IMAGE_1D:
    if (is_array(r, {c.line.first_slice, c.line.slices})) {
      v.ViewDimension = D3D12_SRV_DIMENSION_TEXTURE1DARRAY;
      v.Texture1DArray = {c.line.mip, c.line.mips, c.line.first_slice, c.line.slices, c.line.least_mip};
    } else {
      v.ViewDimension = D3D12_SRV_DIMENSION_TEXTURE1D;
      v.Texture1D = {c.line.mip, c.line.mips, c.line.least_mip};
    }
    return true;
  case IMAGE_2D: {
    bool array = is_array(r, {c.image.first_slice, c.image.slices});
    if (r.multisampled) {
      v.ViewDimension = array ? D3D12_SRV_DIMENSION_TEXTURE2DMSARRAY : D3D12_SRV_DIMENSION_TEXTURE2DMS;
      if (array) v.Texture2DMSArray = {c.image.first_slice, c.image.slices};
    } else if (array) {
      v.ViewDimension = D3D12_SRV_DIMENSION_TEXTURE2DARRAY;
      v.Texture2DArray = {c.image.mip, c.image.mips, c.image.first_slice, c.image.slices, c.image.plane, c.image.least_mip};
    } else {
      v.ViewDimension = D3D12_SRV_DIMENSION_TEXTURE2D;
      v.Texture2D = {c.image.mip, c.image.mips, c.image.plane, c.image.least_mip};
    }
    return true;
  }
  case IMAGE_3D:
    v.ViewDimension = D3D12_SRV_DIMENSION_TEXTURE3D;
    v.Texture3D = {c.volume.mip, c.volume.mips, c.volume.least_mip};
    return true;
  case CUBE:
    // Observed: the runtime says the same of a cube and of an array of one. Shaders read such a view as either,
    // and it is taken to be an array where the image has room for more.
    if (r.cubes || c.cube.first_face || c.cube.cubes != 1) {
      v.ViewDimension = D3D12_SRV_DIMENSION_TEXTURECUBEARRAY;
      v.TextureCubeArray = {c.cube.mip, c.cube.mips, c.cube.first_face, c.cube.cubes, c.cube.least_mip};
    } else {
      v.ViewDimension = D3D12_SRV_DIMENSION_TEXTURECUBE;
      v.TextureCube = {c.cube.mip, c.cube.mips, c.cube.least_mip};
    }
    return true;
  }
  return false;
}

bool unordered_access_desc(const CreateUnorderedAccessView &c, Viewed r, D3D12_UNORDERED_ACCESS_VIEW_DESC &v) {
  v = {};
  v.Format = DXGI_FORMAT(c.format);
  const Slices &s = c.image.slices;
  switch (c.type) {
  case BUFFER:
    v.ViewDimension = D3D12_UAV_DIMENSION_BUFFER;
    v.Buffer = {c.buffer.first, c.buffer.count, c.buffer.stride, c.buffer.counter_offset, D3D12_BUFFER_UAV_FLAGS(c.buffer.flags)};
    return true;
  case IMAGE_1D:
    v.ViewDimension = is_array(r, s) ? D3D12_UAV_DIMENSION_TEXTURE1DARRAY : D3D12_UAV_DIMENSION_TEXTURE1D;
    v.Texture1DArray = {c.image.mip, s.first_slice, s.slices}; // starts as the other does
    return true;
  case IMAGE_2D:
    if (is_array(r, s)) {
      v.ViewDimension = D3D12_UAV_DIMENSION_TEXTURE2DARRAY;
      v.Texture2DArray = {c.image.mip, s.first_slice, s.slices, c.image.plane};
    } else {
      v.ViewDimension = D3D12_UAV_DIMENSION_TEXTURE2D;
      v.Texture2D = {c.image.mip, c.image.plane};
    }
    return true;
  case IMAGE_3D:
    v.ViewDimension = D3D12_UAV_DIMENSION_TEXTURE3D;
    v.Texture3D = {c.image.mip, s.first_slice, s.slices};
    return true;
  }
  return false;
}

bool render_target_desc(const CreateRenderTargetView &c, Viewed r, D3D12_RENDER_TARGET_VIEW_DESC &v) {
  v = {};
  v.Format = DXGI_FORMAT(c.format);
  const Slices &s = c.image.slices;
  switch (c.type) {
  case IMAGE_1D:
    v.ViewDimension = D3D12_RTV_DIMENSION_TEXTURE1DARRAY;
    v.Texture1DArray = {c.image.mip, s.first_slice, s.slices};
    return true;
  case IMAGE_2D:
    if (r.multisampled) {
      v.ViewDimension = D3D12_RTV_DIMENSION_TEXTURE2DMSARRAY;
      v.Texture2DMSArray = {s.first_slice, s.slices};
    } else {
      v.ViewDimension = D3D12_RTV_DIMENSION_TEXTURE2DARRAY;
      v.Texture2DArray = {c.image.mip, s.first_slice, s.slices, c.image.plane};
    }
    return true;
  case IMAGE_3D:
    v.ViewDimension = D3D12_RTV_DIMENSION_TEXTURE3D;
    v.Texture3D = {c.image.mip, s.first_slice, s.slices};
    return true;
  }
  return false;
}

bool depth_stencil_desc(const CreateDepthStencilView &c, Viewed r, D3D12_DEPTH_STENCIL_VIEW_DESC &v) {
  v = {};
  v.Format = DXGI_FORMAT(c.format);
  v.Flags = D3D12_DSV_FLAGS(c.flags);
  const Slices &s = c.slices;
  switch (c.type) {
  case IMAGE_1D:
    v.ViewDimension = D3D12_DSV_DIMENSION_TEXTURE1DARRAY;
    v.Texture1DArray = {c.mip, s.first_slice, s.slices};
    return true;
  case IMAGE_2D:
    if (r.multisampled) {
      v.ViewDimension = D3D12_DSV_DIMENSION_TEXTURE2DMSARRAY;
      v.Texture2DMSArray = {s.first_slice, s.slices};
    } else {
      v.ViewDimension = D3D12_DSV_DIMENSION_TEXTURE2DARRAY;
      v.Texture2DArray = {c.mip, s.first_slice, s.slices};
    }
    return true;
  }
  return false;
}
