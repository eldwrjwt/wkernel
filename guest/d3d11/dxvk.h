// DXVK's device for wkgpu.dll.
#pragma once
#include <stdint.h>

struct ID3D11Device;
uint32_t dxvk_level(); // the highest D3D_FEATURE_LEVEL of the host's GPU, 0 if there is none for DXVK
int32_t dxvk_feature(uint32_t what, uint32_t size, void *data); // D3D11_FEATURE and its structure
int32_t dxvk_create(uint32_t level, ID3D11Device **);
