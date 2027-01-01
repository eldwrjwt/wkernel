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
// one the table of the device is the documented D3DWDDM1_3DDI_DEVICEFUNCS, 164 entries without the
// two reserved ones, pfnResetPrimitiveID and pfnSetVertexPipelineOutput. Others that d3d11.dll takes:
// 000B0020'0009 (168 entries, WDDM 2.0), 0022'0002 (170, 2.1), 0023'0005 (174, 2.2), 0027'0004 (176, 2.6).
constexpr uint64_t WDDM_1_3 = 0x000B0010'0001'0000;

// D3D10_2DDICAPS_TYPE. Observed, with the sizes of their structures.
enum Caps : uint32_t {
  THREADING = 128,      // 4 bytes: D3D11DDICAPS_*
  SHADER = 129,         // 4: D3D11DDICAPS_SHADER_*
  PIPELINE = 130,       // 4: one bit for each D3D11DDI_3DPIPELINELEVEL
  OPTIONS = 131,        // 2 BOOLs: logic operations when blending, debug binaries
  ARCHITECTURE = 132,   // BOOL: draws in tiles
  MIN_PRECISION = 134,  // 2 UINTs: fewer bits in pixel shaders, in the others
  TILED_RESOURCES = 136 // 4: how far they are supported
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
struct CreateDevice {
  void *runtime;
  uint32_t version, build;
  const void *kernel; // D3DDDI_DEVICECALLBACKS
  void **table;
  void *device; // memory of the size we asked for
  const void *dxgi_callbacks;
  void *dxgi_table;
  void *core_layer;
  const void *core_callbacks;
  uint32_t flags;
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

} // namespace ddi
