// The part of wkgpu.dll that knows the inside of DXVK: makes its device without its d3d11.dll and
// dxgi.dll, whose objects are linked in here. What DXVK has to say goes to the driver's log.
#include "dxgi/dxgi_factory.h"
#include "d3d11/d3d11_device.h"

#include "core.h"
#include "dxvk.h"

namespace dxvk {

// DXVK's own writes a file beside each program. A driver must not do that.
Logger Logger::s_instance("");
Logger::Logger(const std::string &) : m_minLevel(LogLevel::Info) {}
Logger::~Logger() {}
void Logger::log(LogLevel level, const std::string &text) {
  if (host.log && level >= LogLevel::Info) host.log(("DXVK: " + text).c_str());
}
void Logger::trace(const std::string &) {}
void Logger::debug(const std::string &) {}
void Logger::info(const std::string &text) { log(LogLevel::Info, text); }
void Logger::warn(const std::string &text) { log(LogLevel::Warn, text); }
void Logger::err(const std::string &text) { log(LogLevel::Error, text); }

} // namespace dxvk

using namespace dxvk;

static D3D_FEATURE_LEVEL level_of(DxgiAdapter *a) {
  return D3D11Device::GetMaxFeatureLevel(a->GetDXVKInstance(), a->GetDXVKAdapter());
}

// The first of the host's GPUs in DXVK's order, which our kernel follows for its adapter. Vulkan is opened once for a
// process and stays open, as programs make and drop devices when they look for one.
static DxgiAdapter *adapter() {
  static DxgiAdapter *const only = [] {
    IDXGIAdapter *a = nullptr;
    try {
      Com<DxgiFactory> f = new DxgiFactory(0);
      f->EnumAdapters(0, &a);
    } catch (const DxvkError &e) {
      Logger::err(e.message());
    }
    return static_cast<DxgiAdapter *>(a);
  }();
  return only;
}

uint32_t dxvk_level() { return adapter() ? level_of(adapter()) : 0; }

int32_t dxvk_feature(uint32_t what, uint32_t size, void *data) {
  DxgiAdapter *a = adapter();
  if (!a) return E_FAIL;
  static const D3D11DeviceFeatures of(a->GetDXVKInstance(), a->GetDXVKAdapter(), D3D11Options(a->GetDXVKInstance()->config()), level_of(a));
  return of.GetFeatureData(D3D11_FEATURE(what), size, data);
}

int32_t dxvk_create(uint32_t level, ID3D11Device **out) {
  DxgiAdapter *a = adapter();
  if (!a || level > uint32_t(level_of(a))) return E_FAIL;
  try {
    auto device = a->GetDXVKAdapter()->createDevice(a->GetDXVKInstance(), D3D11Device::GetDeviceFeatures(a->GetDXVKAdapter()));
    Com<D3D11DXGIDevice> d = new D3D11DXGIDevice(a, nullptr, nullptr, a->GetDXVKInstance(), a->GetDXVKAdapter(), device,
                                                 D3D_FEATURE_LEVEL(level), 0);
    return d->QueryInterface(__uuidof(ID3D11Device), reinterpret_cast<void **>(out));
  } catch (const DxvkError &e) {
    Logger::err(e.message());
    return E_FAIL;
  }
}
