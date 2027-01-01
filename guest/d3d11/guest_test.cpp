// guest_test.exe D3D11.DLL [bench]: draws the scenes of draw_test in Windows, through its own d3d11.dll
// and so through the first adapter's driver, and through the library named, which is DXVK's: the
// pictures must be the same. "bench" measures the calls of both, as a program sees them.
#include "scenes.h"

static PFN_D3D11_CREATE_DEVICE load(const char *name) {
  HMODULE lib = LoadLibraryExA(name, nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
  EXPECT(lib);
  return reinterpret_cast<PFN_D3D11_CREATE_DEVICE>(reinterpret_cast<void *>(GetProcAddress(lib, "D3D11CreateDevice")));
}

int main(int argc, char **argv) {
  setvbuf(stdout, nullptr, _IONBF, 0);
  if (argc < 2) return 2;
  // Windows's first: its dxgi.dll is then there for both, and knows nothing of the other.
  static PFN_D3D11_CREATE_DEVICE windows = load("d3d11.dll"), dxvk = load(argv[1]);
  auto with = [](PFN_D3D11_CREATE_DEVICE f, auto draw) { return create_device = f, draw(); };
  if (argc > 2) {
    bench([&] { return with(dxvk, [] { return Triangle<Api>(0); }); }, [&] { return with(windows, [] { return Triangle<Api>(0); }); });
    return 0;
  }
#define COMPARE(x) compare(#x, with(dxvk, x<Api>), with(windows, x<Api>))
  COMPARE(triangle);
  COMPARE(textures);
  COMPARE(depths);
  COMPARE(blending);
  COMPARE(copies);
  puts("ok");
}
