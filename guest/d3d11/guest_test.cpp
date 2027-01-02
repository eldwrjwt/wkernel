// guest_test.exe D3D11.DLL [bench]: draws the scenes of draw_test in Windows, through its own d3d11.dll
// and so through the first adapter's driver, and through the library named, which is DXVK's: the
// pictures must be the same. "bench" measures the calls of both, as a program sees them.
#include "scenes.h"

static PFN_D3D11_CREATE_DEVICE load(const char *name) {
  HMODULE lib = LoadLibraryExA(name, nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
  EXPECT(lib);
  return reinterpret_cast<PFN_D3D11_CREATE_DEVICE>(reinterpret_cast<void *>(GetProcAddress(lib, "D3D11CreateDevice")));
}

// Says that what is in a target is not needed. That must not cost the program its device.
static void discarding() {
  ID3D11DeviceContext *c;
  ID3D11DeviceContext1 *c1;
  ID3D11Texture2D *t;
  ID3D11RenderTargetView *v;
  ID3D11Device *d = new_device(D3D_FEATURE_LEVEL_11_0, &c);
  DO(c->QueryInterface(__uuidof(ID3D11DeviceContext1), reinterpret_cast<void **>(&c1)));
  D3D11_TEXTURE2D_DESC desc = {16, 16, 1, 1, DXGI_FORMAT_R8G8B8A8_UNORM, {1, 0}, D3D11_USAGE_DEFAULT, D3D11_BIND_RENDER_TARGET, 0, 0};
  DO(d->CreateTexture2D(&desc, nullptr, &t));
  DO(d->CreateRenderTargetView(t, nullptr, &v));
  D3D11_RECT part = {2, 2, 9, 9};
  c1->DiscardResource(t);
  c1->DiscardView(v);
  c1->DiscardView1(v, &part, 1);
  DO(d->GetDeviceRemovedReason());
  v->Release(), t->Release(), c1->Release(), c->Release(), d->Release();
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
  COMPARE(stages);
  COMPARE(computing);
  COMPARE(lines);
  with(windows, [] { return discarding(), 0; });
  puts("ok");
}
