// window_test.exe [MILLISECONDS [SECONDS [LOG]]]: windows that change all the time, for window_test.py to
// read from pictures of the screen. In columns the default adapter, WARP, and one without a screen, if
// there is one; above the flip model, below the blt model. Each frame has its number, and another
// color. After a third of the time all become smaller. A frame comes each so many milliseconds.
#define _WIN32_WINNT 0xa00
#include <windows.h>

#include <d3d11.h>
#include <dxgi1_2.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#include <vector>

// Known to window_test.py too.
constexpr int LEFT = 20, TOP = 20, STEP_X = 340, STEP_Y = 260, WIDTH = 320, HEIGHT = 240, SMALL_WIDTH = 280, SMALL_HEIGHT = 200;
constexpr int DIGITS = 5, PIXEL = 8, AT = 16, PLATE_WIDTH = (DIGITS * 4 + 1) * PIXEL, PLATE_HEIGHT = 7 * PIXEL;
// Three columns and five rows each, from the top left.
static const uint16_t FONT[10] = {0x7B6F, 0x2C97, 0x73E7, 0x73CF, 0x5BC9, 0x79CF, 0x79EF, 0x7249, 0x7BEF, 0x7BCF};

static FILE *log_file = stdout;
#define LOG(...) (fprintf(log_file, __VA_ARGS__), fflush(log_file))

struct Window {
  const char *name;
  HWND window;
  ID3D11Device *device;
  ID3D11DeviceContext *context;
  IDXGISwapChain1 *chain;
  HRESULT last;
};

static HRESULT open(Window &w, IDXGIAdapter *adapter, D3D_DRIVER_TYPE type, bool flip, int column) {
  w.window = CreateWindowExW(WS_EX_TOPMOST | WS_EX_NOACTIVATE, L"window_test", L"", WS_POPUP | WS_VISIBLE, LEFT + column * STEP_X,
                             TOP + (flip ? 0 : STEP_Y), WIDTH, HEIGHT, nullptr, nullptr, nullptr, nullptr);
  HRESULT r = D3D11CreateDevice(adapter, type, nullptr, 0, nullptr, 0, D3D11_SDK_VERSION, &w.device, nullptr, &w.context);
  if (r < 0) return r;
  IDXGIDevice *d;
  IDXGIAdapter *a;
  IDXGIFactory2 *f;
  w.device->QueryInterface(__uuidof(IDXGIDevice), reinterpret_cast<void **>(&d));
  d->GetAdapter(&a), a->GetParent(__uuidof(IDXGIFactory2), reinterpret_cast<void **>(&f));
  DXGI_SWAP_CHAIN_DESC1 s = {};
  s.Width = WIDTH, s.Height = HEIGHT, s.Format = DXGI_FORMAT_B8G8R8A8_UNORM, s.SampleDesc.Count = 1;
  s.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT, s.BufferCount = 2;
  s.SwapEffect = flip ? DXGI_SWAP_EFFECT_FLIP_DISCARD : DXGI_SWAP_EFFECT_DISCARD;
  r = f->CreateSwapChainForHwnd(w.device, w.window, &s, nullptr, nullptr, &w.chain);
  f->Release(), a->Release(), d->Release();
  return r;
}

static HRESULT draw(Window &w, uint32_t n) {
  ID3D11Texture2D *back;
  HRESULT r = w.chain->GetBuffer(0, __uuidof(ID3D11Texture2D), reinterpret_cast<void **>(&back));
  if (r < 0) return r;
  ID3D11RenderTargetView *v;
  r = w.device->CreateRenderTargetView(back, nullptr, &v);
  if (r >= 0) {
    const float color[] = {n % 3 == 0 ? 1.f : .2f, n % 3 == 1 ? 1.f : .2f, n % 3 == 2 ? 1.f : .2f, 1};
    w.context->ClearRenderTargetView(v, color), v->Release();
    static uint32_t plate[PLATE_HEIGHT][PLATE_WIDTH];
    for (int y = 0; y < PLATE_HEIGHT; y++) for (int x = 0; x < PLATE_WIDTH; x++) {
      int row = y / PIXEL - 1, column = x / PIXEL - 1, digit = column / 4, rest = n;
      for (int i = digit; i < DIGITS - 1; i++) rest /= 10;
      bool on = row >= 0 && row < 5 && column >= 0 && column % 4 < 3 && FONT[rest % 10] >> (14 - row * 3 - column % 4) & 1;
      plate[y][x] = on ? 0xFFFFFFFF : 0xFF000000;
    }
    D3D11_BOX b = {AT, AT, 0, AT + PLATE_WIDTH, AT + PLATE_HEIGHT, 1};
    w.context->UpdateSubresource(back, 0, &b, plate, sizeof plate[0], 0);
  }
  back->Release();
  return r < 0 ? r : w.chain->Present(0, 0);
}

int main(int argc, char **argv) {
  uint32_t pause = argc > 1 ? atoi(argv[1]) : 30, seconds = argc > 2 ? atoi(argv[2]) : 30;
  if (argc > 3) log_file = fopen(argv[3], "w");
  WNDCLASSW c = {};
  c.lpfnWndProc = DefWindowProcW, c.lpszClassName = L"window_test";
  RegisterClassW(&c);
  IDXGIFactory1 *f;
  IDXGIAdapter1 *a, *other = nullptr;
  if (CreateDXGIFactory1(__uuidof(IDXGIFactory1), reinterpret_cast<void **>(&f)) < 0) return 1;
  for (UINT i = 0; !other && f->EnumAdapters1(i, &a) >= 0; i++) {
    DXGI_ADAPTER_DESC1 d;
    IDXGIOutput *o;
    a->GetDesc1(&d);
    if (!(d.Flags & DXGI_ADAPTER_FLAG_SOFTWARE) && a->EnumOutputs(0, &o) == DXGI_ERROR_NOT_FOUND) other = a;
  }
  struct { const char *name; IDXGIAdapter *adapter; D3D_DRIVER_TYPE type; } kinds[] = {
      {"default", nullptr, D3D_DRIVER_TYPE_HARDWARE}, {"WARP", nullptr, D3D_DRIVER_TYPE_WARP}, {"no screen", other, D3D_DRIVER_TYPE_UNKNOWN}};
  std::vector<Window> all;
  for (int i = 0; i < (other ? 3 : 2); i++) for (bool flip : {true, false}) {
    Window w = {kinds[i].name, nullptr, nullptr, nullptr, nullptr, 0};
    w.last = open(w, kinds[i].adapter, kinds[i].type, flip, i);
    LOG("%s, %s: %08lx\n", w.name, flip ? "flip" : "blt", (unsigned long)w.last);
    all.push_back(w);
  }
  bool small = false;
  uint32_t n = 0;
  for (ULONGLONG begin = GetTickCount64(), t; (t = GetTickCount64() - begin) < seconds * 1000; n++) {
    bool shrink = !small && t > seconds * 1000 / 3;
    for (Window &w : all) {
      if (w.last < 0) continue;
      if (shrink) {
        SetWindowPos(w.window, nullptr, 0, 0, SMALL_WIDTH, SMALL_HEIGHT, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
        w.context->ClearState();
        w.last = w.chain->ResizeBuffers(0, SMALL_WIDTH, SMALL_HEIGHT, DXGI_FORMAT_UNKNOWN, 0);
      }
      if (w.last >= 0) w.last = draw(w, n);
      if (w.last < 0) LOG("%s, window %d: frame %u: %08lx\n", w.name, int(&w - all.data()), n, (unsigned long)w.last);
    }
    if (shrink) small = true, LOG("smaller from frame %u on\n", n);
    for (MSG m; PeekMessageW(&m, nullptr, 0, 0, PM_REMOVE);) DispatchMessageW(&m);
    Sleep(pause);
  }
  LOG("%u frames\n", n);
}
