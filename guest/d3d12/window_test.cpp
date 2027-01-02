// window_test12.exe [MILLISECONDS [SECONDS [LOG]]]: windows that change all the time, for ../d3d11/window_test.py --12 to
// read from pictures of the screen. In columns the GPU and WARP; above buffers that may be
// lost when they were shown, below ones that are kept. After a third of the time all become smaller.
// WINDOW_TEST_LOG names a log too.
#define _WIN32_WINNT 0xa00
#include <windows.h>

#include <d3d12.h>
#include <dxgi1_4.h>
#include <stdio.h>
#include <stdlib.h>

#include <vector>

#include "../window_test.h"

static FILE *log_file = stdout;
#define LOG(...) (fprintf(log_file, __VA_ARGS__), fflush(log_file))
#define TRY(x) do { if (HRESULT r_ = (x); r_ < 0) return r_; } while (0)

constexpr UINT MICROSOFT = 0x1414; // its own adapters all draw with WARP

struct Window {
  static constexpr UINT BUFFERS = 2, PITCH = (PLATE_WIDTH * 4 + 255) & ~255, PLATE = (PITCH * PLATE_HEIGHT + 511) & ~511;
  const char *name;
  HWND window = nullptr;
  ID3D12Device *d = nullptr;
  ID3D12CommandQueue *q = nullptr;
  ID3D12CommandAllocator *pools[BUFFERS] = {};
  ID3D12GraphicsCommandList *l = nullptr;
  ID3D12DescriptorHeap *views = nullptr;
  ID3D12Resource *plates = nullptr, *back[BUFFERS] = {};
  char *memory = nullptr;
  ID3D12Fence *fence = nullptr;
  UINT64 work = 0, of[BUFFERS] = {};
  IDXGISwapChain3 *chain = nullptr;
  HRESULT last = 0;

  D3D12_CPU_DESCRIPTOR_HANDLE view(UINT i) {
    D3D12_CPU_DESCRIPTOR_HANDLE h = views->GetCPUDescriptorHandleForHeapStart();
    return h.ptr += i * d->GetDescriptorHandleIncrementSize(D3D12_DESCRIPTOR_HEAP_TYPE_RTV), h;
  }
  HRESULT take_buffers() {
    for (UINT i = 0; i < BUFFERS; i++) {
      TRY(chain->GetBuffer(i, IID_PPV_ARGS(&back[i])));
      d->CreateRenderTargetView(back[i], nullptr, view(i));
    }
    return S_OK;
  }
  HRESULT open(IDXGIFactory2 *f, IDXGIAdapter *adapter, DXGI_SWAP_EFFECT effect, int column, int row) {
    window = CreateWindowExW(WS_EX_TOPMOST | WS_EX_NOACTIVATE, L"window_test", L"", WS_POPUP | WS_VISIBLE, LEFT + column * STEP_X, TOP + row * STEP_Y, WIDTH, HEIGHT,
                             nullptr, nullptr, nullptr, nullptr);
    TRY(D3D12CreateDevice(adapter, D3D_FEATURE_LEVEL_11_0, IID_PPV_ARGS(&d)));
    D3D12_COMMAND_QUEUE_DESC queue = {};
    TRY(d->CreateCommandQueue(&queue, IID_PPV_ARGS(&q)));
    for (auto &p : pools) TRY(d->CreateCommandAllocator(D3D12_COMMAND_LIST_TYPE_DIRECT, IID_PPV_ARGS(&p)));
    TRY(d->CreateCommandList(0, D3D12_COMMAND_LIST_TYPE_DIRECT, pools[0], nullptr, IID_PPV_ARGS(&l)));
    TRY(l->Close());
    D3D12_DESCRIPTOR_HEAP_DESC heap = {D3D12_DESCRIPTOR_HEAP_TYPE_RTV, BUFFERS, {}, 0};
    TRY(d->CreateDescriptorHeap(&heap, IID_PPV_ARGS(&views)));
    TRY(d->CreateFence(0, D3D12_FENCE_FLAG_NONE, IID_PPV_ARGS(&fence)));
    D3D12_HEAP_PROPERTIES up = {D3D12_HEAP_TYPE_UPLOAD, {}, {}, 0, 0};
    D3D12_RESOURCE_DESC bytes = {D3D12_RESOURCE_DIMENSION_BUFFER, 0, PLATE * BUFFERS, 1, 1, 1, DXGI_FORMAT_UNKNOWN, {1, 0}, D3D12_TEXTURE_LAYOUT_ROW_MAJOR, {}};
    TRY(d->CreateCommittedResource(&up, D3D12_HEAP_FLAG_NONE, &bytes, D3D12_RESOURCE_STATE_GENERIC_READ, nullptr, IID_PPV_ARGS(&plates)));
    TRY(plates->Map(0, nullptr, reinterpret_cast<void **>(&memory)));
    DXGI_SWAP_CHAIN_DESC1 s = {};
    s.Width = WIDTH, s.Height = HEIGHT, s.Format = DXGI_FORMAT_B8G8R8A8_UNORM, s.SampleDesc.Count = 1;
    s.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT, s.BufferCount = BUFFERS, s.SwapEffect = effect;
    IDXGISwapChain1 *first;
    TRY(f->CreateSwapChainForHwnd(q, window, &s, nullptr, nullptr, &first));
    TRY(first->QueryInterface(IID_PPV_ARGS(&chain)));
    return first->Release(), take_buffers();
  }
  HRESULT wait(UINT64 n) { return fence->GetCompletedValue() < n ? fence->SetEventOnCompletion(n, nullptr) : S_OK; }
  HRESULT shrink() {
    SetWindowPos(window, nullptr, 0, 0, SMALL_WIDTH, SMALL_HEIGHT, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
    TRY(wait(work));
    for (auto &b : back) b->Release(), b = nullptr;
    TRY(chain->ResizeBuffers(0, SMALL_WIDTH, SMALL_HEIGHT, DXGI_FORMAT_UNKNOWN, 0));
    return take_buffers();
  }
  HRESULT draw(uint32_t n) {
    UINT i = chain->GetCurrentBackBufferIndex();
    TRY(wait(of[i]));
    draw_plate(reinterpret_cast<uint32_t *>(memory + i * PLATE), PITCH / 4, n);
    TRY(pools[i]->Reset());
    TRY(l->Reset(pools[i], nullptr));
    D3D12_RESOURCE_BARRIER b = {};
    auto change = [&](D3D12_RESOURCE_STATES from, D3D12_RESOURCE_STATES to) {
      b.Transition = {back[i], D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES, from, to};
      l->ResourceBarrier(1, &b);
    };
    change(D3D12_RESOURCE_STATE_PRESENT, D3D12_RESOURCE_STATE_RENDER_TARGET);
    float color[4];
    frame_color(color, n);
    l->ClearRenderTargetView(view(i), color, 0, nullptr);
    change(D3D12_RESOURCE_STATE_RENDER_TARGET, D3D12_RESOURCE_STATE_COPY_DEST);
    D3D12_TEXTURE_COPY_LOCATION to = {}, from = {};
    to.pResource = back[i];
    from.pResource = plates, from.Type = D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT;
    from.PlacedFootprint = {i * PLATE, {DXGI_FORMAT_B8G8R8A8_UNORM, PLATE_WIDTH, PLATE_HEIGHT, 1, PITCH}};
    l->CopyTextureRegion(&to, AT, AT, 0, &from, nullptr);
    change(D3D12_RESOURCE_STATE_COPY_DEST, D3D12_RESOURCE_STATE_PRESENT);
    TRY(l->Close());
    ID3D12CommandList *lists[] = {l};
    q->ExecuteCommandLists(1, lists);
    TRY(chain->Present(0, 0));
    return q->Signal(fence, of[i] = ++work);
  }
  void close() {
    if (fence) wait(work);
    for (auto &b : back) if (b) b->Release();
    for (auto &p : pools) if (p) p->Release();
    for (IUnknown *u : std::initializer_list<IUnknown *>{chain, plates, fence, views, l, q, d}) if (u) u->Release();
    DestroyWindow(window);
  }
};

int main(int argc, char **argv) {
  uint32_t pause = argc > 1 ? atoi(argv[1]) : 30, seconds = argc > 2 ? atoi(argv[2]) : 30;
  if (const char *path = argc > 3 ? argv[3] : getenv("WINDOW_TEST_LOG"); path && !(log_file = fopen(path, "w"))) return 1;
  WNDCLASSW c = {};
  c.lpfnWndProc = DefWindowProcW, c.lpszClassName = L"window_test";
  RegisterClassW(&c);
  IDXGIFactory4 *f;
  IDXGIAdapter1 *a, *other = nullptr;
  IDXGIAdapter *warp;
  if (CreateDXGIFactory1(IID_PPV_ARGS(&f)) < 0 || f->EnumWarpAdapter(IID_PPV_ARGS(&warp)) < 0) return 1;
  for (UINT i = 0; !other && f->EnumAdapters1(i, &a) >= 0; i++) {
    DXGI_ADAPTER_DESC1 d;
    a->GetDesc1(&d);
    if (d.VendorId != MICROSOFT) other = a;
  }
  std::vector<Window> all;
  for (int i = 0; i < 4; i++) {
    Window w = {i < 2 ? "GPU" : "WARP"};
    w.last = i < 2 && !other ? DXGI_ERROR_NOT_FOUND : w.open(f, i < 2 ? other : warp, i % 2 ? DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL : DXGI_SWAP_EFFECT_FLIP_DISCARD, i / 2, i % 2);
    LOG("%s, %s: %08lx\n", w.name, i % 2 ? "sequential" : "discard", (unsigned long)w.last);
    all.push_back(w);
  }
  // Which driver draws: without this WARP could stand in for it, and nobody would see.
  DXGI_ADAPTER_DESC1 desc = {};
  if (other) other->GetDesc1(&desc);
  LOG("the other is %ls, %04x:%04x; wkgpu12.dll is %sloaded\n", desc.Description, desc.VendorId, desc.DeviceId, GetModuleHandleW(L"wkgpu12.dll") ? "" : "NOT ");
  bool small = false;
  uint32_t n = 0;
  for (ULONGLONG begin = GetTickCount64(), t; (t = GetTickCount64() - begin) < seconds * 1000; n++) {
    bool shrink = !small && t > seconds * 1000 / 3;
    for (Window &w : all) {
      if (w.last < 0) continue;
      if (shrink) w.last = w.shrink();
      if (w.last >= 0) w.last = w.draw(n);
      if (w.last < 0) LOG("%s, window %d: frame %u: %08lx, device %08lx\n", w.name, int(&w - all.data()), n, (unsigned long)w.last, (unsigned long)w.d->GetDeviceRemovedReason());
    }
    if (shrink) small = true, LOG("smaller from frame %u on\n", n);
    for (MSG m; PeekMessageW(&m, nullptr, 0, 0, PM_REMOVE);) DispatchMessageW(&m);
    Sleep(pause);
  }
  LOG("%u frames\n", n);
  for (Window &w : all) w.close();
  LOG("closed\n");
}
