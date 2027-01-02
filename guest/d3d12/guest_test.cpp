// guest_test12.exe: draws a triangle in Windows with Direct3D 12 on the first adapter and on WARP. It must
// cover the same pixels, with the same colors but for the rounding of a blended one. Then the order of a queue and what the program lets it wait for.
#define WIDL_EXPLICIT_AGGREGATE_RETURNS
#include <windows.h>

#include <d3d12.h>
#include <d3dcompiler.h>
#include <dxgi1_4.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <algorithm>
#include <vector>

#include "scenes.h"

static int failed;
#define DO(x) did(#x, x)
static void did(const char *what, HRESULT r) {
  if (r < 0) printf("FAILED: %s: %08lx\n", what, static_cast<unsigned long>(r)), fflush(stdout), ExitProcess(1);
}
#define EXPECT(x) do { if (!(x)) failed++, printf("FAILED: line %d: %s\n", __LINE__, #x); } while (0)

template <class T> static T *function(const char *library, const char *name) {
  auto *f = reinterpret_cast<T *>(reinterpret_cast<void *>(GetProcAddress(LoadLibraryA(library), name)));
  if (!f) printf("FAILED: no %s\n", name), ExitProcess(1);
  return f;
}

constexpr UINT SIDE = 64, PITCH = 256;
struct Vertex {
  float place[2];
  float color[4];
};
constexpr Vertex VERTICES[] = {{{-0.25f, 0.9f}, {1, 0, 0, 0.5f}}, {{0.9f, -0.75f}, {0, 1, 0, 1}}, {{-0.9f, -0.5f}, {0.5f, 0, 1, 0.75f}}};
constexpr char SHADERS[] =
    "float4 tint : register(b0);"
    "struct P { float4 place : SV_Position; float4 color : COLOR; };"
    "P vs(float2 p : POSITION, float4 c : COLOR) { P o; o.place = float4(p, 0, 1); o.color = c; return o; }"
    "float4 ps(P p) : SV_Target { return p.color * tint; }";

struct Device {
  ID3D12Device *d;
  ID3D12CommandQueue *q;
  ID3D12CommandAllocator *a;
  ID3D12GraphicsCommandList *l;
  ID3D12Fence *f;
  UINT64 n = 0;
  bool lost = false; // as the test wants it

  explicit Device(IDXGIAdapter *adapter) {
    DO(function<decltype(D3D12CreateDevice)>("d3d12.dll", "D3D12CreateDevice")(adapter, D3D_FEATURE_LEVEL_11_0, IID_PPV_ARGS(&d)));
    D3D12_COMMAND_QUEUE_DESC desc = {};
    DO(d->CreateCommandQueue(&desc, IID_PPV_ARGS(&q)));
    DO(d->CreateCommandAllocator(D3D12_COMMAND_LIST_TYPE_DIRECT, IID_PPV_ARGS(&a)));
    DO(d->CreateCommandList(0, D3D12_COMMAND_LIST_TYPE_DIRECT, a, nullptr, IID_PPV_ARGS(&l)));
    DO(d->CreateFence(0, D3D12_FENCE_FLAG_NONE, IID_PPV_ARGS(&f)));
  }
  ~Device() {
    EXPECT((d->GetDeviceRemovedReason() < 0) == lost);
    f->Release(), l->Release(), a->Release(), q->Release();
    EXPECT(!d->Release());
  }
  void run() {
    DO(l->Close());
    ID3D12CommandList *all[] = {l};
    q->ExecuteCommandLists(1, all);
    DO(q->Signal(f, ++n));
  }
  void wait() { DO(f->SetEventOnCompletion(n, nullptr)); }
  ID3D12Resource *buffer(D3D12_HEAP_TYPE type, D3D12_RESOURCE_STATES state) {
    D3D12_HEAP_PROPERTIES memory = {type, {}, {}, 0, 0};
    D3D12_RESOURCE_DESC desc = {D3D12_RESOURCE_DIMENSION_BUFFER, 0, 65536, 1, 1, 1, DXGI_FORMAT_UNKNOWN, {1, 0}, D3D12_TEXTURE_LAYOUT_ROW_MAJOR, {}};
    ID3D12Resource *r;
    DO(d->CreateCommittedResource(&memory, D3D12_HEAP_FLAG_NONE, &desc, state, nullptr, IID_PPV_ARGS(&r)));
    return r;
  }
};

static ID3DBlob *compiled(const char *entry, const char *target) {
  ID3DBlob *code = nullptr, *errors = nullptr;
  DO(function<decltype(D3DCompile)>("d3dcompiler_47.dll", "D3DCompile")(SHADERS, strlen(SHADERS), nullptr, nullptr, nullptr, entry, target, 0, 0, &code, &errors));
  return code;
}

static HRESULT serialize(const D3D12_ROOT_SIGNATURE_DESC *desc, ID3DBlob **blob) {
  return function<decltype(D3D12SerializeRootSignature)>("d3d12.dll", "D3D12SerializeRootSignature")(desc, D3D_ROOT_SIGNATURE_VERSION_1, blob, nullptr);
}

// More than the driver can do has to fail where it is asked for, and hurt nothing else.
static void too_much(Device &x, D3D12_GRAPHICS_PIPELINE_STATE_DESC p) {
  for (UINT count : {2048u, 2049u, 4000u}) {
    D3D12_DESCRIPTOR_HEAP_DESC desc = {D3D12_DESCRIPTOR_HEAP_TYPE_SAMPLER, count, D3D12_DESCRIPTOR_HEAP_FLAG_SHADER_VISIBLE, 0};
    ID3D12DescriptorHeap *heap = nullptr;
    HRESULT r = x.d->CreateDescriptorHeap(&desc, IID_PPV_ARGS(&heap));
    printf("%u samplers in a heap: %08lx\n", count, static_cast<unsigned long>(r));
    EXPECT((r >= 0) == (count == 2048));
    if (r >= 0) heap->Release();
  }
  p.NumRenderTargets = 0, p.RTVFormats[0] = DXGI_FORMAT_UNKNOWN;
  for (UINT forced : {0u, 4u}) {
    p.RasterizerState.ForcedSampleCount = forced, p.SampleDesc.Count = forced ? 1 : 4;
    ID3D12PipelineState *pipeline = nullptr;
    HRESULT r = x.d->CreateGraphicsPipelineState(&p, IID_PPV_ARGS(&pipeline));
    printf("4 samples without targets%s: %08lx\n", forced ? ", forced" : "", static_cast<unsigned long>(r));
    EXPECT(r < 0);
  }
  // What is not written yet cannot be made, and that is all.
  D3D12_ROOT_SIGNATURE_DESC streams = {0, nullptr, 0, nullptr, D3D12_ROOT_SIGNATURE_FLAG_ALLOW_INPUT_ASSEMBLER_INPUT_LAYOUT | D3D12_ROOT_SIGNATURE_FLAG_ALLOW_STREAM_OUTPUT};
  ID3DBlob *blob;
  ID3D12RootSignature *root;
  DO(serialize(&streams, &blob));
  DO(x.d->CreateRootSignature(0, blob->GetBufferPointer(), blob->GetBufferSize(), IID_PPV_ARGS(&root)));
  D3D12_SO_DECLARATION_ENTRY place = {0, "SV_Position", 0, 0, 4, 0};
  UINT stride = 16;
  p.pRootSignature = root, p.PS = {}, p.SampleDesc.Count = 1, p.RasterizerState.ForcedSampleCount = 0;
  p.StreamOutput = {&place, 1, &stride, 1, D3D12_SO_NO_RASTERIZED_STREAM};
  ID3D12PipelineState *writes = nullptr;
  HRESULT r = x.d->CreateGraphicsPipelineState(&p, IID_PPV_ARGS(&writes));
  root->Release(), blob->Release();
  printf("something that is not written: %08lx\n", static_cast<unsigned long>(r));
  EXPECT(r < 0);
  D3D12_FEATURE_DATA_D3D12_OPTIONS3 o = {};
  DO(x.d->CheckFeatureSupport(D3D12_FEATURE_D3D12_OPTIONS3, &o, sizeof o));
  printf("lists that write numbers at once: %x\n", unsigned(o.WriteBufferImmediateSupportFlags));
  EXPECT(o.WriteBufferImmediateSupportFlags & D3D12_COMMAND_LIST_SUPPORT_FLAG_DIRECT);
  DO(x.d->GetDeviceRemovedReason());
}

static std::vector<UINT> triangle(IDXGIAdapter *adapter, void (*also)(Device &, D3D12_GRAPHICS_PIPELINE_STATE_DESC) = nullptr) {
  Device x(adapter);
  D3D12_HEAP_PROPERTIES memory = {D3D12_HEAP_TYPE_DEFAULT, {}, {}, 0, 0};
  D3D12_RESOURCE_DESC desc = {D3D12_RESOURCE_DIMENSION_TEXTURE2D, 0, SIDE, SIDE, 1, 1, DXGI_FORMAT_R8G8B8A8_UNORM, {1, 0}, {}, D3D12_RESOURCE_FLAG_ALLOW_RENDER_TARGET};
  ID3D12Resource *target, *vertices = x.buffer(D3D12_HEAP_TYPE_UPLOAD, D3D12_RESOURCE_STATE_GENERIC_READ), *back = x.buffer(D3D12_HEAP_TYPE_READBACK, D3D12_RESOURCE_STATE_COPY_DEST);
  DO(x.d->CreateCommittedResource(&memory, D3D12_HEAP_FLAG_NONE, &desc, D3D12_RESOURCE_STATE_RENDER_TARGET, nullptr, IID_PPV_ARGS(&target)));
  void *data;
  DO(vertices->Map(0, nullptr, &data)), memcpy(data, VERTICES, sizeof VERTICES), vertices->Unmap(0, nullptr);
  D3D12_DESCRIPTOR_HEAP_DESC hd = {D3D12_DESCRIPTOR_HEAP_TYPE_RTV, 1, {}, 0};
  ID3D12DescriptorHeap *heap;
  DO(x.d->CreateDescriptorHeap(&hd, IID_PPV_ARGS(&heap)));
  D3D12_CPU_DESCRIPTOR_HANDLE view;
  heap->GetCPUDescriptorHandleForHeapStart(&view);
  x.d->CreateRenderTargetView(target, nullptr, view);

  D3D12_ROOT_PARAMETER constants = {};
  constants.ParameterType = D3D12_ROOT_PARAMETER_TYPE_32BIT_CONSTANTS;
  constants.Constants.Num32BitValues = 4;
  D3D12_ROOT_SIGNATURE_DESC rd = {1, &constants, 0, nullptr, D3D12_ROOT_SIGNATURE_FLAG_ALLOW_INPUT_ASSEMBLER_INPUT_LAYOUT};
  ID3DBlob *blob;
  DO(function<decltype(D3D12SerializeRootSignature)>("d3d12.dll", "D3D12SerializeRootSignature")(&rd, D3D_ROOT_SIGNATURE_VERSION_1, &blob, nullptr));
  ID3D12RootSignature *root;
  DO(x.d->CreateRootSignature(0, blob->GetBufferPointer(), blob->GetBufferSize(), IID_PPV_ARGS(&root)));
  ID3DBlob *vs = compiled("vs", "vs_5_0"), *ps = compiled("ps", "ps_5_0");
  D3D12_INPUT_ELEMENT_DESC elements[] = {{"POSITION", 0, DXGI_FORMAT_R32G32_FLOAT, 0, 0, {}, 0}, {"COLOR", 0, DXGI_FORMAT_R32G32B32A32_FLOAT, 0, 8, {}, 0}};
  D3D12_GRAPHICS_PIPELINE_STATE_DESC p = {};
  p.pRootSignature = root;
  p.VS = {vs->GetBufferPointer(), vs->GetBufferSize()};
  p.PS = {ps->GetBufferPointer(), ps->GetBufferSize()};
  p.BlendState.RenderTarget[0] = {TRUE, FALSE, D3D12_BLEND_SRC_ALPHA, D3D12_BLEND_INV_SRC_ALPHA, D3D12_BLEND_OP_ADD, D3D12_BLEND_ONE, D3D12_BLEND_ZERO, D3D12_BLEND_OP_ADD, D3D12_LOGIC_OP_NOOP, 15};
  p.SampleMask = ~0u;
  p.RasterizerState.FillMode = D3D12_FILL_MODE_SOLID;
  p.RasterizerState.CullMode = D3D12_CULL_MODE_NONE;
  p.InputLayout = {elements, 2};
  p.PrimitiveTopologyType = D3D12_PRIMITIVE_TOPOLOGY_TYPE_TRIANGLE;
  p.NumRenderTargets = 1;
  p.RTVFormats[0] = desc.Format;
  p.SampleDesc.Count = 1;
  ID3D12PipelineState *pipeline;
  DO(x.d->CreateGraphicsPipelineState(&p, IID_PPV_ARGS(&pipeline)));
  if (also) also(x, p);

  const float blue[] = {0, 0, 1, 1}, tint[] = {1, 0.75f, 0.5f, 0.75f};
  D3D12_VIEWPORT viewport = {0, 0, SIDE, SIDE, 0, 1};
  D3D12_RECT all_of_it = {0, 0, SIDE, SIDE};
  D3D12_VERTEX_BUFFER_VIEW buffer = {vertices->GetGPUVirtualAddress(), sizeof VERTICES, sizeof(Vertex)};
  x.l->SetGraphicsRootSignature(root);
  x.l->SetPipelineState(pipeline);
  x.l->OMSetRenderTargets(1, &view, FALSE, nullptr);
  x.l->ClearRenderTargetView(view, blue, 0, nullptr);
  x.l->RSSetViewports(1, &viewport);
  x.l->RSSetScissorRects(1, &all_of_it);
  x.l->IASetPrimitiveTopology(D3D_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
  x.l->IASetVertexBuffers(0, 1, &buffer);
  x.l->SetGraphicsRoot32BitConstants(0, 4, tint, 0);
  x.l->DrawInstanced(3, 1, 0, 0);
  D3D12_RESOURCE_BARRIER b = {};
  b.Transition = {target, 0, D3D12_RESOURCE_STATE_RENDER_TARGET, D3D12_RESOURCE_STATE_COPY_SOURCE};
  x.l->ResourceBarrier(1, &b);
  D3D12_TEXTURE_COPY_LOCATION from = {}, to = {};
  from.pResource = target;
  to.pResource = back;
  to.Type = D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT;
  to.PlacedFootprint.Footprint = {desc.Format, SIDE, SIDE, 1, PITCH};
  x.l->CopyTextureRegion(&to, 0, 0, 0, &from, nullptr);
  x.run(), x.wait();
  std::vector<UINT> picture(SIDE * SIDE);
  DO(back->Map(0, nullptr, &data));
  for (UINT y = 0; y < SIDE; y++) memcpy(&picture[y * SIDE], static_cast<char *>(data) + y * PITCH, SIDE * 4);
  back->Unmap(0, nullptr);
  for (IUnknown *u : std::initializer_list<IUnknown *>{pipeline, vs, ps, root, blob, heap, back, vertices, target}) u->Release();
  return picture;
}

// The clock of the GPU has to run as the queue says, and the time of its work has to fit into that of the processor.
static void clock(IDXGIAdapter *adapter) {
  Device x(adapter);
  ID3D12QueryHeap *heap;
  D3D12_QUERY_HEAP_DESC desc = {D3D12_QUERY_HEAP_TYPE_TIMESTAMP, 2, 0};
  DO(x.d->CreateQueryHeap(&desc, IID_PPV_ARGS(&heap)));
  ID3D12Resource *back = x.buffer(D3D12_HEAP_TYPE_READBACK, D3D12_RESOURCE_STATE_COPY_DEST);
  UINT64 frequency = 0, calibrated[2][2] = {}, *times;
  DO(x.q->GetTimestampFrequency(&frequency));
  LARGE_INTEGER second;
  QueryPerformanceFrequency(&second);
  DO(back->Map(0, nullptr, reinterpret_cast<void **>(&times)));
  DO(x.q->GetClockCalibration(&calibrated[0][0], &calibrated[0][1]));
  x.l->EndQuery(heap, D3D12_QUERY_TYPE_TIMESTAMP, 0), x.l->EndQuery(heap, D3D12_QUERY_TYPE_TIMESTAMP, 1);
  x.l->ResolveQueryData(heap, D3D12_QUERY_TYPE_TIMESTAMP, 0, 2, back, 0);
  x.run(), x.wait();
  Sleep(100);
  DO(x.q->GetClockCalibration(&calibrated[1][0], &calibrated[1][1]));
  double gpu = double(calibrated[1][0] - calibrated[0][0]) / double(frequency), cpu = double(calibrated[1][1] - calibrated[0][1]) / double(second.QuadPart);
  printf("clock: %llu in a second, work from %.3f to %.3f ms, then %.1f ms on the GPU and %.1f on the processor\n", frequency,
         (double(times[0]) - double(calibrated[0][0])) * 1e3 / double(frequency), (double(times[1]) - double(calibrated[0][0])) * 1e3 / double(frequency), gpu * 1e3, cpu * 1e3);
  EXPECT(calibrated[0][0] <= times[0] && times[0] <= times[1] && times[1] <= calibrated[1][0]);
  EXPECT(gpu > cpu * 0.9 && gpu < cpu * 1.1);
  constexpr int QUESTIONS = 2000;
  LARGE_INTEGER start, end;
  QueryPerformanceCounter(&start);
  for (int i = 0; i < QUESTIONS; i++) DO(x.q->GetClockCalibration(&calibrated[0][0], &calibrated[0][1]));
  QueryPerformanceCounter(&end);
  printf("clock: %.1f us for each question\n", double(end.QuadPart - start.QuadPart) * 1e6 / double(second.QuadPart) / QUESTIONS);
  back->Release(), heap->Release();
}


static void changes(IDXGIAdapter *adapter, bool warp) {
  Device x(adapter);
  bool can;
  {
    scenes::ApiWay way(x.d, serialize);
    can = scenes::changes(way);
  }
  printf("indirect arguments that change a constant: %s\n", can ? "ok" : "refused");
  EXPECT(can || !warp);
  DO(x.d->GetDeviceRemovedReason());
}

// The scenes that draw_test has too. Numbers are rounded, so a color may be off by a little.
static void same_pictures(IDXGIAdapter *first, IDXGIAdapter *warp) {
  using Way = scenes::ApiWay;
  struct {
    const char *name;
    scenes::Picture (*draw)(Way &);
    int most;
  } all[] = {{"views", scenes::views<Way>, 1}, {"cubes", scenes::cubes<Way>, 1}, {"depth", scenes::depth<Way>, 1}, {"indexed", scenes::indexed<Way>, 1}, {"copies", [](Way &w) { return scenes::copies(w, false); }, 1}, {"queries", [](Way &w) { return scenes::queries(w, false); }, 1}, {"placed", scenes::placed<Way>, 1}, {"bundles", scenes::bundles<Way>, 1}, {"indirect", scenes::indirect<Way>, 1}, {"compute", scenes::compute<Way>, 1}};
  for (auto &s : all) {
    scenes::Picture pictures[2];
    for (int i = 0; i < 2; i++) {
      Device x(i ? warp : first);
      {
        Way way(x.d, serialize);
        pictures[i] = s.draw(way);
      }
      DO(x.d->GetDeviceRemovedReason());
      if (const char *directory = getenv("WKGPU_PICTURES")) scenes::save(pictures[i], directory, s.name, i ? "warp" : "own");
    }
    auto d = scenes::difference(pictures[0], pictures[1]);
    printf("%s: %zu pixels drawn, %zu colors differ by at most %d\n", s.name, d.drawn, d.differ, d.most);
    EXPECT(d.drawn > 1000 && d.most <= s.most);
  }
}

// Times of the GPU's own clock. How fast that runs is for the kernel to say, which does not yet.
static void times(IDXGIAdapter *adapter) {
  Device x(adapter);
  ID3D12QueryHeap *heap;
  D3D12_QUERY_HEAP_DESC desc = {D3D12_QUERY_HEAP_TYPE_TIMESTAMP, 3, 0};
  DO(x.d->CreateQueryHeap(&desc, IID_PPV_ARGS(&heap)));
  ID3D12Resource *back = x.buffer(D3D12_HEAP_TYPE_READBACK, D3D12_RESOURCE_STATE_COPY_DEST);
  UINT64 *times;
  DO(back->Map(0, nullptr, reinterpret_cast<void **>(&times)));
  for (UINT i = 0; i < 3; i++) x.l->EndQuery(heap, D3D12_QUERY_TYPE_TIMESTAMP, i);
  x.l->ResolveQueryData(heap, D3D12_QUERY_TYPE_TIMESTAMP, 1, 2, back, 8);
  x.run(), x.wait();
  printf("times: %llu and %llu later\n", times[1], times[2] - times[1]);
  EXPECT(times[1] && times[1] <= times[2]);
  back->Release(), heap->Release();
}

// Work must not start before what the program lets the queue wait for, nor its signal come before its end.
static void order(IDXGIAdapter *adapter) {
  Device x(adapter);
  ID3D12Fence *first;
  DO(x.d->CreateFence(0, D3D12_FENCE_FLAG_NONE, IID_PPV_ARGS(&first)));
  DO(x.q->Wait(first, 1));
  x.run();
  Sleep(200);
  EXPECT(x.f->GetCompletedValue() == 0);
  DO(first->Signal(1));
  x.wait();
  // Many short ones, and another queue that waits for this one.
  ID3D12CommandQueue *other;
  ID3D12Fence *last;
  D3D12_COMMAND_QUEUE_DESC desc = {};
  DO(x.d->CreateCommandQueue(&desc, IID_PPV_ARGS(&other)));
  DO(x.d->CreateFence(0, D3D12_FENCE_FLAG_NONE, IID_PPV_ARGS(&last)));
  LARGE_INTEGER start, end, second;
  QueryPerformanceCounter(&start);
  constexpr int ROUNDS = 500;
  ID3D12CommandList *all[] = {x.l};
  for (int i = 0; i < ROUNDS; i++) {
    x.q->ExecuteCommandLists(1, all);
    DO(x.q->Signal(x.f, ++x.n));
    DO(other->Wait(x.f, x.n));
    DO(other->Signal(last, x.n));
  }
  QueryPerformanceCounter(&end), QueryPerformanceFrequency(&second);
  DO(last->SetEventOnCompletion(x.n, nullptr));
  EXPECT(x.f->GetCompletedValue() == x.n);
  printf("order: %.1f us for each of %d submissions\n", double(end.QuadPart - start.QuadPart) * 1e6 / double(second.QuadPart) / ROUNDS, ROUNDS);
  other->Release(), last->Release(), first->Release();
}

static double seconds() { return double(GetTickCount64()) / 1000; }

// The program goes while its queue waits for what never comes.
static void left_waiting(IDXGIAdapter *adapter) {
  double start;
  {
    Device x(adapter);
    ID3D12Fence *never;
    DO(x.d->CreateFence(0, D3D12_FENCE_FLAG_NONE, IID_PPV_ARGS(&never)));
    DO(x.q->Wait(never, 1));
    x.run();
    start = seconds();
    never->Release();
  }
  printf("a queue that waits for ever: gone after %.1f s\n", seconds() - start);
  EXPECT(seconds() - start < 5);
}

[[noreturn]] static void ask_for_ever(IDXGIAdapter *adapter, HANDLE at_work) {
  Device x(adapter);
  UINT64 gpu, cpu;
  DO(x.q->GetClockCalibration(&gpu, &cpu));
  SetEvent(at_work);
  for (;;) x.q->GetClockCalibration(&gpu, &cpu);
}

// Another process, which says when it is at work, and works until it is killed. It always has work that waits.
static void work_for_ever(IDXGIAdapter *adapter, HANDLE at_work) {
  Device x(adapter);
  ID3D12Fence *gate;
  DO(x.d->CreateFence(0, D3D12_FENCE_FLAG_NONE, IID_PPV_ARGS(&gate)));
  DO(x.l->Close());
  ID3D12CommandList *all[] = {x.l};
  for (UINT64 i = 1;; i++) {
    DO(x.q->Wait(gate, i));
    x.q->ExecuteCommandLists(1, all);
    DO(x.q->Signal(x.f, i));
    x.buffer(D3D12_HEAP_TYPE_UPLOAD, D3D12_RESOURCE_STATE_GENERIC_READ)->Release();
    if (i > 4) DO(gate->Signal(i - 4)), DO(x.f->SetEventOnCompletion(i - 4, nullptr));
    if (i == 20) SetEvent(at_work);
  }
}
static void killed(IDXGIAdapter *adapter, const char *at, int times) {
  Device x(adapter); // has to go on
  DO(x.l->Close());
  UINT64 before[2], now[2], frequency;
  DO(x.q->GetTimestampFrequency(&frequency)), DO(x.q->GetClockCalibration(&before[0], &before[1]));
  ID3D12CommandList *all[] = {x.l};
  SECURITY_ATTRIBUTES inherit = {sizeof inherit, nullptr, TRUE};
  for (int i = 0; i < times; i++) {
    HANDLE at_work = CreateEventA(&inherit, TRUE, FALSE, nullptr);
    char line[MAX_PATH + 40];
    line[0] = '"';
    DWORD n = GetModuleFileNameA(nullptr, line + 1, MAX_PATH);
    snprintf(line + 1 + n, sizeof line - 1 - n, "\" %s %llu", at, static_cast<unsigned long long>(reinterpret_cast<ULONG_PTR>(at_work)));
    STARTUPINFOA start = {};
    start.cb = sizeof start;
    PROCESS_INFORMATION p;
    if (!CreateProcessA(nullptr, line, nullptr, nullptr, TRUE, 0, nullptr, nullptr, &start, &p)) printf("FAILED: no child\n"), ExitProcess(1);
    HANDLE either[] = {at_work, p.hProcess};
    EXPECT(WaitForMultipleObjects(2, either, FALSE, 20000) == WAIT_OBJECT_0);
    Sleep(7 * i);
    TerminateProcess(p.hProcess, 7);
    EXPECT(WaitForSingleObject(p.hProcess, 5000) == WAIT_OBJECT_0);
    DWORD code = 0;
    GetExitCodeProcess(p.hProcess, &code);
    EXPECT(code == 7);
    x.q->ExecuteCommandLists(1, all);
    DO(x.q->Signal(x.f, ++x.n)), x.wait();
    // The answer to somebody who is gone would be older than the question.
    LARGE_INTEGER asked;
    QueryPerformanceCounter(&asked);
    DO(x.q->GetClockCalibration(&now[0], &now[1]));
    double gpu = double(now[0] - before[0]) / double(frequency), cpu = double(now[1] - before[1]) / 1e7;
    EXPECT(now[0] > before[0] && now[1] >= UINT64(asked.QuadPart) && std::abs(gpu - cpu) < 0.01);
    before[0] = now[0], before[1] = now[1];
    CloseHandle(p.hProcess), CloseHandle(p.hThread), CloseHandle(at_work);
  }
  printf("%d processes killed: %s\n", times, at);
}

// Needs lose.dll in the place of vulkan-1.dll.
static void lost(IDXGIAdapter *adapter) {
  auto *lose_now = reinterpret_cast<void (*)(bool)>(reinterpret_cast<void *>(GetProcAddress(GetModuleHandleA("vulkan-1.dll"), "lose_now")));
  if (!lose_now) return;
  double start = seconds();
  {
    Device x(adapter);
    x.run(), x.wait();
    lose_now(true);
    ID3D12CommandList *all[] = {x.l};
    x.q->ExecuteCommandLists(1, all);
    x.q->Signal(x.f, ++x.n), x.f->SetEventOnCompletion(x.n, nullptr);
    HRESULT r = x.d->GetDeviceRemovedReason();
    printf("a lost device: %08lx after %.1f s\n", static_cast<unsigned long>(r), seconds() - start);
    EXPECT(r < 0 && seconds() - start < 5);
    x.lost = true;
  }
  lose_now(false);
  Device again(adapter);
  again.run(), again.wait();
  puts("another device works");
}

static LONG WINAPI crashed(EXCEPTION_POINTERS *e) {
  auto *at = static_cast<char *>(e->ExceptionRecord->ExceptionAddress);
  if (!at) {
#ifdef __aarch64__
    at = reinterpret_cast<char *>(e->ContextRecord->Lr);
#else
    at = *reinterpret_cast<char **>(e->ContextRecord->Rsp);
#endif
    printf("a call of 0 from\n");
  }
  HMODULE in = nullptr;
  char name[MAX_PATH] = "?";
  GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, at, &in);
  if (in) GetModuleFileNameA(in, name, sizeof name);
  printf("FAILED: exception %08lx at %s+%llx\n", e->ExceptionRecord->ExceptionCode, name, static_cast<unsigned long long>(at - reinterpret_cast<char *>(in)));
  ExitProcess(1);
}

int main(int argc, char **argv) {
  SetUnhandledExceptionFilter(crashed);
  setvbuf(stdout, nullptr, _IONBF, 0);
  IDXGIFactory4 *f;
  IDXGIAdapter *first, *warp;
  DXGI_ADAPTER_DESC desc;
  DO(CreateDXGIFactory1(IID_PPV_ARGS(&f)));
  DO(f->EnumAdapters(0, &first));
  DO(f->EnumWarpAdapter(IID_PPV_ARGS(&warp)));
  if (argc > 2 && !strcmp(argv[1], "asking")) ask_for_ever(first, reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(strtoull(argv[2], nullptr, 10))));
  if (argc > 2 && !strcmp(argv[1], "working")) work_for_ever(first, reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(strtoull(argv[2], nullptr, 10))));
  first->GetDesc(&desc);
  printf("the first adapter is %ls\n", desc.Description);
  auto own = triangle(first, too_much), theirs = triangle(warp);
  constexpr UINT CLEAR = 0xffff0000;
  size_t covered = 0, elsewhere = 0, rounded = 0;
  int most = 0;
  for (size_t i = 0; i < own.size(); i++) {
    covered += own[i] != CLEAR, elsewhere += (own[i] != CLEAR) != (theirs[i] != CLEAR), rounded += own[i] != theirs[i];
    for (int shift = 0; shift < 32; shift += 8) most = std::max(most, std::abs(int(own[i] >> shift & 255) - int(theirs[i] >> shift & 255)));
  }
  printf("triangle: middle %08x corner %08x, %zu pixels covered, %zu elsewhere, %zu colors differ by at most %d\n", own[SIDE / 2 * SIDE + SIDE / 2], own[0], covered, elsewhere, rounded, most);
  EXPECT(covered > 100 && !elsewhere && most <= 1 && own[0] == CLEAR);
  same_pictures(first, warp);
  changes(first, false), changes(warp, true);
  clock(first), clock(warp);
  times(first), times(warp);
  order(first);
  left_waiting(first);
  killed(first, "working", 5), killed(first, "asking", 30);
  lost(first);
  puts(failed ? "guest_test12: FAILED" : "guest_test12: ok");
  return failed;
}
