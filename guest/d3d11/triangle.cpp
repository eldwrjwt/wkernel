// triangle.exe D3D11.DLL DRIVER FILE [SECONDS]: draws a triangle with that library, writes the picture
// to FILE (width, height, then the pixels), and shows it in a window for so long. DRIVER is "hardware"
// or "warp", Windows's own renderer, whose picture is the one to compare with.
#include <windows.h>
#include <d3d11.h>
#include <d3dcompiler.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { W = 256, H = 256 };
static const char shader[] = R"(
struct V { float4 at : SV_Position; float3 color : COLOR; };
cbuffer C { float4 scale; };
V vs(float2 at : POSITION, float3 color : COLOR) { V v; v.at = float4(at * scale.xy, 0, 1); v.color = color; return v; }
float4 ps(V v) : SV_Target { return float4(v.color, 1); }
)";

static void check(const char *what, HRESULT r) {
  if (FAILED(r)) {
    printf("FAILED: %s: %08lx\n", what, (unsigned long)r);
    fflush(stdout);
    TerminateProcess(GetCurrentProcess(), 1);
  }
}
#define DO(f, ...) check(#f, f(__VA_ARGS__))

static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM a, LPARAM b) { return DefWindowProcW(w, m, a, b); }
static void show(const unsigned char *pixels, int seconds) {
  WNDCLASSW c = {};
  c.lpfnWndProc = proc;
  c.lpszClassName = L"triangle";
  RegisterClassW(&c);
  HWND w = CreateWindowExW(WS_EX_TOPMOST, L"triangle", L"", WS_POPUP | WS_VISIBLE, 40, 40, W, H, 0, 0, 0, 0);
  check("window", w ? S_OK : HRESULT_FROM_WIN32(GetLastError()));
  BITMAPINFO i = {};
  i.bmiHeader = {sizeof i.bmiHeader, W, -H, 1, 32, BI_RGB, 0, 0, 0, 0, 0};
  for (int n = 0; n < 10 * seconds; n++) {
    MSG m;
    while (PeekMessageW(&m, 0, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    HDC d = GetDC(w);
    if (!SetDIBitsToDevice(d, 0, 0, W, H, 0, 0, 0, H, pixels, &i, DIB_RGB_COLORS)) check("SetDIBitsToDevice", E_FAIL);
    ReleaseDC(w, d);
    Sleep(100);
  }
}

int main(int argc, char **argv) {
  if (argc < 4) return 2;
  HMODULE lib = LoadLibraryExA(argv[1], 0, LOAD_WITH_ALTERED_SEARCH_PATH);
  check(argv[1], lib ? S_OK : HRESULT_FROM_WIN32(GetLastError()));
  auto create = (PFN_D3D11_CREATE_DEVICE)(void *)GetProcAddress(lib, "D3D11CreateDevice");
  ID3D11Device *d;
  ID3D11DeviceContext *c;
  D3D_FEATURE_LEVEL level = D3D_FEATURE_LEVEL_11_0;
  bool warp = !strcmp(argv[2], "warp");
  DO(create, 0, warp ? D3D_DRIVER_TYPE_WARP : D3D_DRIVER_TYPE_HARDWARE, 0, 0, &level, 1, D3D11_SDK_VERSION, &d, 0, &c);

  D3D11_TEXTURE2D_DESC t = {W, H, 1, 1, DXGI_FORMAT_B8G8R8A8_UNORM, {1, 0}, D3D11_USAGE_DEFAULT, D3D11_BIND_RENDER_TARGET, 0, 0};
  ID3D11Texture2D *to, *back;
  DO(d->CreateTexture2D, &t, 0, &to);
  t.Usage = D3D11_USAGE_STAGING, t.BindFlags = 0, t.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
  DO(d->CreateTexture2D, &t, 0, &back);
  ID3D11RenderTargetView *view;
  DO(d->CreateRenderTargetView, to, 0, &view);

  HMODULE compiler = LoadLibraryA("d3dcompiler_47.dll");
  check("d3dcompiler_47.dll", compiler ? S_OK : HRESULT_FROM_WIN32(GetLastError()));
  auto compile = (pD3DCompile)(void *)GetProcAddress(compiler, "D3DCompile");
  ID3DBlob *vs, *ps;
  DO(compile, shader, sizeof shader - 1, 0, 0, 0, "vs", "vs_5_0", 0, 0, &vs, 0);
  DO(compile, shader, sizeof shader - 1, 0, 0, 0, "ps", "ps_5_0", 0, 0, &ps, 0);
  ID3D11VertexShader *v;
  ID3D11PixelShader *p;
  DO(d->CreateVertexShader, vs->GetBufferPointer(), vs->GetBufferSize(), 0, &v);
  DO(d->CreatePixelShader, ps->GetBufferPointer(), ps->GetBufferSize(), 0, &p);
  D3D11_INPUT_ELEMENT_DESC e[] = {{"POSITION", 0, DXGI_FORMAT_R32G32_FLOAT, 0, 0, D3D11_INPUT_PER_VERTEX_DATA, 0},
                                  {"COLOR", 0, DXGI_FORMAT_R32G32B32_FLOAT, 0, 8, D3D11_INPUT_PER_VERTEX_DATA, 0}};
  ID3D11InputLayout *layout;
  DO(d->CreateInputLayout, e, 2, vs->GetBufferPointer(), vs->GetBufferSize(), &layout);

  const float corners[] = {0, .9f, 1, 0, 0, .9f, -.8f, 0, 1, 0, -.9f, -.8f, 0, 0, 1};
  const float scale[] = {.9f, .9f, 0, 0};
  D3D11_BUFFER_DESC b = {sizeof corners, D3D11_USAGE_IMMUTABLE, D3D11_BIND_VERTEX_BUFFER, 0, 0, 0};
  D3D11_SUBRESOURCE_DATA s = {corners, 0, 0};
  ID3D11Buffer *vertices, *constants;
  DO(d->CreateBuffer, &b, &s, &vertices);
  b.ByteWidth = sizeof scale, b.BindFlags = D3D11_BIND_CONSTANT_BUFFER, s.pSysMem = scale;
  DO(d->CreateBuffer, &b, &s, &constants);

  const float clear[] = {.1f, .2f, .3f, 1};
  D3D11_VIEWPORT port = {0, 0, W, H, 0, 1};
  UINT stride = 20, offset = 0;
  c->OMSetRenderTargets(1, &view, 0);
  c->RSSetViewports(1, &port);
  c->ClearRenderTargetView(view, clear);
  c->IASetInputLayout(layout);
  c->IASetVertexBuffers(0, 1, &vertices, &stride, &offset);
  c->IASetPrimitiveTopology(D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
  c->VSSetShader(v, 0, 0);
  c->VSSetConstantBuffers(0, 1, &constants);
  c->PSSetShader(p, 0, 0);
  c->Draw(3, 0);
  c->CopyResource(back, to);
  D3D11_MAPPED_SUBRESOURCE m;
  DO(c->Map, back, 0, D3D11_MAP_READ, 0, &m);
  static unsigned char pixels[W * H * 4];
  for (int y = 0; y < H; y++) memcpy(pixels + y * W * 4, (char *)m.pData + y * m.RowPitch, W * 4);
  c->Unmap(back, 0);

  FILE *f = fopen(argv[3], "wb");
  check(argv[3], f ? S_OK : E_FAIL);
  unsigned size[] = {W, H};
  fwrite(size, sizeof size, 1, f);
  fwrite(pixels, sizeof pixels, 1, f);
  fclose(f);
  printf("drawn with %s\n", argv[1]);
  fflush(stdout);
  if (argc > 4) show(pixels, atoi(argv[4]));
  return 0;
}
