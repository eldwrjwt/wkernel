// share_test.exe [warp]: textures that two devices use, in this process and in two. The first adapter's
// driver is tested, or WARP, to compare with.
#include <d3d11_4.h>
#include <dxgi1_6.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <memory>

#define EXPECT(x) ((x) ? (void)0 : (printf("FAILED, line %d: %s\n", __LINE__, #x), exit(1)))
#define DO(x) [&] { HRESULT result = (x); if (result < 0) printf("FAILED, line %d: %s: %08lx\n", __LINE__, #x, (unsigned long)result), exit(1); }()

static double now() { return std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now().time_since_epoch()).count(); }
static bool warp;
constexpr UINT W = 129, H = 65, BY_MUTEX = D3D11_RESOURCE_MISC_SHARED_KEYEDMUTEX, BY_NT = D3D11_RESOURCE_MISC_SHARED_NTHANDLE;

template <class T, class F> static T *as(F *from) {
  T *t;
  DO(from->QueryInterface(__uuidof(T), reinterpret_cast<void **>(&t)));
  return t;
}

struct Device {
  ID3D11Device1 *d;
  ID3D11DeviceContext *c;
  Device() {
    D3D_FEATURE_LEVEL l = D3D_FEATURE_LEVEL_11_0;
    ID3D11Device *first;
    DO(D3D11CreateDevice(nullptr, warp ? D3D_DRIVER_TYPE_WARP : D3D_DRIVER_TYPE_HARDWARE, nullptr, D3D11_CREATE_DEVICE_BGRA_SUPPORT, &l, 1,
                         D3D11_SDK_VERSION, &first, nullptr, &c));
    d = as<ID3D11Device1>(first), first->Release();
  }
  ~Device() {
    DO(d->GetDeviceRemovedReason());
    c->Release(), d->Release();
  }
  ID3D11Texture2D *make(DXGI_FORMAT f, UINT misc, UINT w = W, UINT h = H) {
    D3D11_TEXTURE2D_DESC t = {w, h, 1, 1, f, {1, 0}, D3D11_USAGE_DEFAULT, D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE, 0, misc};
    ID3D11Texture2D *out;
    DO(d->CreateTexture2D(&t, nullptr, &out));
    return out;
  }
  ID3D11Texture2D *open(HANDLE h, bool nt) {
    ID3D11Texture2D *t;
    if (nt) DO(d->OpenSharedResource1(h, __uuidof(ID3D11Texture2D), reinterpret_cast<void **>(&t)));
    else DO(d->OpenSharedResource(h, __uuidof(ID3D11Texture2D), reinterpret_cast<void **>(&t)));
    return t;
  }
  // All of it, and then one pixel in the last corner.
  void paint(ID3D11Texture2D *t, float v) {
    ID3D11RenderTargetView *r;
    DO(d->CreateRenderTargetView(t, nullptr, &r));
    float color[] = {v, v, v, v};
    c->ClearRenderTargetView(r, color);
    r->Release();
  }
  void corner(ID3D11Texture2D *t, UINT8 v, UINT bytes) {
    UINT8 pixel[16];
    memset(pixel, v, sizeof pixel);
    D3D11_BOX b = {W - 1, H - 1, 0, W, H, 1};
    c->UpdateSubresource(t, 0, &b, pixel, bytes, bytes);
  }
  // The first and last pixel, of a byte each.
  struct Seen { int first, last; };
  Seen look(ID3D11Texture2D *t) {
    D3D11_TEXTURE2D_DESC desc;
    t->GetDesc(&desc);
    UINT bytes = desc.Format == DXGI_FORMAT_A8_UNORM || desc.Format == DXGI_FORMAT_R8_UNORM ? 1 : 4;
    desc.Usage = D3D11_USAGE_STAGING, desc.BindFlags = 0, desc.MiscFlags = 0, desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
    ID3D11Texture2D *s;
    DO(d->CreateTexture2D(&desc, nullptr, &s));
    c->CopyResource(s, t);
    D3D11_MAPPED_SUBRESOURCE m;
    DO(c->Map(s, 0, D3D11_MAP_READ, 0, &m));
    auto *p = static_cast<const UINT8 *>(m.pData);
    Seen seen = {p[0], p[(desc.Height - 1) * m.RowPitch + (desc.Width - 1) * bytes]};
    c->Unmap(s, 0), s->Release();
    return seen;
  }
};

static HANDLE handle_of(ID3D11Texture2D *t, UINT misc, DWORD access = DXGI_SHARED_RESOURCE_READ | DXGI_SHARED_RESOURCE_WRITE) {
  HANDLE h = nullptr;
  auto *r = as<IDXGIResource1>(t);
  if (misc & BY_NT) {
    SECURITY_ATTRIBUTES inherited = {sizeof inherited, nullptr, TRUE};
    DO(r->CreateSharedHandle(&inherited, access, nullptr, &h));
  } else {
    DO(r->GetSharedHandle(&h));
  }
  r->Release();
  EXPECT(h);
  return h;
}

// A turn to use a texture, if it has a mutex.
struct Turn {
  IDXGIKeyedMutex *m = nullptr;
  Turn(ID3D11Texture2D *t, UINT misc) { if (misc & BY_MUTEX) m = as<IDXGIKeyedMutex>(t); }
  ~Turn() { if (m) m->Release(); }
  void take(UINT64 key) { if (m) EXPECT(m->AcquireSync(key, 20000) == S_OK); }
  void give(UINT64 key) { if (m) DO(m->ReleaseSync(key)); }
};

// A fence that two devices have. Each lets its GPU wait, and no thread.
struct Line {
  ID3D11DeviceContext4 *c;
  ID3D11Fence *f;
  // Without a handle it makes one.
  Line(Device &d, HANDLE h = nullptr) : c(as<ID3D11DeviceContext4>(d.c)) {
    auto *d5 = as<ID3D11Device5>(d.d);
    auto **out = reinterpret_cast<void **>(&f);
    if (h) DO(d5->OpenSharedFence(h, __uuidof(ID3D11Fence), out));
    else DO(d5->CreateFence(0, D3D11_FENCE_FLAG_SHARED, __uuidof(ID3D11Fence), out));
    d5->Release();
  }
  ~Line() { f->Release(), c->Release(); }
  HANDLE handle(DWORD access = GENERIC_ALL) {
    SECURITY_ATTRIBUTES inherited = {sizeof inherited, nullptr, TRUE};
    HANDLE h;
    DO(f->CreateSharedHandle(&inherited, access, nullptr, &h));
    return h;
  }
  void take(UINT64 n) { DO(c->Wait(f, n)); }
  void give(UINT64 n) { DO(c->Signal(f, n)); }
  // Until the GPU is there.
  void await(UINT64 n) {
    HANDLE e = CreateEventA(nullptr, FALSE, FALSE, nullptr);
    DO(f->SetEventOnCompletion(n, e));
    EXPECT(WaitForSingleObject(e, 20000) == WAIT_OBJECT_0);
    EXPECT(f->GetCompletedValue() >= n);
    CloseHandle(e);
  }
};

static bool near_to(int a, int b) { return abs(a - b) <= 1; }

// What the other side does: sees what was painted, and paints over it.
static void answer(Device &b, ID3D11Texture2D *t, UINT misc, UINT bytes) {
  Turn turn(t, misc);
  turn.take(1);
  Device::Seen s = b.look(t);
  if (!near_to(s.first, 51) || s.last != 0x77) printf("FAILED: the other side sees %d and %d\n", s.first, s.last), exit(1);
  b.paint(t, .6f), b.corner(t, 0x22, bytes);
  b.c->Flush();
  if (!turn.m) b.look(t); // so that it is done
  turn.give(2);
}

struct Kind { const char *name; UINT misc; };
static const Kind KINDS[] = {{"handle", D3D11_RESOURCE_MISC_SHARED}, {"mutex", BY_MUTEX}, {"mutex, NT", BY_MUTEX | BY_NT}, {"NT", D3D11_RESOURCE_MISC_SHARED | BY_NT}};
static const DXGI_FORMAT FORMATS[] = {DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_FORMAT_R8G8B8A8_UNORM, DXGI_FORMAT_A8_UNORM, DXGI_FORMAT_R8_UNORM};

static PROCESS_INFORMATION start(const char *arguments) {
  char self[MAX_PATH], line[MAX_PATH + 200];
  GetModuleFileNameA(nullptr, self, sizeof self);
  snprintf(line, sizeof line, "%s %s%s", self, warp ? "warp " : "", arguments);
  STARTUPINFOA i = {};
  i.cb = sizeof i;
  PROCESS_INFORMATION p;
  EXPECT(CreateProcessA(nullptr, line, nullptr, nullptr, TRUE, 0, nullptr, nullptr, &i, &p));
  return p;
}
static DWORD end(PROCESS_INFORMATION p) {
  DWORD code = 99;
  EXPECT(WaitForSingleObject(p.hProcess, 60000) == WAIT_OBJECT_0);
  GetExitCodeProcess(p.hProcess, &code);
  CloseHandle(p.hProcess), CloseHandle(p.hThread);
  return code;
}

static void exchange(Device &a, Device *b, const Kind &k, DXGI_FORMAT f) {
  UINT bytes = f == DXGI_FORMAT_A8_UNORM || f == DXGI_FORMAT_R8_UNORM ? 1 : 4;
  ID3D11Texture2D *t = a.make(f, k.misc);
  HANDLE h = handle_of(t, k.misc);
  Turn turn(t, k.misc);
  turn.take(0);
  a.paint(t, .2f), a.corner(t, 0x77, bytes);
  a.c->Flush();
  if (!turn.m) a.look(t);
  turn.give(1);
  if (b) {
    ID3D11Texture2D *o = b->open(h, k.misc & BY_NT);
    answer(*b, o, k.misc, bytes);
    o->Release();
  } else {
    char line[100];
    snprintf(line, sizeof line, "other %llu %u %u", (unsigned long long)(uintptr_t)h, k.misc, bytes);
    EXPECT(end(start(line)) == 0);
  }
  turn.take(2);
  Device::Seen s = a.look(t);
  turn.give(0);
  bool good = near_to(s.first, 153) && s.last == 0x22;
  printf("%-10s format %2d, %s: %s\n", k.name, f, b ? "two devices  " : "two processes", good ? "ok" : "FAILED");
  if (!good) printf("  seen %d and %d\n", s.first, s.last), exit(1);
  if (k.misc & BY_NT) CloseHandle(h);
  t->Release();
}

// Each side adds to what the other has left, with much to do for the GPU before. Nobody waits for it: if the
// order were wrong, a number would be.
template <class T> static void order(const char *name, UINT misc, Device &a, Device &b, T make) {
  constexpr UINT LARGE = 2048;
  constexpr int ROUNDS = 60;
  ID3D11Texture2D *t = a.make(DXGI_FORMAT_B8G8R8A8_UNORM, misc), *o = b.open(handle_of(t, misc), false);
  ID3D11Texture2D *large[] = {a.make(DXGI_FORMAT_R32G32B32A32_FLOAT, 0, LARGE, LARGE), b.make(DXGI_FORMAT_R32G32B32A32_FLOAT, 0, LARGE, LARGE)};
  ID3D11Texture2D *seen[] = {a.make(DXGI_FORMAT_B8G8R8A8_UNORM, 0, ROUNDS, 1), b.make(DXGI_FORMAT_B8G8R8A8_UNORM, 0, ROUNDS, 1)};
  Device *who[] = {&a, &b};
  ID3D11Texture2D *its[] = {t, o};
  double waits = 0, most = 0;
  {
    auto turns = make(t, o);
    for (int i = 0; i < ROUNDS; i++) {
      Device &d = *who[i & 1];
      double from = now();
      turns[i & 1]->take(i);
      double took = now() - from;
      D3D11_BOX one = {0, 0, 0, 1, 1, 1};
      d.c->CopySubresourceRegion(seen[i & 1], 0, i, 0, 0, its[i & 1], 0, &one);
      for (int k = 0; k < 4; k++) d.paint(large[i & 1], k / 4.f);
      d.paint(its[i & 1], (i + 1) / 255.f);
      from = now();
      turns[i & 1]->give(i + 1);
      took += now() - from;
      waits += took, most = std::max(most, took);
    }
  }
  double from = now();
  for (int w = 0; w < 2; w++) {
    D3D11_TEXTURE2D_DESC desc;
    seen[w]->GetDesc(&desc);
    desc.Usage = D3D11_USAGE_STAGING, desc.BindFlags = 0, desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
    ID3D11Texture2D *s;
    DO(who[w]->d->CreateTexture2D(&desc, nullptr, &s));
    who[w]->c->CopyResource(s, seen[w]);
    D3D11_MAPPED_SUBRESOURCE m;
    DO(who[w]->c->Map(s, 0, D3D11_MAP_READ, 0, &m));
    for (int i = w ? w : 2; i < ROUNDS; i += 2) {
      int v = static_cast<UINT8 *>(m.pData)[4 * i];
      if (v != i) printf("FAILED: round %d finds %d\n", i, v), exit(1);
    }
    who[w]->c->Unmap(s, 0), s->Release();
  }
  printf("order of %d rounds by %s: ok; taking and giving took %.2f ms a round, %.2f at most; then %.0f ms until the GPU was done\n", ROUNDS, name, waits / ROUNDS, most, now() - from);
  for (auto *x : {t, o, large[0], large[1], seen[0], seen[1]}) x->Release();
}

static void fences(Device &a, Device &b) {
  {
    Line own(a);
    own.give(5), own.await(5), own.take(5), own.give(9), own.await(7), own.await(9);
  }
  order("fence", D3D11_RESOURCE_MISC_SHARED, a, b, [&](auto, auto) {
    auto one = std::make_unique<Line>(a);
    auto two = std::make_unique<Line>(b, one->handle());
    return std::array{std::move(one), std::move(two)};
  });
  // The other process answers each of ours. All is asked for at once, and the kernel refuses a signal that is
  // behind one that it has in its queue, so each has a fence of its own.
  Line asks(a), answers(a);
  char text[100];
  auto number = [](Line &l) { return (unsigned long long)(uintptr_t)l.handle(); };
  snprintf(text, sizeof text, "fence %llu %llu", number(asks), number(answers));
  PROCESS_INFORMATION p = start(text);
  for (UINT64 i = 1; i <= 20; i++) asks.give(i), answers.take(i);
  asks.give(21), asks.await(21);
  EXPECT(answers.f->GetCompletedValue() == 20);
  EXPECT(end(p) == 0);
  puts("fence, two processes: ok");
}

// Nobody ever signals what the device waits for, and it goes all the same.
static void abandoned() {
  Device other;
  Line its(other); // keeps the fence: when that goes, the kernel lets all go on
  double from = now();
  {
    Device a;
    Line line(a, its.handle());
    ID3D11Texture2D *t = a.make(DXGI_FORMAT_B8G8R8A8_UNORM, 0);
    a.paint(t, .2f), line.take(7), a.paint(t, .6f), line.give(8), a.c->Flush();
    Sleep(50);
    EXPECT(line.f->GetCompletedValue() == 0);
    t->Release();
  }
  printf("a wait for nothing: the device went after %.0f ms\n", now() - from);
}

// Only what was opened can be used, and as it was opened.
static void rights(Device &a, Device &b) {
  ID3D11Texture2D *t = a.make(DXGI_FORMAT_B8G8R8A8_UNORM, BY_MUTEX | BY_NT), *o = nullptr;
  HANDLE h = handle_of(t, BY_NT, DXGI_SHARED_RESOURCE_READ);
  HRESULT r = b.d->OpenSharedResource1(h, __uuidof(ID3D11Texture2D), reinterpret_cast<void **>(&o));
  printf("for reading only: %08lx\n", (unsigned long)r);
  if (o) o->Release();
  CloseHandle(h);
  r = b.d->OpenSharedResource(reinterpret_cast<HANDLE>(uintptr_t(0x40001234)), __uuidof(ID3D11Texture2D), reinterpret_cast<void **>(&o));
  printf("a handle that is none: %08lx\n", (unsigned long)r);
  EXPECT(r < 0);
  t->Release();
}

// The maker goes first. What it has made lives on, and goes with the last user.
static void outlives() {
  Device b;
  ID3D11Texture2D *o;
  {
    Device a;
    ID3D11Texture2D *t = a.make(DXGI_FORMAT_A8_UNORM, D3D11_RESOURCE_MISC_SHARED);
    a.paint(t, .2f), a.c->Flush(), a.look(t);
    o = b.open(handle_of(t, 0), false);
    t->Release();
  }
  EXPECT(near_to(b.look(o).first, 51));
  b.paint(o, .6f);
  EXPECT(near_to(b.look(o).first, 153));
  o->Release();
  puts("the maker's device gone first: ok");
}

// Shares with itself for ever, until somebody ends it.
static void busy() {
  for (;;) {
    Device a, b;
    Line one(a), two(b, one.handle());
    for (UINT64 i = 1; i < 20; i += 2) one.give(i), two.take(i), two.give(i + 1), one.take(i + 1);
    for (int i = 0; i < 20; i++) {
      ID3D11Texture2D *t = a.make(DXGI_FORMAT_B8G8R8A8_UNORM, BY_MUTEX, 600, 400), *o = b.open(handle_of(t, 0), false);
      {
        Turn x(t, BY_MUTEX), y(o, BY_MUTEX);
        for (int k = 0; k < 6; k++) x.take(0), a.paint(t, .2f), x.give(1), y.take(1), b.paint(o, .3f), y.give(0);
      }
      o->Release(), t->Release();
    }
  }
}
// The other side of a texture of ours is ended while it uses it, and we go on.
static void killed(int times) {
  Device a;
  for (int i = 0; i < times; i++) {
    ID3D11Texture2D *t = a.make(DXGI_FORMAT_B8G8R8A8_UNORM, D3D11_RESOURCE_MISC_SHARED);
    char line[100];
    snprintf(line, sizeof line, "paint %llu", (unsigned long long)(uintptr_t)handle_of(t, 0));
    PROCESS_INFORMATION p[] = {start(line), start("busy")};
    for (int k = 0; k < 20 + i % 5; k++) a.paint(t, .2f), a.c->Flush(), Sleep(40);
    for (auto &x : p) TerminateProcess(x.hProcess, 7), EXPECT(end(x) == 7);
    a.paint(t, .6f);
    EXPECT(near_to(a.look(t).first, 153));
    t->Release();
  }
  printf("the other side ended in the middle, %d times: ok\n", times);
}

int main(int argc, char **argv) {
  setvbuf(stdout, nullptr, _IONBF, 0);
  if (argc > 1 && !strcmp(argv[1], "warp")) warp = true, argc--, argv++;
  auto handle = [&] { return reinterpret_cast<HANDLE>(uintptr_t(strtoull(argv[2], nullptr, 10))); };
  const char *what = argc > 1 ? argv[1] : "";
  if (!strcmp(what, "other")) {
    Device b;
    UINT misc = strtoul(argv[3], nullptr, 10);
    ID3D11Texture2D *t = b.open(handle(), misc & BY_NT);
    answer(b, t, misc, strtoul(argv[4], nullptr, 10));
    t->Release();
    return 0;
  }
  if (!strcmp(what, "paint")) {
    Device b;
    ID3D11Texture2D *t = b.open(handle(), false);
    for (;;) b.paint(t, .4f), b.c->Flush();
  }
  if (!strcmp(what, "fence")) {
    Device b;
    Line asks(b, handle()), answers(b, reinterpret_cast<HANDLE>(uintptr_t(strtoull(argv[3], nullptr, 10))));
    for (UINT64 i = 1; i <= 20; i++) asks.take(i), answers.give(i);
    asks.await(21);
    return 0;
  }
  if (!strcmp(what, "busy")) busy();
  if (!strcmp(what, "kill")) return killed(argc > 2 ? atoi(argv[2]) : 10), 0;
  {
    Device a, b;
    for (auto &k : KINDS) for (auto f : FORMATS) exchange(a, &b, k, f);
    for (auto &k : KINDS) exchange(a, nullptr, k, DXGI_FORMAT_B8G8R8A8_UNORM);
    order("mutex", BY_MUTEX, a, b, [](auto *t, auto *o) { return std::array{std::make_unique<Turn>(t, BY_MUTEX), std::make_unique<Turn>(o, BY_MUTEX)}; });
    fences(a, b);
    rights(a, b);
  }
  outlives();
  abandoned();
  puts("ok");
}
