// Tests without a GPU of what the core makes of shaders, root signatures and layouts.
#include <stdio.h>
#include <stdlib.h>

#include "container_reader.h"
#include "core.h"
#include "parts.h"
#include "shaders.h"

System host;

static int failed;
#define EXPECT(x) do { if (!(x)) failed++, printf("%s:%d: not so: %s\n", __FILE__, __LINE__, #x); } while (0)

static uint32_t word(const std::vector<uint32_t> &c, size_t byte) { return c[byte / 4]; }
// The data of a chunk, or null.
static const uint32_t *chunk(const std::vector<uint32_t> &c, const char *tag, uint32_t *size = nullptr) {
  for (uint32_t i = 0; i < c[7]; i++) {
    uint32_t at = c[8 + i];
    if (memcmp(&c[at / 4], tag, 4)) continue;
    if (size) *size = word(c, at + 4);
    return &c[at / 4 + 2];
  }
  return nullptr;
}

static void shaders() {
  struct {
    const unsigned char *file;
    size_t size;
    Stage stage;
    uint32_t patch;
  } all[] = {{vertex_shader, sizeof vertex_shader, Stage::VERTEX, 0},       {pixel_shader, sizeof pixel_shader, Stage::PIXEL, 0},
             {hull_shader, sizeof hull_shader, Stage::HULL, 5},             {domains_shader, sizeof domains_shader, Stage::DOMAIN_, 5},
             {geometry_shader, sizeof geometry_shader, Stage::GEOMETRY, 0}, {compute_shader, sizeof compute_shader, Stage::COMPUTE, 0}};
  for (auto &s : all) {
    Apart a(s.file);
    std::vector<uint32_t> c;
    EXPECT(!container(s.stage, a.code.get(), &a.signatures, c));
    EXPECT(c[6] == c.size() * 4);
    uint32_t size = 0;
    const uint32_t *code = chunk(c, "DXIL", &size);
    EXPECT(code && size == a.code[1] * 4 && !memcmp(code, a.code.get(), size));
    const char *tags[] = {"ISG1", "OSG1", "PSG1"};
    for (int i = 0; i < 3; i++) {
      const uint32_t *w = chunk(c, tags[i], &size);
      EXPECT(!w == (i == 2 && !s.patch));
      if (!w) continue;
      EXPECT(w[0] == a.entries[i].size() && (i < 2 || w[0] == s.patch));
      for (uint32_t k = 0; k < w[0]; k++) {
        const uint32_t *e = w + 2 + k * 8;
        EXPECT(e[1] < size && !strcmp(reinterpret_cast<const char *>(w) + e[1], ELEMENT));
        for (uint32_t other = 0; other < k; other++) EXPECT(w[2 + other * 8 + 2] != e[2]); // each has an index of its own
        EXPECT(e[3] < 17);
      }
    }
    // Every other stage refuses it.
    for (auto other : {Stage::PIXEL, Stage::VERTEX, Stage::GEOMETRY, Stage::HULL, Stage::DOMAIN_, Stage::COMPUTE})
      EXPECT(other == s.stage || container(other, a.code.get(), &a.signatures, c));
  }
}

static void damaged_shaders() {
  Apart a(vertex_shader);
  std::vector<uint32_t> c;
  const uint32_t length = a.code[1];
  // Every value that says where something is: at its edges, and anything else.
  const uint32_t values[] = {0, 1, 2, 3, 4, 5, 6, 7, 15, 16, 17, 20, length - 1, length, length * 4, length * 4 - 8, length * 4 - 24, length * 4 - 23,
                             0x7fffffff, 0x80000000, 0xfffffff0, 0xfffffffc, 0xffffffff};
  for (int at : {0, 1, 2, 4, 5, 6})
    for (uint32_t v : values) {
      uint32_t before = a.code[at];
      if (v == before) continue;
      a.code[at] = v;
      EXPECT(container(Stage::VERTEX, a.code.get(), &a.signatures, c)); // each number has another that it must agree with
      a.code[at] = before;
    }
  EXPECT(container(Stage::VERTEX, nullptr, &a.signatures, c));
  EXPECT(container(Stage::VERTEX, a.code.get(), nullptr, c));
  auto signature = [&](auto change) {
    Apart b(vertex_shader);
    change(b);
    return container(Stage::VERTEX, b.code.get(), &b.signatures, c);
  };
  EXPECT(!signature([](Apart &) {}));
  EXPECT(signature([](Apart &b) { b.signatures.input.count = 0xffffffff; }));
  EXPECT(signature([](Apart &b) { b.signatures.output.count = 513; }));
  EXPECT(signature([](Apart &b) { b.signatures.input.entries = nullptr; }));
  EXPECT(signature([](Apart &b) { b.entries[0][1].register_id = 32; }));
  EXPECT(signature([](Apart &b) { b.entries[1][1].mask = 0x11; }));
  EXPECT(signature([](Apart &b) { b.entries[1][0].type = 77; }));
  EXPECT(!signature([](Apart &b) { b.signatures.patch.count = 0xffffffff; })); // is not there for this stage
  const uint32_t dxbc[] = {0x00010050, 3, 0x0100003e}, old[] = {0x00010030, 3, 0}; // vs_5_0 with ret, vs_3_0
  ddi::Signatures none = {};
  EXPECT(!container(Stage::VERTEX, dxbc, &none, c) && chunk(c, "SHEX"));
  EXPECT(container(Stage::VERTEX, old, &none, c));
  auto tokens = [&](std::vector<uint32_t> t) {
    t.insert(t.begin(), {0x00010050, uint32_t(t.size() + 2)});
    std::unique_ptr<uint32_t[]> exact(new uint32_t[t.size()]);
    memcpy(exact.get(), t.data(), t.size() * 4);
    return container(Stage::VERTEX, exact.get(), &none, c);
  };
  EXPECT(!tokens({53, 3, 0, 0x0100003e})); // 53 is data, with its length after it
  EXPECT(tokens({53, 1, 0, 0x0100003e}));
  EXPECT(tokens({53, 0xffffffff, 0, 0x0100003e}));
  EXPECT(tokens({0x0100003e, 53}));
  EXPECT(tokens({0x0000003e}));
  EXPECT(tokens({0x0200003e}));
}

static void root_signatures() {
  const ddi::Range ranges[] = {{0, 5, 3, 7, 2, 11}, {1, ~0u, 4, 8, 3, 21}}, samplers[] = {{3, 2, 6, 9, 0, 31}};
  ddi::RootParameter p[6] = {};
  p[0].type = ddi::RootParameter::TABLE, p[0].table = {2, ranges}, p[0].visibility = 5;
  p[1].type = ddi::RootParameter::TABLE, p[1].table = {1, samplers}, p[1].visibility = 1;
  p[2].type = ddi::RootParameter::CONSTANTS, p[2].constants = {13, 14, 15};
  p[3].type = ddi::RootParameter::CONSTANT_BUFFER, p[3].descriptor = {17, 18, 8};
  p[4].type = ddi::RootParameter::SHADER_RESOURCE, p[4].descriptor = {19, 20, 2};
  p[5].type = ddi::RootParameter::UNORDERED_ACCESS, p[5].descriptor = {22, 23, 0};
  const ddi::StaticSampler s[] = {{0x55, {1, 2, 3}, 1.5f, 6, 2, 2, 2.5f, 9.5f, 41, 42, 4, 0}};
  ddi::RootSignatureDesc d = {6, p, 1, s, 0x41};
  ddi::CreateRootSignature c = {ddi::ROOT_SIGNATURE_1_2, &d, 1};

  // It goes on as it is, so what the API calls the same has to be at the same place.
  D3D12_ROOT_PARAMETER1 same[6];
  D3D12_DESCRIPTOR_RANGE1 range;
  D3D12_STATIC_SAMPLER_DESC1 sampler;
  memcpy(same, p, sizeof p), memcpy(&range, &ranges[1], sizeof range), memcpy(&sampler, s, sizeof sampler);
  EXPECT(same[0].DescriptorTable.NumDescriptorRanges == 2 && static_cast<const void *>(same[0].DescriptorTable.pDescriptorRanges) == ranges &&
          same[0].ShaderVisibility == D3D12_SHADER_VISIBILITY_PIXEL);
  EXPECT(range.RangeType == D3D12_DESCRIPTOR_RANGE_TYPE_UAV && range.NumDescriptors == ~0u && range.BaseShaderRegister == 4 &&
         range.RegisterSpace == 8 && range.Flags == 3 && range.OffsetInDescriptorsFromTableStart == 21);
  EXPECT(same[2].Constants.ShaderRegister == 13 && same[2].Constants.RegisterSpace == 14 && same[2].Constants.Num32BitValues == 15);
  EXPECT(same[3].ParameterType == D3D12_ROOT_PARAMETER_TYPE_CBV && same[3].Descriptor.RegisterSpace == 18 && same[3].Descriptor.Flags == 8);
  EXPECT(sampler.Filter == 0x55 && sampler.AddressW == 3 && sampler.MipLODBias == 1.5f && sampler.BorderColor == 2 && sampler.MaxLOD == 9.5f &&
         sampler.ShaderRegister == 41 && sampler.ShaderVisibility == D3D12_SHADER_VISIBILITY_GEOMETRY);

  ID3D12RootSignature *out = nullptr;
  HRESULT r;
  auto wrong = [&](auto change) {
    ddi::RootSignatureDesc before = d;
    ddi::RootParameter parameters[6];
    memcpy(parameters, p, sizeof p);
    ddi::CreateRootSignature all = c;
    change(all);
    const char *w = make_root_signature(nullptr, c.version == all.version ? c : all, &out, r);
    d = before;
    memcpy(p, parameters, sizeof p);
    return w && r == E_INVALIDARG && !out;
  };
  EXPECT(wrong([](auto &all) { all.version = 2; }));
  EXPECT(wrong([&](auto &) { d.count = 65; }));
  EXPECT(wrong([&](auto &) { d.count = ~0u; }));
  EXPECT(wrong([&](auto &) { d.parameters = nullptr; }));
  EXPECT(wrong([&](auto &) { d.sampler_count = 1 << 30; }));
  EXPECT(wrong([&](auto &) { d.samplers = nullptr; }));
  EXPECT(wrong([&](auto &) { p[0].table.count = ~0u; }));
  EXPECT(wrong([&](auto &) { p[0].table.ranges = nullptr; }));
  EXPECT(wrong([&](auto &) { p[2].constants.count = 57; })); // 1 + 1 + 57 + 2 + 2 + 2
  EXPECT(wrong([&](auto &) { p[2].constants.count = ~0u; }));
  EXPECT(wrong([&](auto &) { p[3].type = ddi::RootParameter::Type(5); }));
  EXPECT(wrong([&](auto &) { p[3].visibility = 8; }));
}

static void layouts() {
  ddi::InputElement e[33] = {{2, 4, 16, 0, 0, 0}, {3, 16, 7, 1, 7, 1}, {4, 32, 28, 0, 0, 2}};
  ddi::ElementLayout l;
  EXPECT(!fill_layout({e, 3}, l) && l.count == 3);
  const D3D12_INPUT_ELEMENT_DESC &second = l.elements[1];
  EXPECT(!strcmp(second.SemanticName, ELEMENT) && second.SemanticIndex == 4 && second.InputSlot == 3 && second.AlignedByteOffset == 16 &&
         second.Format == DXGI_FORMAT_R32G32B32_UINT && second.InputSlotClass == D3D12_INPUT_CLASSIFICATION_PER_INSTANCE_DATA &&
         second.InstanceDataStepRate == 7);
  EXPECT(fill_layout({e, 33}, l) && !l.count);
  EXPECT(fill_layout({nullptr, 1}, l));
  e[1].input_register = 32;
  EXPECT(fill_layout({e, 3}, l));
  e[1].input_register = 1, e[1].slot = 32;
  EXPECT(fill_layout({e, 3}, l));
}

// No place in a table may be empty, and what is not written says so once and fails.
static void tables() {
  auto full = [](const auto &t) {
    void *all[sizeof t / sizeof(void *)];
    memcpy(all, &t, sizeof t);
    for (void *p : all) if (!p) return false;
    return true;
  };
  EXPECT(full(device_table) && full(command_list_table) && full(command_queue_table) && full(table_27));
  static int lines, lost;
  host.log = [](const char *) { lines++; };
  ddi::Callbacks callbacks = {};
  callbacks.set_error = [](void *, ddi::Result r) { lost += r == ddi::NOT_IMPLEMENTED; };
  alignas(16) char memory[256] = {};
  auto *d = reinterpret_cast<ddi::Device *>(memory);
  ddi::CreateDevice c = {nullptr, 0, 0, nullptr, d, &callbacks, 0};
  EXPECT(device_size() <= sizeof memory);
  struct NoDevice : IUnknown {
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID, void **p) override { return *p = nullptr, 0; }
    ULONG STDMETHODCALLTYPE AddRef() override { return 1; }
    ULONG STDMETHODCALLTYPE Release() override { return 1; }
  } none;
  EXPECT(create_device(reinterpret_cast<ID3D12Device *>(&none), c) == ddi::OK);
  auto call = [&](void *f) { return reinterpret_cast<size_t (*)(ddi::Device *)>(f)(d); };
  EXPECT(int32_t(call(device_table.create_scheduling_group)) == ddi::OUT_OF_MEMORY && lines == 1 && !lost);
  EXPECT(int32_t(call(device_table.create_scheduling_group)) == ddi::OUT_OF_MEMORY && lines == 1 && !lost);
  EXPECT(call(device_table.scheduling_group_size) == sizeof(void *) && !lost);
  call(device_table.create_mesh_shader);
  EXPECT(lost == 1 && lines == 3);
  EXPECT(call(device_table.program_identifier) == reinterpret_cast<size_t>(d)); // the place for a structure
  host.log = nullptr;
}

int main() {
  tables();
  shaders();
  damaged_shaders();
  root_signatures();
  layouts();
  puts(failed ? "core_test: FAILED" : "core_test: ok");
  return failed != 0;
}
