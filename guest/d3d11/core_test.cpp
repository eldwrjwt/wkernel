// Runs the core on the system it is built on, as d3d11.dll would, without DXVK.
#include "core.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "shader.h"

System host = {nullptr, [] { return 0xb100u; }, nullptr, nullptr}; // D3D_FEATURE_LEVEL_11_1
#define EXPECT(x) ((x) ? (void)0 : (printf("FAILED, line %d: %s\n", __LINE__, #x), exit(1)))

// What a picture does not show: every field of a signature is where DXVK reads it.
static void test_container() {
  const uint32_t tokens[] = {0x00010050, 3, 0x0100003e};
  const ddi::SignatureEntry in[] = {{0, 2, 7, 1, 0}, {6, 5, 1, 2, 3}}; // v2.xyz uint; v5.x sint, the vertex's number
  auto code = container(tokens, {in, 2, nullptr, 0});
  auto *bytes = reinterpret_cast<const char *>(code.data());
  EXPECT(!memcmp(bytes, "DXBC", 4) && code[6] == code.size() * 4 && code[7] == 3);
  const uint32_t *s = &code[code[8] / 4], *data = s + 2;
  EXPECT(!memcmp(s, "ISG1", 4) && data[0] == 2 && data[1] == 8);
  auto name = [&](const uint32_t *e) { return reinterpret_cast<const char *>(data) + e[1]; };
  const uint32_t first[] = {2, 0, 1, 2, 0x707, 0}, second[] = {0, 6, 2, 5, 0x101, 3}; // from the index on
  EXPECT(!strcmp(name(data + 2), REGISTER) && !memcmp(data + 4, first, sizeof first));
  EXPECT(!strcmp(name(data + 10), "SV_VertexID") && !memcmp(data + 12, second, sizeof second));
  const uint32_t *t = &code[code[10] / 4];
  EXPECT(!memcmp(t, "SHEX", 4) && t[1] == sizeof tokens && !memcmp(t + 2, tokens, sizeof tokens));
  EXPECT(t + 2 + 3 == code.data() + code.size());
}

int main() {
  test_container();
  ddi::AdapterTable t = {};
  ddi::OpenAdapter o = {};
  o.table = &t;
  EXPECT(open_adapter(&o) == ddi::OK && o.adapter);

  uint32_t n = 0;
  EXPECT(t.get_supported_versions(o.adapter, &n, nullptr) == ddi::OK && n == 1);
  uint64_t v[2] = {0, 7};
  EXPECT(t.get_supported_versions(o.adapter, &n, v) == ddi::OK && v[0] == ddi::WDDM_2_2 && v[1] == 7);

  uint32_t data[3] = {9, 9, 9};
  ddi::GetCaps c = {ddi::PIPELINE, nullptr, data, 4};
  EXPECT(t.get_caps(o.adapter, &c) == ddi::OK && data[0] == 7 && data[1] == 9);
  host.level = [] { return 0xa000u; };
  EXPECT(t.get_caps(o.adapter, &c) == ddi::OK && data[0] == 1);
  c = {ddi::OPTIONS, nullptr, data, 8};
  EXPECT(t.get_caps(o.adapter, &c) == ddi::OK && data[0] == 0 && data[1] == 0 && data[2] == 9);
  c.size = 4; // no room for both
  EXPECT(t.get_caps(o.adapter, &c) == ddi::INVALID);
  c.type = ddi::Caps(1);
  EXPECT(t.get_caps(o.adapter, &c) == ddi::INVALID);
  EXPECT(t.close_adapter(o.adapter) == ddi::OK);
  puts("ok");
}
