// Runs the core on the system it is built on, as d3d11.dll would.
#include "core.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

System host;
#define EXPECT(x) ((x) ? (void)0 : (printf("FAILED, line %d: %s\n", __LINE__, #x), exit(1)))

int main() {
  ddi::AdapterTable t = {};
  ddi::OpenAdapter o = {};
  o.table = &t;
  EXPECT(open_adapter(&o) == ddi::OK && o.adapter);

  uint32_t n = 0;
  EXPECT(t.get_supported_versions(o.adapter, &n, nullptr) == ddi::OK && n == 1);
  uint64_t v[2] = {0, 7};
  EXPECT(t.get_supported_versions(o.adapter, &n, v) == ddi::OK && v[0] == ddi::WDDM_1_3 && v[1] == 7);

  uint32_t data[3] = {9, 9, 9};
  ddi::GetCaps c = {ddi::PIPELINE, nullptr, data, 4};
  EXPECT(t.get_caps(o.adapter, &c) == ddi::OK && data[0] == 7 && data[1] == 9);
  c = {ddi::OPTIONS, nullptr, data, 8};
  EXPECT(t.get_caps(o.adapter, &c) == ddi::OK && data[0] == 0 && data[1] == 0 && data[2] == 9);
  c.size = 4; // no room for both
  EXPECT(t.get_caps(o.adapter, &c) == ddi::INVALID);
  c.type = ddi::Caps(1);
  EXPECT(t.get_caps(o.adapter, &c) == ddi::INVALID);
  EXPECT(t.close_adapter(o.adapter) == ddi::OK);
  puts("ok");
}
