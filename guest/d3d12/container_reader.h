// For the tests: takes a container apart, as the runtime does before it calls a driver.
#pragma once
#include <string.h>

#include <memory>
#include <vector>

#include "shader.h"

struct Apart {
  std::unique_ptr<uint32_t[]> code; // of its exact size, so that a tool for memory sees who reads too far
  std::vector<ddi::SignatureEntry> entries[3];
  ddi::Signatures signatures = {};

  Apart(const unsigned char *file) {
    auto word = [&](size_t at) { uint32_t w; return memcpy(&w, file + at, 4), w; };
    for (uint32_t i = 0; i < word(28); i++) {
      uint32_t at = word(32 + i * 4), size = word(at + 4);
      const unsigned char *data = file + at + 8;
      auto is = [&](const char *tag) { return !memcmp(file + at, tag, 4); };
      if (is("DXIL")) {
        code.reset(new uint32_t[size / 4]);
        memcpy(code.get(), data, size);
      }
      int which = is("ISG1") ? 0 : is("OSG1") ? 1 : is("PSG1") ? 2 : -1;
      if (which < 0) continue;
      uint32_t edges = 0;
      for (uint32_t k = 0; k < word(at + 8); k++) {
        uint32_t e[8];
        memcpy(e, data + 8 + k * 32, 32);
        // The runtime numbers each factor of a triangle; targets and depth have no number with it.
        uint32_t value = e[3] == 13 ? 17 + edges++ : e[3] == 14 ? 20 : e[3] >= 64 ? 0 : e[3];
        entries[which].push_back({value, e[5], uint8_t(e[6]), e[4], e[7]});
      }
    }
    auto list = [&](int i) { return ddi::Signature{entries[i].data(), uint32_t(entries[i].size())}; };
    signatures = {list(0), list(1), list(2)};
  }
  ddi::CreateShader arguments(ddi::RootSignature *root = nullptr) const { return {root, code.get(), &signatures, 0, {}, {}}; }
};
