// A shader in the form that programs give to Direct3D, made from what a driver gets of it.
#pragma once
#include <vector>

#include "ddi.h"

// The name of every element of a signature. Its index says where the element is, which is the same in
// the two stages that it joins: elements that share a register have different ones.
constexpr char ELEMENT[] = "R";
constexpr uint32_t element_index(uint32_t register_id, uint32_t mask) {
  return register_id * 4 + (mask & 1 ? 0 : mask & 2 ? 1 : mask & 4 ? 2 : mask & 8 ? 3 : 0);
}

// What a token for version and kind says of the kind, in DXIL and in DXBC.
enum class Stage : uint32_t { PIXEL, VERTEX, GEOMETRY, HULL, DOMAIN_, COMPUTE };

// Null, or what is wrong. All lengths and counts come from a program, by way of the runtime. They are
// checked against each other and against the limits of Direct3D. How much memory there really is behind
// the pointers only the runtime knows.
const char *container(Stage, const uint32_t *code, const ddi::Signatures *, std::vector<uint32_t> &out);
