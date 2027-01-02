// A shader in the form that programs give to Direct3D, made from what a driver gets of it.
#pragma once
#include <vector>

#include "ddi.h"

// The name of every register of a signature that is not a system value; its index is the register's.
constexpr char REGISTER[] = "R";

constexpr char STREAM_ENTRY[] = "S"; // with its index, of the piece of a vertex that goes to a buffer

std::vector<uint32_t> container(const uint32_t *tokens, const ddi::Signatures &);
std::vector<uint32_t> container(const uint32_t *tokens, const ddi::TessellationSignatures &);
// Says also, under names of its own, where each piece that goes to a buffer comes from.
std::vector<uint32_t> container(const ddi::StreamOutput &, const ddi::Signatures &);
// With an input signature alone, for a layout of vertices.
std::vector<uint32_t> container(const ddi::CreateElementLayout &);
