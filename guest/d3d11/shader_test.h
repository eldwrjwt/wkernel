// Shaders for the tests, written as tokens: there is no compiler for them here. Both forms come from
// one source: the bare tokens and signatures of a driver, and the file that a compiler makes.
#pragma once
#include <string.h>

#include <initializer_list>
#include <string>
#include <vector>

#include "ddi.h"

namespace test {

using Words = std::vector<uint32_t>;

// --- Operands

enum Mask { X = 1, Y = 2, Z = 4, W = 8, XY = 3, XYZ = 7, XYZW = 15 };
constexpr uint32_t swizzle(int a, int b, int c, int d) { return a | b << 2 | c << 4 | d << 6; }
constexpr uint32_t AS_IS = swizzle(0, 1, 2, 3), REVERSED = swizzle(3, 2, 1, 0);
enum File { TEMP, INPUT, OUTPUT, SAMPLER = 6, RESOURCE, CONSTANTS };

// Written to: r0.xy, o1.xyzw. Read from: v1.xyzw with a swizzle, or one component four times.
inline Words to(File f, uint32_t n, uint32_t mask) { return {0x00100002u | mask << 4 | f << 12, n}; }
inline Words from(File f, uint32_t n, uint32_t s = AS_IS) { return {0x00100006u | s << 4 | f << 12, n}; }
inline Words one(File f, uint32_t n, uint32_t c) { return from(f, n, c * 0x55); }
inline Words constant(uint32_t slot, uint32_t n) { return {0x00208006u | AS_IS << 4, slot, n}; }
inline Words sampler(uint32_t n) { return {0x00106000, n}; }
inline Words number(float a, float b, float c, float d) {
  float f[] = {a, b, c, d};
  Words w(5, 0x00004002);
  memcpy(&w[1], f, sizeof f);
  return w;
}
inline Words number(float a) { return number(a, a, a, a); }

// --- Instructions

enum Op {
  ITOF = 0x2B, IADD = 0x1E, LD = 0x2D, MAD = 0x32, MOV = 0x36, MUL = 0x38, RET = 0x3E, SAMPLE = 0x45,
  SAMPLE_L = 0x48, UTOF = 0x56, LD_RAW = 0xA5, LD_STRUCTURED = 0xA7,
  DCL_RESOURCE = 0x58, DCL_CONSTANTS, DCL_SAMPLER, DCL_INPUT = 0x5F, DCL_INPUT_SGV, DCL_INPUT_PS = 0x62,
  DCL_OUTPUT = 0x65, DCL_OUTPUT_SIV = 0x67, DCL_TEMPS, DCL_RAW = 0xA1, DCL_STRUCTURED = 0xA2
};
inline Words ins(uint32_t op, std::initializer_list<Words> operands = {}) {
  Words w = {op};
  for (auto &o : operands) w.insert(w.end(), o.begin(), o.end());
  w[0] |= uint32_t(w.size()) << 24;
  return w;
}
enum Kind { OF_BUFFER = 1, OF_1D, OF_2D, OF_3D = 5, OF_CUBE, OF_2D_ARRAY = 8 };
inline Words dcl_resource(uint32_t n, Kind k) { return ins(DCL_RESOURCE | k << 11, {{0x00107000, n, 0x5555}}); } // float4
inline Words dcl_sampler(uint32_t n) { return ins(DCL_SAMPLER, {sampler(n)}); }
inline Words dcl_constants(uint32_t n, uint32_t size) { return ins(DCL_CONSTANTS, {{0x00208e46, n, size}}); }

// --- Signatures

enum Type : uint32_t { U32 = 1, S32, F32 };
enum Value : uint32_t { NONE, POSITION, INSTANCE_ID = 8 };
struct Register {
  const char *name; // only the file has it
  uint32_t index, system_value, mask;
  Type type;
};
using Registers = std::vector<Register>; // in the order of their numbers

struct Shader {
  Words tokens, file;
  std::vector<ddi::SignatureEntry> in, out;
  ddi::Signatures signatures() const { return {in.data(), uint32_t(in.size()), out.data(), uint32_t(out.size())}; }
};

enum Stage : uint32_t { PIXEL = 0x00000050, VERTEX = 0x00010050 }; // model 5.0

// `body` is without the declarations of inputs and outputs.
inline Shader shader(Stage stage, const Registers &in, const Registers &out, const std::vector<Words> &body) {
  Shader s;
  Words &t = s.tokens;
  auto add = [&](const Words &w) { t.insert(t.end(), w.begin(), w.end()); };
  t = {stage, 0};
  uint32_t n = 0;
  for (auto &r : in) {
    constexpr uint32_t CONSTANT = 1 << 11, LINEAR = 2 << 11;
    Words v = to(INPUT, n++, r.mask);
    if (stage == PIXEL) { if (!r.system_value) add(ins(DCL_INPUT_PS | (r.type == F32 ? LINEAR : CONSTANT), {v})); }
    else if (r.system_value) add(ins(DCL_INPUT_SGV, {v, {r.system_value}}));
    else add(ins(DCL_INPUT, {v}));
  }
  n = 0;
  for (auto &r : out) {
    Words o = to(OUTPUT, n++, r.mask);
    add(r.system_value ? ins(DCL_OUTPUT_SIV, {o, {r.system_value}}) : ins(DCL_OUTPUT, {o}));
  }
  for (auto &w : body) add(w);
  add(ins(RET));
  t[1] = uint32_t(t.size());

  auto entries = [](const Registers &rs) {
    std::vector<ddi::SignatureEntry> e;
    for (auto &r : rs) e.push_back({r.system_value, uint32_t(e.size()), uint8_t(r.mask), r.type, 0});
    return e;
  };
  s.in = entries(in), s.out = entries(out);

  // The file, made without the code under test.
  std::string chunks[3], f = "DXBC";
  auto word = [](std::string &to, uint32_t v) { to.append(reinterpret_cast<char *>(&v), 4); };
  auto signature = [&](const char *tag, const Registers &rs, uint32_t unused) {
    std::string e, names;
    n = 0;
    for (auto &r : rs) {
      for (uint32_t v : {uint32_t(8 + 24 * rs.size() + names.size()), r.index, r.system_value, uint32_t(r.type), n++, r.mask | unused}) word(e, v);
      names.append(r.name, strlen(r.name) + 1);
    }
    while (names.size() % 4) names += '\xAB';
    std::string c = tag;
    for (uint32_t v : {uint32_t(8 + e.size() + names.size()), uint32_t(rs.size()), 8u}) word(c, v);
    return c + e + names;
  };
  chunks[0] = signature("ISGN", in, 0xF00), chunks[1] = signature("OSGN", out, 0);
  chunks[2] = "SHEX";
  word(chunks[2], t[1] * 4);
  chunks[2].append(reinterpret_cast<char *>(t.data()), t[1] * 4);
  std::string body_of_file;
  for (int i = 0; i < 4; i++) word(f, 0);
  word(f, 1);
  word(f, uint32_t(44 + chunks[0].size() + chunks[1].size() + chunks[2].size()));
  word(f, 3);
  for (auto &c : chunks) word(f, uint32_t(44 + body_of_file.size())), body_of_file += c;
  f += body_of_file;
  s.file.resize(f.size() / 4);
  memcpy(s.file.data(), f.data(), f.size());
  return s;
}

} // namespace test
