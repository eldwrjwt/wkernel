// Shaders for the tests, written as tokens: there is no compiler for them here. Both forms come from
// one source: the bare tokens and signatures of a driver, and the file that a compiler makes.
#pragma once
#include <math.h>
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
enum File { TEMP, INPUTS, OUTPUTS, SAMPLER = 6, RESOURCE, CONSTANTS, STREAM = 16, CONTROL_POINTS = 25, DOMAIN_POINT = 28, UNORDERED = 30, THREAD_ID = 32 };

// Written to: r0.xy, o1.xyzw. Read from: v1.xyzw with a swizzle, or one component four times.
inline Words to(File f, uint32_t n, uint32_t mask) { return {0x00100002u | mask << 4 | f << 12, n}; }
inline Words from(File f, uint32_t n, uint32_t s = AS_IS) { return {0x00100006u | s << 4 | f << 12, n}; }
inline Words one(File f, uint32_t n, uint32_t c) { return from(f, n, c * 0x55); }
// Of several vertices: v[2][0], or as declared. And what there is only one of: vThreadID.
inline Words to_each(File f, uint32_t i, uint32_t n, uint32_t mask) { return {0x00200002u | mask << 4 | f << 12, i, n}; }
inline Words from_each(File f, uint32_t i, uint32_t n) { return {0x00200006u | AS_IS << 4 | f << 12, i, n}; }
inline Words only(File f, uint32_t s = AS_IS) { return {0x00000006u | s << 4 | f << 12}; }
inline Words only_to(File f, uint32_t mask) { return {0x00000002u | mask << 4 | f << 12}; }
inline Words whole(File f, uint32_t n) { return {0x00100000u | f << 12, n}; }
inline Words constant(uint32_t slot, uint32_t n) { return {0x00208006u | AS_IS << 4, slot, n}; }
inline Words sampler(uint32_t n) { return {0x00106000, n}; }
inline Words number(float a, float b, float c, float d) {
  float f[] = {a, b, c, d};
  Words w(5, 0x00004002);
  memcpy(&w[1], f, sizeof f);
  return w;
}
inline Words number(float a) { return number(a, a, a, a); }
inline Words integer(uint32_t a) { return {0x00004001, a}; }

// --- Instructions

enum Op {
  ADD = 0, DP3 = 0x10, CUT_STREAM = 0x76, EMIT_STREAM = 0x75, ITOF = 0x2B, IADD = 0x1E, LD = 0x2D, MAD = 0x32, MOV = 0x36, MUL = 0x38, FRC = 0x1A, SINCOS = 0x4D, DADD = 191, DTOF = 201, FTOD = 202, LD_TYPED = 0xA3, DCL_FLAGS = 0x6A, RET = 0x3E, SAMPLE = 0x45,
  SAMPLE_L = 0x48, UTOF = 0x56, LD_RAW = 0xA5, LD_STRUCTURED = 0xA7,
  DCL_RESOURCE = 0x58, DCL_CONSTANTS, DCL_SAMPLER, DCL_INPUT = 0x5F, DCL_INPUT_SGV, DCL_INPUT_PS = 0x62,
  DCL_OUTPUT = 0x65, DCL_OUTPUT_SIV = 0x67, DCL_TEMPS, DCL_RAW = 0xA1, DCL_STRUCTURED = 0xA2,
  DCL_TOPOLOGY = 0x5C, DCL_PRIMITIVE, DCL_MOST_VERTICES, DCL_INPUT_SIV = 0x61, HS_DECLS = 0x71, HS_FORK = 0x73, DCL_STREAM = 0x8F,
  DCL_POINTS_IN = 0x93, DCL_POINTS_OUT, DCL_DOMAIN, DCL_PARTITIONING, DCL_TESS_PRIMITIVE, DCL_GROUP = 0x9B, DCL_UAV_TYPED,
  DCL_UAV_STRUCTURED = 0x9E, STORE_TYPED = 0xA4, STORE_STRUCTURED = 0xA8, ALLOC = 0xB2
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

// --- The checksum of a file. Windows's Direct3D takes none with a wrong one.

// MD5 of what follows the checksum, but for the last block: that begins with the length in bits and
// ends with twice the length in bytes, plus 1.
inline void sign(Words &file) {
  Words m(file.begin() + 5, file.end());
  uint32_t bytes = uint32_t(m.size() * 4), rest = uint32_t(m.size() % 16);
  Words last(m.end() - rest, m.end());
  m.resize(m.size() - rest);
  if (rest < 14) {
    m.push_back(bytes * 8), m.insert(m.end(), last.begin(), last.end()), m.push_back(0x80);
    m.resize((m.size() + 15) / 16 * 16);
  } else {
    m.insert(m.end(), last.begin(), last.end()), m.push_back(0x80);
    m.resize((m.size() + 15) / 16 * 16), m.push_back(bytes * 8), m.resize(m.size() + 15);
  }
  m.back() = bytes * 2 | 1;
  static constexpr int TURN[4][4] = {{7, 12, 17, 22}, {5, 9, 14, 20}, {4, 11, 16, 23}, {6, 10, 15, 21}};
  uint32_t h[] = {0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476};
  for (size_t at = 0; at < m.size(); at += 16) {
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
    for (uint32_t i = 0; i < 64; i++) {
      uint32_t round = i / 16, f, g;
      if (round == 0) f = (b & c) | (~b & d), g = i;
      else if (round == 1) f = (d & b) | (~d & c), g = (5 * i + 1) % 16;
      else if (round == 2) f = b ^ c ^ d, g = (3 * i + 5) % 16;
      else f = c ^ (b | ~d), g = 7 * i % 16;
      uint32_t x = a + f + uint32_t(int64_t(fabs(sin(i + 1.)) * 4294967296.)) + m[at + g];
      int s = TURN[round][i % 4];
      a = d, d = c, c = b, b += x << s | x >> (32 - s);
    }
    h[0] += a, h[1] += b, h[2] += c, h[3] += d;
  }
  memcpy(&file[1], h, sizeof h);
}

// --- Signatures

enum Type : uint32_t { U32 = 1, S32, F32 };
enum Value : uint32_t { NONE, POSITION, SLICE = 4, INSTANCE_ID = 8 };
// What a shader needs beyond level 11.0, as its file says it (D3D_SHADER_REQUIRES_*).
enum Needs : uint32_t { NOTHING, DOUBLE_NUMBERS = 1, VIEWS_EVERYWHERE = 4, MORE_VIEWS = 8, STENCIL_REFERENCE = 0x200, TYPED_LOADS = 0x800, SLICE_ANYWHERE = 0x2000 };
struct Register {
  const char *name; // only the file has it
  uint32_t index, system_value, mask;
  Type type;
};
using Registers = std::vector<Register>; // in the order of their numbers

struct Shader {
  Words tokens, file;
  std::vector<ddi::SignatureEntry> in, out, patch;
  ddi::Signatures signatures() const { return {in.data(), uint32_t(in.size()), out.data(), uint32_t(out.size())}; }
};

enum Stage : uint32_t { PIXEL = 0x00000050, VERTEX = 0x00010050, GEOMETRY = 0x00020050, HULL = 0x00030050, DOMAIN = 0x00040050, COMPUTE = 0x00050050 }; // model 5.0

// `body` is all there is. `patch`: what is constant for a patch, in hull and domain shaders.
inline Shader program(Stage stage, const Registers &in, const Registers &out, const std::vector<Words> &body, const Registers &patch = {}, uint32_t needs = NOTHING) {
  Shader s;
  Words &t = s.tokens;
  t = {stage, 0};
  for (auto &w : body) t.insert(t.end(), w.begin(), w.end());
  t.push_back(ins(RET)[0]);
  t[1] = uint32_t(t.size());

  auto entries = [](const Registers &rs) {
    std::vector<ddi::SignatureEntry> e;
    for (auto &r : rs) e.push_back({r.system_value, uint32_t(e.size()), uint8_t(r.mask), r.type, 0});
    return e;
  };
  s.in = entries(in), s.out = entries(out), s.patch = entries(patch);

  // The file, made without the code under test.
  std::vector<std::string> chunks;
  std::string f = "DXBC";
  auto word = [](std::string &to, uint32_t v) { to.append(reinterpret_cast<char *>(&v), 4); };
  auto signature = [&](const char *tag, const Registers &rs, uint32_t unused) {
    std::string e, names;
    uint32_t n = 0;
    for (auto &r : rs) {
      for (uint32_t v : {uint32_t(8 + 24 * rs.size() + names.size()), r.index, r.system_value, uint32_t(r.type), n++, r.mask | unused}) word(e, v);
      names.append(r.name, strlen(r.name) + 1);
    }
    while (names.size() % 4) names += '\xAB';
    std::string c = tag;
    for (uint32_t v : {uint32_t(8 + e.size() + names.size()), uint32_t(rs.size()), 8u}) word(c, v);
    return c + e + names;
  };
  chunks = {signature("ISGN", in, 0xF00), signature("OSGN", out, 0)};
  if (!patch.empty()) chunks.push_back(signature("PCSG", patch, stage == HULL ? 0 : 0xF00));
  chunks.push_back("SHEX");
  word(chunks.back(), t[1] * 4);
  chunks.back().append(reinterpret_cast<char *>(t.data()), t[1] * 4);
  if (needs) {
    chunks.push_back("SFI0");
    for (uint32_t v : {8u, needs, 0u}) word(chunks.back(), v);
  }
  std::string body_of_file;
  for (int i = 0; i < 4; i++) word(f, 0);
  word(f, 1);
  const size_t head = 32 + 4 * chunks.size();
  size_t size = head;
  for (auto &c : chunks) size += c.size();
  word(f, uint32_t(size));
  word(f, uint32_t(chunks.size()));
  for (auto &c : chunks) word(f, uint32_t(head + body_of_file.size())), body_of_file += c;
  f += body_of_file;
  s.file.resize(f.size() / 4);
  memcpy(s.file.data(), f.data(), f.size());
  sign(s.file);
  return s;
}

// The same without the declarations of inputs and outputs in `body`, for a vertex or pixel shader.
inline Shader shader(Stage stage, const Registers &in, const Registers &out, const std::vector<Words> &body, uint32_t needs = NOTHING) {
  std::vector<Words> all;
  uint32_t n = 0;
  for (auto &r : in) {
    constexpr uint32_t CONSTANT = 1 << 11, LINEAR = 2 << 11;
    Words v = to(INPUTS, n++, r.mask);
    if (stage == PIXEL) { if (!r.system_value) all.push_back(ins(DCL_INPUT_PS | (r.type == F32 ? LINEAR : CONSTANT), {v})); }
    else if (r.system_value) all.push_back(ins(DCL_INPUT_SGV, {v, {r.system_value}}));
    else all.push_back(ins(DCL_INPUT, {v}));
  }
  n = 0;
  for (auto &r : out) {
    Words o = to(OUTPUTS, n++, r.mask);
    all.push_back(r.system_value ? ins(DCL_OUTPUT_SIV, {o, {r.system_value}}) : ins(DCL_OUTPUT, {o}));
  }
  all.insert(all.end(), body.begin(), body.end());
  return program(stage, in, out, all, {}, needs);
}

} // namespace test
