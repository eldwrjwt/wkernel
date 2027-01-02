#include "shader.h"

#include <string.h>

using namespace ddi;

// A container is a list of chunks, all in units of 4 bytes:
//   "DXBC", 4 of checksum, 1, size of all, number of chunks, where each begins
//   each chunk: tag, size, data
// The checksum stays empty: vkd3d-proton does not look at it.
namespace {

constexpr uint32_t tag(const char (&t)[5]) { return t[0] | t[1] << 8 | t[2] << 16 | uint32_t(t[3]) << 24; }

// 32 registers of 4 components, for each of the 4 streams of a geometry shader.
constexpr uint32_t REGISTERS = 32, MOST_ENTRIES = 4 * 4 * REGISTERS, MOST_TOKENS = 1 << 24;
constexpr uint32_t LAST_TYPE = 9; // of D3D_REGISTER_COMPONENT_TYPE

// A container has one name for all the edges of a patch, and one for its inside.
uint32_t system_value(uint32_t v) {
  constexpr uint8_t FACTORS[] = {11, 11, 11, 11, 12, 12, 13, 13, 13, 14, 15, 16};
  return v >= 11 && v < 11 + sizeof FACTORS ? FACTORS[v - 11] : v;
}

const char *check(const Signature &s) {
  if (s.count > MOST_ENTRIES) return "too many elements in a signature";
  if (s.count && !s.entries) return "a signature without elements";
  for (uint32_t i = 0; i < s.count; i++) {
    const SignatureEntry &e = s.entries[i];
    if (e.register_id >= REGISTERS && e.register_id != NO_REGISTER) return "a register that does not exist";
    if (e.mask > 15 || e.type > LAST_TYPE) return "an element that does not exist";
  }
  return nullptr;
}

// The code before model 6: each instruction has its length in its first token, or after it if it is data.
bool instructions_fit(const uint32_t *code, uint32_t length) {
  constexpr uint32_t OPCODE = 0x7ff, DATA = 53;
  uint32_t at = 2;
  while (at < length) {
    bool data = (code[at] & OPCODE) == DATA;
    if (data && length - at < 2) return false;
    uint32_t n = data ? code[at + 1] : code[at] >> 24 & 0x7f;
    if (n < (data ? 2 : 1) || n > length - at) return false;
    at += n;
  }
  return true;
}

struct Writer {
  std::vector<uint32_t> &out;
  uint32_t chunks = 0;

  Writer(std::vector<uint32_t> &o, uint32_t count) : out(o) {
    out.assign(8 + count, 0);
    out[0] = tag("DXBC");
    out[5] = 1;
    out[7] = count;
  }
  // Room for the data of a chunk.
  uint32_t *chunk(uint32_t name, size_t words) {
    out[8 + chunks++] = uint32_t(out.size() * 4);
    out.push_back(name);
    out.push_back(uint32_t(words * 4));
    out.resize(out.size() + words);
    return out.data() + out.size() - words;
  }
  void signature(uint32_t name, const Signature &s) {
    constexpr uint32_t ENTRY = 8, HEAD = 2;
    uint32_t names = HEAD + s.count * ENTRY;
    uint32_t *w = chunk(name, names + 1);
    static_assert(sizeof ELEMENT <= 4);
    memcpy(w + names, ELEMENT, sizeof ELEMENT);
    *w++ = s.count;
    *w++ = HEAD * 4;
    for (uint32_t i = 0; i < s.count; i++, w += ENTRY) {
      const SignatureEntry &e = s.entries[i];
      uint32_t mask = e.mask;
      w[0] = 0; // the stream, which a driver does not get
      w[1] = names * 4;
      // Without a register it has an index that no element of a vertex or of the next stage has.
      w[2] = e.register_id == NO_REGISTER ? REGISTERS * 4 + i : element_index(e.register_id, mask);
      w[3] = system_value(e.system_value);
      w[4] = e.type;
      w[5] = e.register_id;
      w[6] = mask | mask << 8;
      w[7] = e.min_precision;
    }
  }
  void finish() { out[6] = uint32_t(out.size() * 4); }
};

} // namespace

const char *container(Stage stage, const uint32_t *code, const Signatures *s, std::vector<uint32_t> &out) {
  if (!code) return "no code";
  uint32_t length = code[1], model = code[0] >> 4 & 15;
  if (code[0] >> 16 != uint32_t(stage)) return "a shader of another kind";
  if (length < 3 || length > MOST_TOKENS) return "not a length of a shader";
  if (model >= 6) {
    // After the two tokens: "DXIL", its version, where the bitcode begins from here, its size.
    // The bitcode is "BC", 0xc0de, and the block of the module: its kind in the first 10 bits, its length.
    constexpr uint32_t BEFORE = 2, HEAD = 4, BITCODE = 0xdec04342, MODULE = 1 | 8 << 2;
    if (length < BEFORE + HEAD + 1) return "not a length of a shader";
    uint32_t room = (length - BEFORE) * 4, at = code[4], size = code[5];
    if (code[2] != tag("DXIL") || at < HEAD * 4 || at % 4 || at >= room || size < 12 || size > room - at) return "damaged DXIL";
    const uint32_t *bitcode = code + BEFORE + at / 4;
    if (bitcode[0] != BITCODE || (bitcode[1] & 1023) != MODULE) return "DXIL without bitcode";
    if (bitcode[2] > size / 4 - 3) return "bitcode that is cut off";
    // How much there is to read only the code says, so its lengths have to agree.
    if (length != BEFORE + at / 4 + (size + 3) / 4) return "DXIL of another length";
  } else if (model < 4) {
    return "a shader model that is not for a driver";
  } else if (!instructions_fit(code, length)) {
    return "damaged code";
  }
  bool patch = stage == Stage::HULL || stage == Stage::DOMAIN_;
  if (!s) return "no signatures";
  for (const Signature *one : {&s->input, &s->output, patch ? &s->patch : nullptr})
    if (const char *wrong = one ? check(*one) : nullptr) return wrong;

  Writer w(out, patch ? 4 : 3);
  w.signature(tag("ISG1"), s->input);
  w.signature(tag("OSG1"), s->output);
  if (patch) w.signature(tag("PSG1"), s->patch);
  memcpy(w.chunk(model >= 6 ? tag("DXIL") : tag("SHEX"), length), code, length * 4);
  w.finish();
  return nullptr;
}
