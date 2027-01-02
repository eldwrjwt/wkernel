#include "shader.h"

#include <string.h>

using namespace ddi;

// A container is a list of chunks, all in units of 4 bytes:
//   "DXBC", 4 of checksum, 1, size of all, number of chunks, where each begins
//   each chunk: tag, size, data
// A driver does not get semantic names, so there are only ours. Stages are joined by the numbers of
// registers anyway, and layouts of vertices we make ourselves. Nobody checks the checksum.
namespace {

constexpr uint32_t tag(const char (&t)[5]) { return t[0] | t[1] << 8 | t[2] << 16 | uint32_t(t[3]) << 24; }

constexpr uint32_t VERTEX_ID = 6, INSTANCE_ID = 8;
// The names of a signature, behind its entries.
constexpr char NAMES[] = "R\0SV_VertexID\0SV_InstanceID\0S\0";
constexpr uint32_t STREAM_ENTRY_AT = 28;
constexpr uint32_t name_at(uint32_t system_value) {
  return system_value == VERTEX_ID ? 2 : system_value == INSTANCE_ID ? 14 : 0;
}
static_assert(NAMES[0] == REGISTER[0] && NAMES[name_at(VERTEX_ID)] == 'S' && NAMES[name_at(INSTANCE_ID) - 1] == 0 &&
              NAMES[STREAM_ENTRY_AT - 1] == 0 && NAMES[STREAM_ENTRY_AT] == STREAM_ENTRY[0]);

struct Writer {
  std::vector<uint32_t> out;
  uint32_t chunks = 0;

  explicit Writer(uint32_t count) : out(8 + count) {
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
  void signature(uint32_t name, const SignatureEntry *e, uint32_t count, const StreamOutput *so = nullptr) {
    constexpr uint32_t ENTRY = 8, HEAD = 2;
    uint32_t all = count + (so ? so->count : 0), names = HEAD + all * ENTRY;
    uint32_t *w = chunk(name, names + (sizeof NAMES + 3) / 4);
    memcpy(w + names, NAMES, sizeof NAMES);
    *w++ = all;
    *w++ = HEAD * 4;
    auto add = [&](uint32_t stream, uint32_t at, uint32_t index, const SignatureEntry &e) {
      uint32_t mask = e.mask;
      w[0] = stream;
      w[1] = names * 4 + at;
      w[2] = index;
      w[3] = e.system_value;
      w[4] = e.type;
      w[5] = e.register_id;
      w[6] = mask | mask << 8;
      w[7] = e.min_precision;
      w += ENTRY;
    };
    for (uint32_t i = 0; i < count; i++) add(0, name_at(e[i].system_value), name_at(e[i].system_value) ? 0 : e[i].register_id, e[i]);
    for (uint32_t i = count; i < all; i++) {
      const StreamEntry &p = so->entries[i - count];
      add(p.stream, STREAM_ENTRY_AT, i - count, {0, p.register_id == NO_REGISTER ? 0 : p.register_id, p.register_id == NO_REGISTER ? uint8_t(0) : p.mask, 0, 0});
    }
  }
  void code(const uint32_t *tokens) {
    uint32_t length = tokens[1];
    memcpy(chunk(tag("SHEX"), length), tokens, length * 4);
  }
  std::vector<uint32_t> finish() {
    out[6] = uint32_t(out.size() * 4);
    return std::move(out);
  }
};

} // namespace

std::vector<uint32_t> container(const uint32_t *tokens, const Signatures &s) {
  Writer w(3);
  w.signature(tag("ISG1"), s.input, s.input_count);
  w.signature(tag("OSG1"), s.output, s.output_count);
  w.code(tokens);
  return w.finish();
}

std::vector<uint32_t> container(const uint32_t *tokens, const TessellationSignatures &s) {
  Writer w(4);
  w.signature(tag("ISG1"), s.stage.input, s.stage.input_count);
  w.signature(tag("OSG1"), s.stage.output, s.stage.output_count);
  w.signature(tag("PSG1"), s.patch, s.patch_count);
  w.code(tokens);
  return w.finish();
}

std::vector<uint32_t> container(const StreamOutput &o, const Signatures &s) {
  // Without a geometry shader there is no code, and the input is what the stage before it gives.
  // DXVK wants that stage for it, of which it reads the outputs only.
  static constexpr uint32_t NOTHING[] = {0x00010050, 3, 0x0100003e}; // vs_5_0, ret
  Writer w(3);
  w.signature(tag("ISG1"), s.input, o.tokens ? s.input_count : 0);
  w.signature(tag("OSG1"), o.tokens ? s.output : s.input, o.tokens ? s.output_count : s.input_count, &o);
  w.code(o.tokens ? o.tokens : NOTHING);
  return w.finish();
}

std::vector<uint32_t> container(const CreateElementLayout &l) {
  std::vector<SignatureEntry> e(l.count);
  for (uint32_t i = 0; i < l.count; i++) e[i] = {0, l.elements[i].input_register, 15, 0, 0};
  Writer w(1);
  w.signature(tag("ISG1"), e.data(), l.count);
  return w.finish();
}
