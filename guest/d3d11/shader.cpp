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
constexpr char NAMES[] = "R\0SV_VertexID\0SV_InstanceID\0";
constexpr uint32_t name_at(uint32_t system_value) {
  return system_value == VERTEX_ID ? 2 : system_value == INSTANCE_ID ? 14 : 0;
}
static_assert(NAMES[0] == REGISTER[0] && NAMES[name_at(VERTEX_ID)] == 'S' && NAMES[name_at(INSTANCE_ID) - 1] == 0);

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
  void signature(uint32_t name, const SignatureEntry *e, uint32_t count) {
    constexpr uint32_t ENTRY = 8, HEAD = 2;
    uint32_t *w = chunk(name, HEAD + count * ENTRY + (sizeof NAMES + 3) / 4);
    uint32_t names = HEAD + count * ENTRY;
    memcpy(w + names, NAMES, sizeof NAMES);
    *w++ = count;
    *w++ = HEAD * 4;
    for (; count--; e++, w += ENTRY) {
      uint32_t mask = e->mask;
      w[0] = 0; // stream
      w[1] = names * 4 + name_at(e->system_value);
      w[2] = name_at(e->system_value) ? 0 : e->register_id;
      w[3] = e->system_value;
      w[4] = e->type;
      w[5] = e->register_id;
      w[6] = mask | mask << 8;
      w[7] = e->min_precision;
    }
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
  uint32_t length = tokens[1];
  memcpy(w.chunk(tag("SHEX"), length), tokens, length * 4);
  return w.finish();
}

std::vector<uint32_t> container(const CreateElementLayout &l) {
  std::vector<SignatureEntry> e(l.count);
  for (uint32_t i = 0; i < l.count; i++) e[i] = {0, l.elements[i].input_register, 15, 0, 0};
  Writer w(1);
  w.signature(tag("ISG1"), e.data(), l.count);
  return w.finish();
}
