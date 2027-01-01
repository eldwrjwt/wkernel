#include "core.h"

#include <stdio.h>
#include <string.h>

using namespace ddi;

// There is nothing to keep for an adapter: the host has one GPU.
struct ddi::Adapter {};

namespace {

template <class... A> void log(const char *format, A... a) {
  if (!host.log) return;
  char line[256];
  snprintf(line, sizeof line, format, a...);
  host.log(line);
}

size_t calc_private_device_size(Adapter *, const CalcPrivateDeviceSize *c) {
  log("size of a device: version %08x, build %08x, flags %x", c->version, c->build, c->flags);
  return sizeof(void *);
}

// Not written yet. Programs see that there is no device.
Result create_device(Adapter *, CreateDevice *c) {
  log("device: version %08x, build %08x, flags %x: not implemented", c->version, c->build, c->flags);
  return NOT_IMPLEMENTED;
}

Result close_adapter(Adapter *) {
  log("adapter closed");
  return OK;
}

Result get_supported_versions(Adapter *, uint32_t *count, uint64_t *versions) {
  // Asked twice, first without room, for the number.
  if (versions && *count) *versions = WDDM_1_3;
  *count = 1;
  return OK;
}

Result get_caps(Adapter *, const GetCaps *c) {
  uint32_t v[2] = {}, size = 4;
  switch (c->type) {
  // Without command lists the runtime keeps those of deferred contexts itself.
  case THREADING: v[0] = FREE_THREADED; break;
  case SHADER: v[0] = COMPUTE_AND_RAW; break;
  case PIPELINE: v[0] = 1 << LEVEL_10_0 | 1 << LEVEL_10_1 | 1 << LEVEL_11_0; break;
  case OPTIONS:
  case MIN_PRECISION: size = 8; break;
  case ARCHITECTURE:
  case TILED_RESOURCES: break;
  default: log("capability %u with %u bytes is not known", c->type, c->size); return INVALID;
  }
  log("capability %u with %u bytes: %x %x", c->type, c->size, v[0], v[1]);
  if (c->size < size) return INVALID;
  memset(c->data, 0, c->size);
  memcpy(c->data, v, size);
  return OK;
}

} // namespace

Result open_adapter(OpenAdapter *o) {
  static Adapter only;
  log("adapter opened: version %08x, build %08x", o->version, o->build);
  o->adapter = &only;
  *o->table = {calc_private_device_size, create_device, close_adapter, get_supported_versions, get_caps};
  return OK;
}
