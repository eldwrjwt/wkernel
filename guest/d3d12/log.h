// What the driver says of itself. Nobody reads it unless the system wants it.
#pragma once
#include <stdio.h>

#include "core.h"

template <class... A> void log(const char *format, A... a) {
  if (!host.log) return;
  char line[256];
  snprintf(line, sizeof line, format, a...);
  host.log(line);
}
inline ddi::Result say(const char *what, ddi::Result r) {
  if (r < 0) log("%s: error %08x", what, unsigned(r));
  return r;
}
inline ddi::Result refuse(const char *what, const char *why, ddi::Result r) { return log("%s: %s: error %08x", what, why, unsigned(r)), r; }
