// Direct3D 12 as vkd3d-proton declares it, for Linux and for Windows, with its own few functions.
#pragma once
#ifndef WIDL_EXPLICIT_AGGREGATE_RETURNS
#define WIDL_EXPLICIT_AGGREGATE_RETURNS
#endif
#include <stdint.h>
#include <string.h>

#include <vkd3d.h>
#undef interface
#undef min
#undef max
