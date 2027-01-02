// Pictures for somebody outside of Vulkan, such as the adapter with the screen: memory of the
// system's with rows of pixels, into which the GPU copies an image. What is here knows the inside of
// DXVK. It is used when surfaces are opened and once for each frame, never where a program draws.
#pragma once
#include <stddef.h>
#include <stdint.h>

struct ID3D11Device;
struct ID3D11Resource;

struct SurfaceLayout {
  uint32_t width, height, pitch, pixel; // bytes of a row and of a pixel
  size_t size;
};
struct SurfaceBox {
  uint32_t left, top, right, bottom;
};
// Called by other threads too.
struct SurfaceOwner {
  void *arg;
  // A turn that comes after all for which the kernel lets this device wait so far. 0: it has come.
  uint64_t (*turn)(void *arg);
  void (*wait)(void *arg, uint64_t turn);  // returns when that turn has come
  void (*done)(void *arg, uint64_t frame); // the GPU has done all up to that, or is lost
};

// An image that several devices use, as Direct3D 11 describes it. All of them make it alike.
struct SharedImage {
  uint32_t width, height, format, mips, layers, samples, bind, misc;
};

struct Surface;
struct Surfaces; // all of a device

// Null where a device of DXVK's is not to be had.
struct SurfaceCalls {
  Surfaces *(*start)(ID3D11Device *, const SurfaceOwner &); // null: no memory
  void (*stop)(Surfaces *);                                 // waits for all that is to be done
  Surface *(*open)(Surfaces *, const SurfaceLayout &, void *memory); // null: no memory
  void (*close)(Surfaces *, Surface *); // after that nobody writes to the memory
  // Asks the owner for a turn. If there is one, what is asked for from now on can wait for it.
  uint64_t (*turn)(Surfaces *);
  void (*hold)(Surfaces *, uint64_t turn);
  // The next submission, or from now on each, waits for the turn that there is when it is asked for.
  void (*order)(Surfaces *, bool all);
  // False: that image does not fit.
  bool (*copy)(Surfaces *, Surface *, uint32_t x, uint32_t y, ID3D11Resource *from, uint32_t index, const SurfaceBox *);
  // Tells the owner when all that was asked for so far is done. The surface may be null.
  void (*finish)(Surfaces *, Surface *, uint64_t frame);
  // Each image has then what the next one had, and the last what the first had.
  bool (*rotate)(Surfaces *, ID3D11Resource *const *, uint32_t count);
  // Makes an image in memory that others can have, and says its number; or the image that has the memory
  // with that number. Null: not possible.
  ID3D11Resource *(*make_shared)(ID3D11Device *, const SharedImage &, int32_t *number);
  ID3D11Resource *(*open_shared)(ID3D11Device *, const SharedImage &, int32_t number);
};
extern const SurfaceCalls dxvk_surfaces;
// For tests: as if the host's Vulkan could not take memory of the system's.
extern bool surfaces_by_processor;
