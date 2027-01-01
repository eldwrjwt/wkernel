// What a device shares with others, and who waits for whom. Nothing of DXVK's is known here.
#pragma once
#include "ddi.h"
#include "surface.h"

struct Shared {
  Surface *surface;
  void *resource; // the runtime's
  uint32_t allocation;
};

struct Sharing {
  const ddi::KernelCallbacks *kernel;
  void *runtime;
  const SurfaceCalls *calls;

  static ddi::Result start(ID3D11Device *, const ddi::KernelCallbacks *, void *runtime, const SurfaceCalls *, Sharing **);
  void stop();
  ddi::Result open(const ddi::OpenResource *, void *resource, Shared **);
  void close(Shared *);

  // The work of the device from now on waits for the others. `submit` hands over what there is before.
  template <class F> ddi::Result acquire(void *token, F submit) {
    ddi::Result r = take(token);
    if (r >= 0 && *arrived.value < turn) submit(), calls->hold(surfaces, turn);
    return r;
  }
  // The others wait for the work of the device so far. They always go on: without the GPU, and also
  // if the kernel refuses something, as a surface that is never released stops dwm and its program.
  template <class F> ddi::Result release(Shared *s, void *token, F submit) {
    ddi::Result r = give(token);
    calls->finish(surfaces, s ? s->surface : nullptr, frame);
    submit();
    return r;
  }

  Surfaces *surfaces;

private:
  struct Fence {
    uint32_t handle;
    const volatile uint64_t *value;
  };
  // Two orders of work for the kernel. In one the tokens of others are awaited, and our fence says that
  // they have come. In the other our tokens are given, after our other fence says that the GPU is done.
  void *in, *out;
  Fence arrived, done;
  uint64_t turn, frame; // the last ones

  ddi::Result make_fence(Fence *);
  ddi::Result take(void *token);
  ddi::Result give(void *token);
};
