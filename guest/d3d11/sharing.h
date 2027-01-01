// What a device shares with others, and who waits for whom. Nothing of DXVK's is known here.
#pragma once
#include "ddi.h"
#include "surface.h"

struct Told;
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
  // A surface of our own, and one that somebody else has made.
  ddi::Result create(const ddi::CreateResource *, void *resource, Shared **);
  ddi::Result open(const ddi::OpenResource *, void *resource, Shared **);
  void close(Shared *);
  // The kernel shows a picture, which `copy` puts into a surface. It reads that with the processor before it
  // returns, so this waits for the GPU.
  template <class F, class S> ddi::Result present(const ddi::CreateResource *c, const ddi::DxgiCallbacks *dxgi, void *arg, F copy, S submit) {
    Shared *s;
    ddi::Result r = create(c, nullptr, &s);
    if (r < 0) return r;
    struct End {
      Sharing *all;
      Shared *s;
      ~End() { all->close(s); }
    } end = {this, s};
    r = copy(s);
    calls->finish(surfaces, s->surface, ++frame);
    submit();
    return r < 0 ? r : show(s, dxgi, arg);
  }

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
  Fence arrived, done, resident;
  uint32_t paging; // the kernel's queue for that, made when it is needed
  uint64_t turn, frame; // the last ones

  ddi::Result make_fence(Fence *);
  ddi::Result map(const Told &, uint32_t allocation, void *resource, Shared **);
  ddi::Result show(Shared *, const ddi::DxgiCallbacks *, void *arg);
  void forget(const Shared &);
  ddi::Result wait(const Fence &, uint64_t value);
  ddi::Result take(void *token);
  ddi::Result give(void *token);
};
