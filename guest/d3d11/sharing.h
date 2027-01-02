// What a device shares with others, and who waits for whom. Nothing of DXVK's is known here.
#pragma once
#include "ddi.h"
#include "surface.h"

struct Told;
struct Shared {
  Surface *surface; // null: it is an image, which DXVK has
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
  // An image for several devices of this adapter, and one that somebody has made. If that fails there
  // may be an image of DXVK's all the same.
  ddi::Result create_image(ID3D11Device *, const SharedImage &, void *resource, Shared **, ID3D11Resource **);
  static bool is_image(const ddi::OpenResource *);
  ddi::Result open_image(ID3D11Device *, const ddi::OpenResource *, void *resource, Shared **, ID3D11Resource **);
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
    if (uint64_t t = r < 0 ? 0 : calls->turn(surfaces)) submit(), calls->hold(surfaces, t);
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

  // The same for an image that has a mutex. Observed: the runtime has the kernel let all contexts of a
  // device wait when a program takes the mutex, of which it tells nothing. So every submission asks whether
  // there is something to wait for. When the mutex is given back, all contexts signal after this.
  template <class F> ddi::Result give_back(F submit) {
    calls->finish(surfaces, nullptr, ++frame);
    submit();
    return after_gpu(out); // `in` has nothing to add: the signal comes when all the contexts are there
  }

  // For the fences of a program the runtime flushes, and then has the kernel let all contexts of the device
  // signal or wait. Observed: it does not say which, or that there are fences.
  template <class F> ddi::Result flush(F submit) {
    ddi::Result r = give_back(submit);
    calls->order(surfaces, false);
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
  bool alone; // nobody is waited for any more
  bool ordered; // whether submissions wait, from the first shared image on

  ddi::Result make_fence(Fence *);
  ddi::Result map(const Told &, uint32_t allocation, void *resource, Shared **);
  ddi::Result show(Shared *, const ddi::DxgiCallbacks *, void *arg);
  void forget(const Shared &);
  ddi::Result wait(const Fence &, uint64_t value);
  ddi::Result take(void *token);
  ddi::Result after_gpu(void *context);
  uint64_t next_turn();
  ddi::Result give(void *token);
};
