#include "order.h"
#include "surface.h"

#include <string.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <new>
#include <queue>
#include <thread>

using namespace ddi;

namespace {

// A thread that waits for one number after the other, as far as it is asked to.
class Watcher {
  std::thread thread;
  std::mutex lock;
  std::condition_variable more;
  uint64_t asked = 0;
  bool ending = false;

public:
  // `await` waits for a number, and gives how far it is by then.
  template <class F> void start(F await) {
    thread = std::thread([this, await] {
      for (uint64_t reached = 0;;) {
        {
          std::unique_lock l(lock);
          more.wait(l, [&] { return asked > reached || ending; });
          if (asked <= reached) return;
        }
        reached = await(reached + 1);
      }
    });
  }
  void ask(uint64_t n) {
    {
      std::lock_guard l(lock);
      asked = n;
    }
    more.notify_one();
  }
  // Returns when all that was asked for is there.
  void stop() {
    if (!thread.joinable()) return;
    {
      std::lock_guard l(lock);
      ending = true;
    }
    more.notify_one();
    thread.join();
  }
};

struct KernelFence {
  uint32_t handle;
  const volatile uint64_t *value;
};

// As long as Windows lets a GPU stand still.
constexpr std::chrono::seconds PATIENCE(2);

} // namespace

// Two orders of work for the kernel. In `in` what the program waits for comes, and then `arrived` says so.
// In `out` the program's signals go out, after `done` says that the GPU is there. With one alone no work
// could be given to the GPU before the last was done.
struct Order {
  const KernelCallbacks *kernel;
  void *runtime;
  void *in, *out;
  KernelFence arrived, done;
  const Callbacks *callbacks;
  ID3D12Device *device;
  ID3D12CommandQueue *queue;
  ID3D12Fence *go, *finished; // the same two for vkd3d-proton
  uint64_t turn, work;
  bool told; // that the device is lost
  Watcher arrivals, ends;
  struct Copy {
    uint64_t after;
    const Surface *surface;
  };
  std::mutex lock;
  std::queue<Copy> copies;
  std::atomic<bool> copying; // whether there ever was one: mostly not

  Result make_fence(KernelFence *f) {
    CreateFence c = {};
    c.type = MONITORED_FENCE;
    Result r = kernel->create_fence(runtime, &c);
    if (r >= 0) *f = {c.fence, c.value};
    return r;
  }
  void signal(const KernelFence &f, uint64_t value) {
    SignalFromCpu s = {1, &f.handle, &value, 0};
    kernel->signal_from_cpu(runtime, &s); // if that fails the kernel has lost the device, and nobody waits
  }
  void copy(uint64_t n) {
    std::lock_guard l(lock);
    for (; !copies.empty() && copies.front().after <= n; copies.pop()) {
      const Surface *s = copies.front().surface;
      memcpy(s->memory, s->instead, s->size);
    }
  }
  // False if there is nothing to wait for.
  bool next_turn() {
    uint64_t next = turn + 1;
    ContextFences f = {in, 1, &arrived.handle, &next, {}};
    if (kernel->signal_from_gpu(runtime, &f) < 0) return false;
    turn = next;
    return *arrived.value < turn;
  }
};

Result start_order(const CreateDevice &c, void *runtime_queue, ID3D12Device *device, ID3D12CommandQueue *queue, Order **out) {
  *out = nullptr;
  if (!c.kernel) return OK;
  auto *o = new (std::nothrow) Order();
  if (!o) return OUT_OF_MEMORY;
  o->kernel = c.kernel, o->runtime = c.runtime, o->callbacks = c.callbacks, o->device = device, o->queue = queue;
  Result r = o->make_fence(&o->arrived);
  if (r >= 0) r = o->make_fence(&o->done);
  for (void **context : {&o->in, &o->out}) {
    if (r < 0) break;
    CreateContextVirtual v = {};
    r = c.callbacks->create_context_virtual(runtime_queue, &v);
    *context = v.context;
  }
  for (ID3D12Fence **f : {&o->go, &o->finished})
    if (r >= 0) r = device->CreateFence(0, D3D12_FENCE_FLAG_NONE, IID_ID3D12Fence, reinterpret_cast<void **>(f));
  if (r >= 0) try {
      o->arrivals.start([o](uint64_t n) {
        WaitFromCpu w = {1, &o->arrived.handle, &n, nullptr, 0};
        uint64_t reached = o->kernel->wait_from_cpu(o->runtime, &w) < 0 ? n : *o->arrived.value;
        o->go->Signal(reached = reached < n ? n : reached);
        return reached;
      });
      o->ends.start([o](uint64_t n) {
        o->finished->SetEventOnCompletion(n, nullptr); // without an event it waits; a lost device has all
        // vkd3d-proton says it nowhere else. The program hears of it before its own fences come.
        if (o->device->GetDeviceRemovedReason() < 0 && !o->told) o->told = true, o->callbacks->set_error(o->runtime, DEVICE_REMOVED);
        if (o->copying) o->copy(n);
        o->signal(o->done, n);
        return n;
      });
    } catch (...) {
      r = OUT_OF_MEMORY;
    }
  if (r < 0) return stop_order(o), r;
  return *out = o, OK;
}

void before_work(Order *o) {
  if (!o->next_turn()) return;
  o->queue->Wait(o->go, o->turn);
  o->arrivals.ask(o->turn);
}

void copy_after(Order *o, const Surface *s) {
  std::lock_guard l(o->lock);
  o->copying = true, o->copies.push({o->work + 1, s});
}

void after_work(Order *o) {
  uint64_t n = ++o->work;
  o->queue->Signal(o->finished, n);
  ContextFences f = {o->out, 1, &o->done.handle, &n, {}};
  o->kernel->wait_from_gpu(o->runtime, &f);
  o->ends.ask(n);
}

// The runtime ends the contexts with its queue.
void stop_order(Order *o) {
  // A program may have let the queue wait for what never comes, as its maker is gone. Then what is left is
  // done without.
  if (o->in && o->next_turn()) {
    auto end = std::chrono::steady_clock::now() + PATIENCE;
    while (*o->arrived.value < o->turn && std::chrono::steady_clock::now() < end) std::this_thread::sleep_for(std::chrono::milliseconds(1));
    if (*o->arrived.value < o->turn) o->signal(o->arrived, o->turn);
  }
  o->arrivals.stop();
  o->ends.stop();
  for (KernelFence *f : {&o->arrived, &o->done}) {
    DestroyFence d = {f->handle};
    if (f->handle) o->kernel->destroy_fence(o->runtime, &d);
  }
  for (ID3D12Fence *f : {o->go, o->finished})
    if (f) f->Release();
  delete o;
}
