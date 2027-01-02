// What the runtime does with the kernel for a driver: D3DDDI_DEVICECALLBACKS. It is the same for Direct3D
// 11 and 12. Declarations of our own, from Microsoft's public documentation. Each function has the
// runtime's device and one structure.
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace ddi {

using Result = int32_t; // HRESULT

struct NewAllocation { // D3DDDI_ALLOCATIONINFO2
  uint32_t allocation; // out
  const void *memory;
  void *data; // for the driver of the kernel
  uint32_t size, screen, flags;
  uint64_t gpu_address, reserved[8];
};
struct Allocate {
  void *data;
  uint32_t size;
  void *resource; // the runtime's
  uint32_t kernel_resource, count;
  NewAllocation *allocations;
};
struct Deallocate {
  void *resource; // the runtime's: with all its allocations
  uint32_t count;
  const uint32_t *allocations;
};
// What our driver of the kernel says of a surface that the adapter with the screen can read too: miniport.rs.
struct Told {
  uint32_t width, height, pitch, size, format; // a D3DDDIFORMAT
};
constexpr uint32_t A16B16G16R16F = 113;
struct OpenedAllocation { // D3DDDI_OPENALLOCATIONINFO, and 2 begins as it does. Observed
  uint32_t allocation;
  const void *data; // what the driver of the kernel said of it
  uint32_t size;
};
struct Lock2 {
  uint32_t allocation, flags;
  void *data;
};
struct Unlock2 {
  uint32_t allocation;
};
struct CreateContextVirtual {
  uint32_t node, affinity, flags;
  void *data;
  uint32_t data_size;
  void *context; // out
};
struct DestroyContext {
  void *context;
};
constexpr uint32_t MONITORED_FENCE = 5; // D3DDDI_SYNCHRONIZATIONOBJECT_TYPE, observed
struct CreateFence { // D3DDDICB_CREATESYNCHRONIZATIONOBJECT2 for a fence of that kind
  uint32_t type, flags;
  uint64_t initial;
  const volatile uint64_t *value; // out: where the processor sees it
  uint64_t gpu_address;
  uint32_t affinity, padding;
  uint64_t reserved[4];
  uint32_t shared, end_of_info;
  uint32_t fence; // out
};
struct DestroyFence {
  uint32_t fence;
};
struct WaitFromCpu {
  uint32_t count;
  const uint32_t *fences;
  const uint64_t *values;
  void *event; // null: the call waits
  uint32_t flags;
};
struct SignalFromCpu {
  uint32_t count;
  const uint32_t *fences;
  const uint64_t *values;
  uint32_t flags;
};
struct ContextFences { // both waiting and signalling, in the order of a context's work
  void *context;
  uint32_t count;
  const uint32_t *fences;
  const uint64_t *values;
  uint64_t reserved[7];
};
struct SyncToken {
  void *token; // the runtime's
  uint32_t count;
  void *const *contexts;
};
// Work of the memory manager's, with a fence of its own.
struct CreatePagingQueue {
  uint32_t priority;
  uint32_t queue, fence; // out
  const volatile uint64_t *value;
  uint32_t adapter;
};
struct DestroyPagingQueue {
  uint32_t queue;
};
struct MakeResident { // PENDING: it is when the queue's fence has `value`
  uint32_t queue, count;
  const uint32_t *allocations, *priorities;
  uint32_t flags;
  uint64_t value, too_much; // out
};
constexpr Result PENDING = Result(0x8000000A);
struct KernelCallbacks {
  template <class T> using Call = Result (*)(void *runtime, T *);
  Call<Allocate> allocate;
  Call<Deallocate> deallocate;
  void *unused2[13];
  Call<DestroyContext> destroy_context;
  void *unused16;
  Call<DestroyFence> destroy_fence;
  void *unused18[6];
  Call<CreateFence> create_fence;
  void *unused25[4];
  Call<MakeResident> make_resident;
  void *unused30;
  Call<WaitFromCpu> wait_from_cpu;
  Call<SignalFromCpu> signal_from_cpu;
  Call<ContextFences> wait_from_gpu, signal_from_gpu;
  Call<CreatePagingQueue> create_paging_queue;
  Call<DestroyPagingQueue> destroy_paging_queue;
  Call<Lock2> lock2;
  Call<Unlock2> unlock2;
  void *unused39[5];
  Call<CreateContextVirtual> create_context_virtual;
  void *unused45[8];
  Call<SyncToken> acquire_resource, release_resource;
};
static_assert(offsetof(KernelCallbacks, destroy_fence) == 17 * 8 && offsetof(KernelCallbacks, create_fence) == 24 * 8);
static_assert(offsetof(KernelCallbacks, make_resident) == 29 * 8 && offsetof(MakeResident, value) == 32);
static_assert(offsetof(KernelCallbacks, wait_from_cpu) == 31 * 8 && offsetof(KernelCallbacks, lock2) == 37 * 8);
static_assert(offsetof(KernelCallbacks, create_context_virtual) == 44 * 8);
static_assert(offsetof(KernelCallbacks, release_resource) == 54 * 8);
static_assert(sizeof(NewAllocation) == 0x70 && offsetof(Allocate, allocations) == 32);
static_assert(offsetof(CreateFence, fence) == 80 && offsetof(CreateContextVirtual, context) == 32);

} // namespace ddi
