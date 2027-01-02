// The order between a queue and the rest of the system. What a program lets a queue wait for and signal
// goes to the kernel and not to the driver, so the kernel has to know of the work that Vulkan does.
#pragma once
#include "api.h"
#include "ddi.h"

struct Order;
struct Surface;
// Null, and that is no error, where there is no kernel to ask.
ddi::Result start_order(const ddi::CreateDevice &, void *runtime_queue, ID3D12Device *, ID3D12CommandQueue *, Order **);
void before_work(Order *);
// What the processor copies when the next work is done, before anybody hears of that.
void copy_after(Order *, const Surface *);
void after_work(Order *);
void stop_order(Order *);
