// Tests of the bridge to the host's Vulkan, as a guest:
//   test.exe run THREADS ROUNDS   clear an image, compute, and compare, in several threads
//   test.exe pair                 two programs at a time that run in four threads
//   test.exe refuse               what the bridge does not let through
//   test.exe speed                the time of a call
//   test.exe bad                  hand over an invalid pointer, which ends the program
//   test.exe wait | idle          wait for what does not come
//   test.exe sleep                without Vulkan
//   test.exe make                 make devices without end
//   test.exe kill NUMBER [WAY]    start that many programs and end them at any moment; WAY is 1 to 6
//                                 for only run, wait, run in 4 threads, idle, sleep, or make
// With fake.c as the library:
//   test.exe registers            each argument arrives
//   test.exe descriptors          no system call makes a descriptor elsewhere than it should
//   test.exe leak                 make descriptors of all kinds without end; WAY 7
#include <stddef.h>
#include <stdint.h>
#include <vulkan/vulkan_core.h>
static const uint32_t square[] = {
#include "square.h"
};

typedef void *H;
typedef unsigned long long U64;
typedef unsigned short W16;
typedef struct { U64 status, info; } IOSB;
typedef struct { W16 size, room; W16 *text; } STR;
#define NT __declspec(dllimport) long
NT NtWriteFile(H, H, H, H, IOSB *, const void *, unsigned long, void *, void *);
NT NtTerminateProcess(H, long);
NT NtQueryPerformanceCounter(U64 *, U64 *);
NT NtAllocateVirtualMemory(H, void **, U64, U64 *, unsigned long, unsigned long);
NT NtFreeVirtualMemory(H, void **, U64 *, unsigned long);
NT NtDelayExecution(char, long long *);
NT NtWaitForSingleObject(H, char, long long *);
NT NtQueryInformationProcess(H, int, void *, unsigned long, void *);
NT NtResumeThread(H, void *);
NT NtClose(H);
NT RtlCreateUserThread(H, void *, char, unsigned long, U64, U64, void *, void *, H *, void *);
NT RtlCreateProcessParametersEx(void **, STR *, STR *, STR *, STR *, void *, STR *, STR *, STR *, STR *, unsigned long);
NT RtlCreateUserProcess(STR *, unsigned long, void *, void *, void *, H, char, H, H, void *);
NT RtlDosPathNameToNtPathName_U_WithStatus(const W16 *, STR *, void *, void *);
NT RtlEnterCriticalSection(void *);
NT RtlLeaveCriticalSection(void *);
NT RtlInitializeCriticalSection(void *);
__declspec(dllimport) int _vsnprintf(char *, U64, const char *, __builtin_va_list);
typedef struct {
  char pad[0x20];
  H in, out, err;
  char pad2[0x28];
  STR image, line;
  void *env;
} PARAMS;
_Static_assert(offsetof(PARAMS, image) == 0x60 && offsetof(PARAMS, env) == 0x80, "parameters");
typedef struct { char pad[0x20]; PARAMS *params; } PEB;
static PEB *peb;
static U64 critical[5];

static void lock(void) { RtlEnterCriticalSection(critical); }
static void unlock(void) { RtlLeaveCriticalSection(critical); }
static uint64_t now(void) {
  U64 t, f;
  NtQueryPerformanceCounter(&t, &f);
  return t * (1000000000 / f);
}
static void *pages(size_t n) {
  void *p = 0;
  U64 size = n;
  return NtAllocateVirtualMemory((H)-1, &p, 0, &size, 0x3000, 4) ? 0 : p;
}
static void pause_for(int ms) {
  long long t = -10000ll * ms;
  NtDelayExecution(0, &t);
}
static void end(int code) { NtTerminateProcess((H)-1, code); }
static void say(const char *f, ...) {
  char b[256];
  IOSB io;
  __builtin_va_list a;
  __builtin_va_start(a, f);
  int n = _vsnprintf(b, sizeof b, f, a);
  __builtin_va_end(a);
  NtWriteFile(peb->params->out, 0, 0, 0, &io, b, n, 0, 0);
}
static void check(const char *what, long r) {
  if (r) {
    say("FAILED: %s: %ld\n", what, r);
    end(1);
  }
}
#define FN(i, name) PFN_##name name = (PFN_##name)vkGetInstanceProcAddr(i, #name); check("no " #name, !name)
#define DO(name, ...) check(#name, name(__VA_ARGS__))

enum { W = 256, H_ = 128, BYTES = W * H_ * 4, N = 4096 };
static VkInstance in;
static VkPhysicalDevice pd;
static VkPhysicalDeviceMemoryProperties mp;
static VkDevice d;
static VkQueue q;

static void make_device(void) {
  VkApplicationInfo app = {.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO, .apiVersion = VK_API_VERSION_1_3};
  VkInstanceCreateInfo ici = {.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, .pApplicationInfo = &app};
  DO(vkCreateInstance, &ici, 0, &in);
  uint32_t n = 1;
  DO(vkEnumeratePhysicalDevices, in, &n, &pd);
  vkGetPhysicalDeviceMemoryProperties(pd, &mp);
  float one = 1;
  VkDeviceQueueCreateInfo qi = {.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, .queueCount = 1, .pQueuePriorities = &one};
  const char *ext[] = {"VK_EXT_external_memory_host"};
  VkDeviceCreateInfo di = {.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, .queueCreateInfoCount = 1, .pQueueCreateInfos = &qi,
                           .enabledExtensionCount = 1, .ppEnabledExtensionNames = ext};
  DO(vkCreateDevice, pd, &di, 0, &d);
  vkGetDeviceQueue(d, 0, 0, &q);
}

// One image and what is computed, in memory of the host's and in `mine`, which is the guest's.
static void work(uint32_t *mine, uint32_t red) {
  VkImageCreateInfo ii = {.sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO, .imageType = VK_IMAGE_TYPE_2D, .format = VK_FORMAT_B8G8R8A8_UNORM,
                          .extent = {W, H_, 1}, .mipLevels = 1, .arrayLayers = 1, .samples = 1, .tiling = VK_IMAGE_TILING_OPTIMAL,
                          .usage = VK_IMAGE_USAGE_TRANSFER_DST_BIT | VK_IMAGE_USAGE_TRANSFER_SRC_BIT};
  VkImage im;
  DO(vkCreateImage, d, &ii, 0, &im);
  VkMemoryRequirements mr;
  vkGetImageMemoryRequirements(d, im, &mr);
  // Visible and coherent.
  uint32_t t = 0;
  while (t < mp.memoryTypeCount && (mp.memoryTypes[t].propertyFlags & 6) != 6) t++;
  check("memory type", !(mr.memoryTypeBits >> t & 1));
  VkMemoryAllocateInfo ai = {.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, .allocationSize = mr.size, .memoryTypeIndex = t};
  VkDeviceMemory im_mem, seen_mem, own_mem;
  DO(vkAllocateMemory, d, &ai, 0, &im_mem);
  DO(vkBindImageMemory, d, im, im_mem, 0);

  // One buffer in memory of the host's, which is mapped, and one in memory of our own.
  VkBuffer seen, own;
  VkExternalMemoryBufferCreateInfo eb = {.sType = VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_BUFFER_CREATE_INFO,
                                         .handleTypes = VK_EXTERNAL_MEMORY_HANDLE_TYPE_HOST_ALLOCATION_BIT_EXT};
  VkBufferCreateInfo bi = {.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, .size = BYTES,
                           .usage = VK_BUFFER_USAGE_TRANSFER_DST_BIT | VK_BUFFER_USAGE_STORAGE_BUFFER_BIT};
  DO(vkCreateBuffer, d, &bi, 0, &seen);
  bi.pNext = &eb;
  DO(vkCreateBuffer, d, &bi, 0, &own);
  vkGetBufferMemoryRequirements(d, seen, &mr);
  ai.allocationSize = mr.size;
  DO(vkAllocateMemory, d, &ai, 0, &seen_mem);
  DO(vkBindBufferMemory, d, seen, seen_mem, 0);
  uint32_t *at;
  DO(vkMapMemory, d, seen_mem, 0, VK_WHOLE_SIZE, 0, (void **)&at);
  VkImportMemoryHostPointerInfoEXT im_info = {.sType = VK_STRUCTURE_TYPE_IMPORT_MEMORY_HOST_POINTER_INFO_EXT,
                                              .handleType = VK_EXTERNAL_MEMORY_HANDLE_TYPE_HOST_ALLOCATION_BIT_EXT, .pHostPointer = mine};
  ai.pNext = &im_info;
  ai.allocationSize = BYTES;
  DO(vkAllocateMemory, d, &ai, 0, &own_mem);
  DO(vkBindBufferMemory, d, own, own_mem, 0);

  VkShaderModuleCreateInfo si = {.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO, .codeSize = sizeof square, .pCode = square};
  VkShaderModule sm;
  DO(vkCreateShaderModule, d, &si, 0, &sm);
  VkDescriptorSetLayoutBinding sb = {.descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, .descriptorCount = 1, .stageFlags = VK_SHADER_STAGE_COMPUTE_BIT};
  VkDescriptorSetLayoutCreateInfo li = {.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO, .bindingCount = 1, .pBindings = &sb};
  VkDescriptorSetLayout sl;
  DO(vkCreateDescriptorSetLayout, d, &li, 0, &sl);
  VkPipelineLayoutCreateInfo pi = {.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO, .setLayoutCount = 1, .pSetLayouts = &sl};
  VkPipelineLayout pl;
  DO(vkCreatePipelineLayout, d, &pi, 0, &pl);
  VkComputePipelineCreateInfo ci = {.sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO, .layout = pl,
                                    .stage = {.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO, .stage = VK_SHADER_STAGE_COMPUTE_BIT, .module = sm, .pName = "main"}};
  VkPipeline pipe;
  DO(vkCreateComputePipelines, d, 0, 1, &ci, 0, &pipe);
  VkDescriptorPoolSize ps = {VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 1};
  VkDescriptorPoolCreateInfo dp = {.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO, .maxSets = 1, .poolSizeCount = 1, .pPoolSizes = &ps};
  VkDescriptorPool pool;
  DO(vkCreateDescriptorPool, d, &dp, 0, &pool);
  VkDescriptorSetAllocateInfo da = {.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO, .descriptorPool = pool, .descriptorSetCount = 1, .pSetLayouts = &sl};
  VkDescriptorSet set;
  DO(vkAllocateDescriptorSets, d, &da, &set);
  VkDescriptorBufferInfo dbi = {own, 0, N * 4};
  VkWriteDescriptorSet ws = {.sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET, .dstSet = set, .descriptorCount = 1,
                             .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, .pBufferInfo = &dbi};
  vkUpdateDescriptorSets(d, 1, &ws, 0, 0);

  VkCommandPoolCreateInfo cp = {.sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO};
  VkCommandPool cpool;
  DO(vkCreateCommandPool, d, &cp, 0, &cpool);
  VkCommandBufferAllocateInfo ca = {.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO, .commandPool = cpool, .commandBufferCount = 1};
  VkCommandBuffer c;
  DO(vkAllocateCommandBuffers, d, &ca, &c);
  VkCommandBufferBeginInfo cb = {.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO};
  DO(vkBeginCommandBuffer, c, &cb);
  VkImageSubresourceRange all = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1};
  VkImageMemoryBarrier ib = {.sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER, .dstAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT,
                             .newLayout = VK_IMAGE_LAYOUT_GENERAL, .image = im, .subresourceRange = all};
  vkCmdPipelineBarrier(c, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, 0, 0, 0, 1, &ib);
  // Red by thread and round, 0x80 green, 0xC0 blue.
  VkClearColorValue color = {{red / 255.f, 0x80 / 255.f, 0xC0 / 255.f, 1}};
  vkCmdClearColorImage(c, im, VK_IMAGE_LAYOUT_GENERAL, &color, 1, &all);
  VkMemoryBarrier mb = {.sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER, .srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT,
                        .dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT | VK_ACCESS_SHADER_WRITE_BIT | VK_ACCESS_TRANSFER_WRITE_BIT};
  vkCmdPipelineBarrier(c, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 1, &mb, 0, 0, 0, 0);
  VkBufferImageCopy bc = {.imageSubresource = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 0, 1}, .imageExtent = {W, H_, 1}};
  vkCmdCopyImageToBuffer(c, im, VK_IMAGE_LAYOUT_GENERAL, seen, 1, &bc);
  vkCmdCopyImageToBuffer(c, im, VK_IMAGE_LAYOUT_GENERAL, own, 1, &bc);
  vkCmdPipelineBarrier(c, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, 0, 1, &mb, 0, 0, 0, 0);
  vkCmdBindPipeline(c, VK_PIPELINE_BIND_POINT_COMPUTE, pipe);
  vkCmdBindDescriptorSets(c, VK_PIPELINE_BIND_POINT_COMPUTE, pl, 0, 1, &set, 0, 0);
  vkCmdDispatch(c, N / 64, 1, 1);
  mb.srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT | VK_ACCESS_TRANSFER_WRITE_BIT;
  mb.dstAccessMask = VK_ACCESS_HOST_READ_BIT;
  vkCmdPipelineBarrier(c, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT | VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_HOST_BIT, 0, 1, &mb, 0, 0, 0, 0);
  DO(vkEndCommandBuffer, c);
  VkFenceCreateInfo fi = {.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO};
  VkFence f;
  DO(vkCreateFence, d, &fi, 0, &f);
  VkSubmitInfo su = {.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO, .commandBufferCount = 1, .pCommandBuffers = &c};
  lock();
  VkResult sr = vkQueueSubmit(q, 1, &su, f);
  unlock();
  check("vkQueueSubmit", sr);
  DO(vkWaitForFences, d, 1, &f, 1, 10000000000ull);

  int bad = 0;
  const uint32_t want = 0xFF0080C0 | red << 16;
  for (int i = 0; i < W * H_; i++) bad += at[i] != want;
  check("image", bad);
  for (uint32_t i = 0; i < W * H_; i++) bad += mine[i] != (i < N ? i * i + 7 : want);
  check("own memory", bad);

  vkDestroyFence(d, f, 0);
  vkDestroyCommandPool(d, cpool, 0);
  vkDestroyDescriptorPool(d, pool, 0);
  vkDestroyPipeline(d, pipe, 0);
  vkDestroyPipelineLayout(d, pl, 0);
  vkDestroyDescriptorSetLayout(d, sl, 0);
  vkDestroyShaderModule(d, sm, 0);
  vkDestroyBuffer(d, seen, 0);
  vkDestroyBuffer(d, own, 0);
  vkDestroyImage(d, im, 0);
  vkFreeMemory(d, im_mem, 0);
  vkFreeMemory(d, seen_mem, 0);
  vkFreeMemory(d, own_mem, 0);
}

static int rounds;
static volatile long passed;
static long worker(void *thread) {
  uint32_t *mine = pages(BYTES);
  for (int r = 0; r < rounds || !rounds; r++) {
    work(mine, ((int)(U64)thread * 16 + r) & 255);
    __sync_fetch_and_add(&passed, 1);
  }
  return 0;
}
static void run(int threads) {
  H h[64];
  for (int i = 0; i < threads; i++) check("thread", RtlCreateUserThread((H)-1, 0, 0, 0, 0, 0, worker, (void *)(U64)i, &h[i], 0));
  for (int i = 0; i < threads; i++) NtWaitForSingleObject(h[i], 0, 0);
  say("%ld rounds in %d threads are right\n", passed, threads);
  check("rounds", passed != threads * rounds);
}

static int k_memory(const char *name) {
  const char *m = "VK_KHR_external_memory_fd";
  while (*m && *m == *name) m++, name++;
  return *m == *name;
}
static void refuse(void) {
  check("device functions without an instance", vkGetInstanceProcAddr(0, "vkQueueSubmit") != 0);
  check("a function that is none", vkGetInstanceProcAddr(in, "vkNothing") != 0);
  check("an extension that is off", vkGetDeviceProcAddr(d, "vkCmdDrawMeshTasksEXT") != 0);
  check("vkGetSemaphoreFdKHR", vkGetInstanceProcAddr(in, "vkGetSemaphoreFdKHR") != 0);
  check("vkCreateDebugUtilsMessengerEXT", vkGetInstanceProcAddr(in, "vkCreateDebugUtilsMessengerEXT") != 0);
  check("vkQueueSubmit", vkGetDeviceProcAddr(d, "vkQueueSubmit") != vkGetInstanceProcAddr(in, "vkQueueSubmit"));
  const char *names[] = {"VK_EXT_debug_utils"};
  VkInstanceCreateInfo ici = {.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, .enabledExtensionCount = 1, .ppEnabledExtensionNames = names};
  VkInstance i;
  check("an instance with debug_utils", vkCreateInstance(&ici, 0, &i) != VK_ERROR_EXTENSION_NOT_PRESENT);
  VkDebugUtilsMessengerCreateInfoEXT mi = {.sType = VK_STRUCTURE_TYPE_DEBUG_UTILS_MESSENGER_CREATE_INFO_EXT};
  VkInstanceCreateInfo with = {.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, .pNext = &mi};
  check("an instance that calls back", vkCreateInstance(&with, 0, &i) != VK_ERROR_FEATURE_NOT_PRESENT);
  uint32_t n = 0, few = 3;
  DO(vkEnumerateDeviceExtensionProperties, pd, 0, &n, 0);
  VkExtensionProperties *e = pages(n * sizeof *e);
  check("few", vkEnumerateDeviceExtensionProperties(pd, 0, &few, e) != VK_INCOMPLETE || few != 3);
  DO(vkEnumerateDeviceExtensionProperties, pd, 0, &n, e);
  for (uint32_t k = 0; k < n; k++)
    for (const char *c = e[k].extensionName; *c; c++) check(e[k].extensionName, c[0] == '_' && c[1] == 'f' && c[2] == 'd' && !c[3] && !(k_memory(e[k].extensionName)));
  check("number of extensions", n < 100);
  VkImportMemoryFdInfoKHR fd = {.sType = VK_STRUCTURE_TYPE_IMPORT_MEMORY_FD_INFO_KHR};
  VkMemoryAllocateInfo ai = {.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, .pNext = &fd, .allocationSize = 4096};
  VkDeviceMemory m;
  check("memory of no kind", vkAllocateMemory(d, &ai, 0, &m) != VK_ERROR_FEATURE_NOT_PRESENT);
  fd.handleType = VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_FD_BIT;
  for (fd.fd = -1; fd.fd < 300; fd.fd++)
    check("a descriptor that is not ours", vkAllocateMemory(d, &ai, 0, &m) != VK_ERROR_INVALID_EXTERNAL_HANDLE);
  // Names that are not there are an error, and nothing worse.
  ici.ppEnabledExtensionNames = (void *)0x10;
  check("names that are not there", vkCreateInstance(&ici, 0, &i) >= 0);
  say("refused what it should; %u extensions\n", n);
}

static VkFence fence(void) {
  VkFenceCreateInfo fi = {.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO};
  VkFence f;
  DO(vkCreateFence, d, &fi, 0, &f);
  return f;
}
// Work that waits for an event which nobody sets.
static void stuck(void) {
  VkSemaphoreTypeCreateInfo ti = {.sType = VK_STRUCTURE_TYPE_SEMAPHORE_TYPE_CREATE_INFO, .semaphoreType = VK_SEMAPHORE_TYPE_TIMELINE};
  VkSemaphoreCreateInfo si = {.sType = VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, .pNext = &ti};
  VkSemaphore s;
  DO(vkCreateSemaphore, d, &si, 0, &s);
  uint64_t one = 1;
  VkTimelineSemaphoreSubmitInfo tl = {.sType = VK_STRUCTURE_TYPE_TIMELINE_SEMAPHORE_SUBMIT_INFO, .waitSemaphoreValueCount = 1, .pWaitSemaphoreValues = &one};
  VkPipelineStageFlags at = VK_PIPELINE_STAGE_ALL_COMMANDS_BIT;
  VkSubmitInfo su = {.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO, .pNext = &tl, .waitSemaphoreCount = 1, .pWaitSemaphores = &s, .pWaitDstStageMask = &at};
  DO(vkQueueSubmit, q, 1, &su, 0);
  vkQueueWaitIdle(q);
}

// RTL_USER_PROCESS_INFORMATION
typedef struct { U64 size; H process, thread; U64 pid, tid; char image[64]; } INFO;
static H start_one(const char *how) {
  STR nt;
  W16 line[64];
  int n = 0;
  for (const char *c = "test.exe "; *c; c++) line[n++] = *c;
  for (const char *c = how; *c; c++) line[n++] = *c;
  line[n] = 0;
  STR l = {2 * n, 2 * n + 2, line};
  PARAMS *p;
  INFO i = {sizeof i};
  check("path", RtlDosPathNameToNtPathName_U_WithStatus(peb->params->image.text, &nt, 0, 0));
  check("parameters", RtlCreateProcessParametersEx((void **)&p, &peb->params->image, 0, 0, &l, peb->params->env, 0, 0, 0, 0, 1));
  p->out = peb->params->out;
  check("process", RtlCreateUserProcess(&nt, 0x40, p, 0, 0, 0, 1, 0, 0, &i));
  NtResumeThread(i.thread, 0);
  NtClose(i.thread);
  return i.process;
}
static long exit_code(H p) {
  struct { U64 code, rest[5]; } b;
  check("exit code", NtQueryInformationProcess(p, 0, &b, sizeof b, 0));
  return b.code;
}
static uint32_t handles(void) {
  uint32_t n = 0;
  check("handles", NtQueryInformationProcess((H)-1, 20, &n, 4, 0));
  return n;
}
static void kill_many(int count, int only) {
  static const char *const all[] = {"run 1 0", "wait", "run 4 0", "idle", "sleep", "make", "leak"};
  enum { AT_ONCE = 5 };
  uint32_t seed = now();
  U64 longest = 0;
  int by_host = 0;
  // Time to look at the descriptors, before and after.
  pause_for(3000);
  uint32_t had = handles();
  for (int done = 0; done < count; done += AT_ONCE) {
    H h[AT_ONCE];
    for (int i = 0; i < AT_ONCE; i++) h[i] = start_one(all[only ? only - 1 : (done + i) % 6]);
    for (int i = 0; i < AT_ONCE; i++) {
      seed = seed * 1664525 + 1013904223;
      pause_for((seed >> 16) % 120);
      U64 from = now();
      NtTerminateProcess(h[i], 99);
      NtWaitForSingleObject(h[i], 0, 0);
      if (now() - from > longest) longest = now() - from;
      long code = exit_code(h[i]);
      // The host may have been faster, if the test lets it.
      if (code == 255) by_host++;
      check("a program ended by itself", code != 99 && code != 255);
      NtClose(h[i]);
    }
  }
  say("killed %d programs, %d of them by the host; the slowest took %llu us; %d handles more\n", count, by_host, longest / 1000, (int)(handles() - had));
  pause_for(3000);
}

static void pair(void) {
  H h[2];
  for (int i = 0; i < 2; i++) h[i] = start_one("run 4 50");
  for (int i = 0; i < 2; i++) {
    NtWaitForSingleObject(h[i], 0, 0);
    check("one of two", exit_code(h[i]));
  }
}

static void registers(void) {
  float f[4];
  U64 a[15];
  VkCommandBuffer c = (void *)f;
  vkCmdSetLineWidth(c, 1.5f);
  check("line width", f[0] != 1.5f);
  vkCmdSetDepthBias(c, 2.5f, -3.5f, 4.5f);
  check("depth bias", f[0] != 2.5f || f[1] != -3.5f || f[2] != 4.5f);
  vkCmdSetDepthBounds(c, 5.5f, 6.5f);
  check("depth bounds", f[0] != 5.5f || f[1] != 6.5f);
  FN(0, vkSetDeviceMemoryPriorityEXT);
  vkSetDeviceMemoryPriorityEXT((VkDevice)f, (VkDeviceMemory)7, 0.25f);
  check("priority", f[0] != 0.25f || f[1] != 7);
  FN(0, vkCmdTraceRaysNV);
  vkCmdTraceRaysNV((void *)a, (VkBuffer)2, 3, (VkBuffer)4, 5, 6, (VkBuffer)7, 8, 9, (VkBuffer)10, 11, 12, 13, 14, 15);
  for (int i = 1; i < 15; i++) check("argument", a[i] != i + 1);
  say("arguments arrive\n");
}

static int is(const W16 **at, const char *word) {
  const W16 *p = *at;
  while (*word && *p == (W16)*word) p++, word++;
  if (*word || *p && *p != ' ') return 0;
  while (*p == ' ') p++;
  *at = p;
  return 1;
}
static int number(const W16 **at) {
  int n = 0;
  while (**at >= '0' && **at <= '9') n = 10 * n + *(*at)++ - '0';
  while (**at == ' ') ++*at;
  return n;
}
void start(PEB *p) {
  peb = p;
  RtlInitializeCriticalSection(critical);
  const W16 *a = p->params->line.text;
  char quoted = *a == '"';
  for (a += quoted; *a && *a != (quoted ? '"' : ' '); a++) {}
  while (*a == '"' || *a == ' ') a++;
  if (is(&a, "registers")) registers();
  else if (is(&a, "descriptors")) {
    check("a descriptor from call", vkQueueWaitIdle(0));
    say("all descriptors are where they belong\n");
  } else if (is(&a, "pair")) pair();
  else if (is(&a, "leak")) vkDeviceWaitIdle(0);
  else if (is(&a, "kill")) {
    int count = number(&a);
    kill_many(count, number(&a));
  } else if (is(&a, "sleep")) pause_for(100000);
  else {
    make_device();
    if (is(&a, "run")) {
      int threads = number(&a);
      rounds = number(&a);
      run(threads);
    } else if (is(&a, "refuse")) {
      refuse();
    } else if (is(&a, "make")) {
      for (;;) {
        vkDestroyDevice(d, 0);
        vkDestroyInstance(in, 0);
        make_device();
      }
    } else if (is(&a, "speed")) {
      enum { CALLS = 1000000 };
      uint64_t from = now();
      for (int i = 0; i < CALLS; i++) vkGetDeviceQueue(d, 0, 0, &q);
      say("a call takes %llu ps\n", (now() - from) * 1000 / CALLS);
    } else if (is(&a, "bad")) {
      vkGetPhysicalDeviceMemoryProperties(pd, (void *)0x10);
      say("FAILED: went on\n");
    } else if (is(&a, "wait")) {
      VkFence f = fence();
      vkWaitForFences(d, 1, &f, 1, UINT64_MAX);
      say("FAILED: went on\n");
    } else if (is(&a, "idle")) {
      stuck();
      say("FAILED: went on\n");
    } else {
      say("what?\n");
      end(2);
    }
  }
  end(0);
}
