// A library that says what it was called with, by writing it to where the first argument points,
// and one that makes descriptors in every way there is, by system calls of its own.
#define _GNU_SOURCE
#include <fcntl.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <vulkan/vulkan_core.h>

static void line_width(float *to, float a) { to[0] = a; }
static void three(float *to, float a, float b, float c) { to[0] = a, to[1] = b, to[2] = c; }
static void two(float *to, float a, float b) { to[0] = a, to[1] = b; }
static void priority(float *to, uint64_t memory, float a) { to[0] = a, to[1] = memory; }
static void rays(uint64_t *to, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g, uint64_t h, uint64_t i,
                 uint64_t j, uint64_t k, uint64_t l, uint32_t m, uint32_t n, uint32_t o) {
  uint64_t all[] = {0, b, c, d, e, f, g, h, i, j, k, l, m, n, o};
  memcpy(to, all, sizeof all);
}
// Not by way of the C library.
static long sys(long n, long a, long b, long c, long d, long e, long f) {
#ifdef __x86_64__
  register long r10 __asm__("r10") = d, r8 __asm__("r8") = e, r9 __asm__("r9") = f;
  __asm__ volatile("syscall" : "+a"(n) : "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
  return n;
#else
  register long x8 __asm__("x8") = n, x0 __asm__("x0") = a, x1 __asm__("x1") = b, x2 __asm__("x2") = c;
  register long x3 __asm__("x3") = d, x4 __asm__("x4") = e, x5 __asm__("x5") = f;
  __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory");
  return x0;
#endif
}
#define S(n, ...) sys_(n, ##__VA_ARGS__, 0, 0, 0, 0, 0, 0)
#define sys_(n, a, b, c, d, e, f, ...) sys(n, (long)(a), (long)(b), (long)(c), (long)(d), (long)(e), (long)(f))

// Sends `fd` to ourselves; what comes out is another one for the same.
static long by_message(int fd) {
  int two[2], got = -1;
  if (S(SYS_socketpair, AF_UNIX, SOCK_DGRAM, 0, two) < 0) return -1;
  char byte = 0, room[CMSG_SPACE(sizeof fd)] = {0};
  struct iovec v = {&byte, 1};
  struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = room, .msg_controllen = sizeof room};
  struct cmsghdr *c = CMSG_FIRSTHDR(&m);
  c->cmsg_level = SOL_SOCKET, c->cmsg_type = SCM_RIGHTS, c->cmsg_len = CMSG_LEN(sizeof fd);
  memcpy(CMSG_DATA(c), &fd, sizeof fd);
  S(SYS_sendmsg, two[0], &m);
  m.msg_controllen = sizeof room;
  if (S(SYS_recvmsg, two[1], &m) == 1 && m.msg_controllen) memcpy(&got, CMSG_DATA(CMSG_FIRSTHDR(&m)), sizeof got);
  S(SYS_close, two[0]);
  S(SYS_close, two[1]);
  return got;
}

enum { WAYS = 15 };
static long make(int way) {
  int two[2];
  switch (way) {
    case 0: return S(SYS_openat, AT_FDCWD, "/dev/null", O_RDWR);
    case 1: return S(SYS_openat, AT_FDCWD, "/dev/null", O_RDWR | O_CLOEXEC);
    case 2: return S(SYS_memfd_create, "fake", 1);
    case 3: return S(SYS_dup, 0);
    case 4: return S(SYS_fcntl, 0, F_DUPFD_CLOEXEC, 0);
    case 5: return S(SYS_fcntl, 0, F_DUPFD, 3);
    case 6: return S(SYS_eventfd2, 0, 0);
    case 7: return S(SYS_epoll_create1, EPOLL_CLOEXEC);
    case 8: return S(SYS_timerfd_create, 1, 0);
    case 9: return S(SYS_inotify_init1, 0);
    case 10: return S(SYS_socket, AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    case 11: if (S(SYS_pipe2, two, 0)) return -1; break;
    case 12: if (S(SYS_socketpair, AF_UNIX, SOCK_STREAM, 0, two)) return -1; break;
    case 13: return by_message(0);
    default: return open("/dev/zero", O_RDONLY);
  }
  S(SYS_close, two[0]);
  return two[1];
}
// The way, from one, that gives what it should not.
static VkResult each_way(void *queue) {
  struct rlimit l;
  getrlimit(RLIMIT_NOFILE, &l);
  for (int i = 0; i < WAYS; i++) {
    long fd = make(i);
    if (fd < (long)l.rlim_cur / 2 || !(fcntl(fd, F_GETFD) & FD_CLOEXEC)) return i + 1;
    S(SYS_close, fd);
  }
  char room[256] = {0};
  if (S(425, 4, room) >= 0) return 101;              // io_uring_setup
  if (S(435, room, 88) >= 0) return 102;             // clone3
  if (S(434, getpid(), 0) >= 0) return 103;          // pidfd_open
  if (S(437, AT_FDCWD, "/dev/null", room, 24) >= 0) return 104;  // openat2
  if (S(SYS_clone, 17) >= 0) return 105;
  if (S(SYS_dup3, 0, 9, 0) >= 0) return 106;
  if (S(SYS_close_range, 0, ~0u, 0)) return 107;
  // The kernel's own are still there.
  return fcntl(0, F_GETFD) < 0 ? 108 : 0;
}
static void without_end(void *device) {
  long had[200] = {0};
  for (unsigned i = 0;; i++) {
    long *at = &had[i % 200];
    if (*at > 0) S(SYS_close, *at);
    *at = make(i % WAYS);
  }
}

PFN_vkVoidFunction vkGetInstanceProcAddr(VkInstance instance, const char *name) {
  static const struct { const char *name; void *f; } all[] = {
      {"vkCmdSetLineWidth", line_width}, {"vkCmdSetDepthBias", three}, {"vkCmdSetDepthBounds", two},
      {"vkSetDeviceMemoryPriorityEXT", priority}, {"vkCmdTraceRaysNV", rays},
      {"vkQueueWaitIdle", each_way}, {"vkDeviceWaitIdle", without_end},
  };
  for (unsigned i = 0; i < sizeof all / sizeof *all; i++)
    if (!strcmp(name, all[i].name)) return (PFN_vkVoidFunction)all[i].f;
  return 0;
}
