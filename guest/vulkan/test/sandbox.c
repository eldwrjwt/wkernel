// sandbox PROGRAM ARGUMENTS...: runs it under a filter that stops system calls with a signal, as
// Android puts apps under one. These are some that Android does not let through by its public
// lists, and only such as a program may find missing on an older host. rseq is another, but the C
// library of other systems makes it before it has called anything of the program's.
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

static const int stopped[] = {
  __NR_faccessat2, __NR_openat2, __NR_io_uring_setup, __NR_kcmp, __NR_name_to_handle_at,
#ifdef __NR_futex_waitv
  __NR_futex_waitv,
#endif
#ifdef __NR_fchmodat2
  __NR_fchmodat2,
#endif
#ifdef __NR_landlock_create_ruleset
  __NR_landlock_create_ruleset,
#endif
};
enum { N = sizeof stopped / sizeof *stopped };

int main(int n, char **a) {
  struct sock_filter f[N + 3] = {BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr))};
  for (int i = 0; i < N; i++) f[i + 1] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, stopped[i], N - i, 0);
  f[N + 1] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
  f[N + 2] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP);
  struct sock_fprog p = {N + 3, f};
  if (n < 2 || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &p)) return perror("sandbox"), 125;
  execvp(a[1], a + 1);
  return perror(a[1]), 127;
}
