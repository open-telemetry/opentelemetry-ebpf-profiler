// This file contains the code for the tracepoint on prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, ...)
// to detect when a process names an anonymous memory mapping "OTEL_CTX".

#include "bpfdefs.h"
#include "tracemgmt.h"

#include "types.h"

// prctl constants from include/uapi/linux/prctl.h
#define PR_SET_VMA           0x53564d41
#define PR_SET_VMA_ANON_NAME 0

// Process context header size and signature from OTEP 4719.
#define OTEL_CTX_HEADER_SIZE 32
#define OTEL_CTX_SIGNATURE   (*(u64 *)"OTEL_CTX")

// tracepoint__sys_exit_prctl detects when a process names an anonymous VMA
// "OTEL_CTX" and requests a refresh from the announced process context address.
//
// We hook syscall exit, not entry, so the rename is applied before user space
// may re-read /proc/<pid>/maps, which the refresh still does when it falls back
// to a full synchronization.
//
// The exit tracepoint only carries the return value, so the prctl arguments are
// recovered from the task's entry pt_regs (preserved across the syscall).
SEC("tracepoint/syscalls/sys_exit_prctl")
int tracepoint__sys_exit_prctl(void *ctx)
{
  struct task_struct *task = (struct task_struct *)bpf_get_current_task();
  u64 ptregs_addr          = get_task_pt_regs(task);
  if (!ptregs_addr) {
    goto exit;
  }

  struct pt_regs regs;
  if (bpf_probe_read_kernel(&regs, sizeof(regs), (void *)ptregs_addr)) {
    goto exit;
  }

// prctl(int option, unsigned long arg2, unsigned long arg3, unsigned long arg4,
//       unsigned long arg5): arg3 and arg4 describe the context mapping, and
// arg5 points to its name.
#if defined(__x86_64__)
  u64 option   = regs.di;
  u64 arg2     = regs.si;
  u64 addr     = regs.dx;
  u64 len      = regs.r10;
  u64 name_ptr = regs.r8;
#elif defined(__aarch64__)
  // At exit x0 (regs[0]) holds the return value, arg1 is preserved in orig_x0.
  u64 option   = regs.orig_x0;
  u64 arg2     = regs.regs[1];
  u64 addr     = regs.regs[2];
  u64 len      = regs.regs[3];
  u64 name_ptr = regs.regs[4];
#else
  #error unsupported architecture
#endif

  if (option != PR_SET_VMA || arg2 != PR_SET_VMA_ANON_NAME) {
    goto exit;
  }

  // A context header must start a mapping large enough to hold it. A NULL name
  // removes the mapping's name, rather than announcing a context.
  if (!name_ptr || !addr || (addr & ~PID_EVENT_ADDR_MASK) != 0 || len < OTEL_CTX_HEADER_SIZE) {
    goto exit;
  }

  // The prctl return value is intentionally ignored. Per OTEP 4719, naming the
  // mapping is best-effort and fails on kernels without CONFIG_ANON_VMA_NAME.
  // A memfd-backed context is still discoverable as "/memfd:OTEL_CTX" in that
  // case, so the attempt itself is the signal to refresh.

  u32 pid = 0;
  u32 tid = 0;
  if (!get_pid_tgid(&pid, &tid)) {
    goto exit;
  }

  if (!bpf_map_lookup_elem(&reported_pids, &pid) && !pid_information_exists(pid)) {
    // Only report PIDs that we explicitly track. This avoids sending kernel worker PIDs
    // to userspace.
    goto exit;
  }

  // Read the VMA name from user-space. We only need 9 bytes ("OTEL_CTX" + NUL).
  __attribute__((aligned(8))) char name[9] = {};
  if (!bpf_probe_read_user(name, sizeof(name), (void *)name_ptr)) {
    // A readable name must match exactly, regardless of the header signature.
    // Compare directly to avoid bpf_strncmp, which requires kernel 5.17+.
    if (*(u64 *)name != OTEL_CTX_SIGNATURE || name[8] != '\0') {
      goto exit;
    }
  } else {
    // A rejected prctl may never read the name, and bpf_probe_read_user cannot
    // fault its page in. Fall back to the header, which the publisher has just
    // written.
    u64 signature = 0;
    if (
      bpf_probe_read_user(&signature, sizeof(signature), (void *)addr) ||
      signature != OTEL_CTX_SIGNATURE) {
      goto exit;
    }
  }

  // Lets user space skip the mapping scan when thread context is already attached.
  u64 value = addr;
  if (bpf_map_lookup_elem(&thread_context_procs, &pid)) {
    value |= PID_EVENT_FLAG_THREAD_CTX;
  }

  // OTEP 4719 updates the context in place, so a pending refresh holds the current
  // address. A same-path exec may republish elsewhere before the drain. The stale
  // address then fails to read and user space falls back to a full sync.
  if (report_pid(ctx, ((u64)pid << 32) | tid, RATELIMIT_ACTION_DEFAULT, value)) {
    increment_metric(metricID_NumSyncsFromPrctl);
  }

exit:
  return 0;
}
