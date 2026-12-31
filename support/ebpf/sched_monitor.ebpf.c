// This file contains the code and map definitions for the tracepoint on the scheduler to
// report the stopping of a process.

#include "bpfdefs.h"
#include "tracemgmt.h"

#include "types.h"

// See /sys/kernel/tracing/events/sched/sched_process_free/format
// for struct layout. This is pre-6.16 format which uses a fixed-size
// (TASK_COMM_LEN) array for comm.
struct sched_process_free_ctx_pre616 {
  unsigned char skip[24];
  u32 pid;
  int prio;
};

// This is the newer kernel version 6.16+ format.
// The change was introduced upstream with
// https://github.com/torvalds/linux/commit/155fd6c3e2f02efdc71a9b62888942efc217aff0
struct sched_process_free_ctx {
  unsigned char skip[12];
  u32 pid;
  int prio;
};

// See /sys/kernel/tracing/events/sched/sched_process_exec/format
// for struct layout: 8-byte common header + 4-byte __data_loc filename.
// This layout has been stable across kernel versions.
struct sched_process_exec_ctx {
  unsigned char skip[12];
  u32 pid;
  u32 old_pid;
};

static EBPF_INLINE int do_process_free(void *ctx, u32 pid)
{
  if (pid_ns_translation_mode != PID_NS_TRANSLATION_MODE_NONE) {
    // pid is always the PID within the root/init PID namespace, since it comes straight
    // from the task_struct field the tracepoint copies, and get_pid_tgid() cannot
    // translate it. Therefore skip the fast exit-notification and ratelimit-reset below.
    // Process exit is still detected via ProcessManager's periodic /proc liveness sweep
    // and ENOENT/ESRCH handling during synchronization.
    return 0;
  }

  if (!bpf_map_lookup_elem(&reported_pids, &pid) && !pid_information_exists(pid)) {
    // Only report PIDs that we explicitly track. This avoids sending kernel worker PIDs
    // to userspace.
    goto exit;
  }

  if (report_pid(ctx, (u64)pid << 32 | pid, RATELIMIT_ACTION_RESET)) {
    increment_metric(metricID_NumProcExit);
  }
exit:
  return 0;
}

// tracepoint__sched_process_free is a tracepoint attached to the scheduler that frees processes.
// Every time a processes exits this hook is triggered.
SEC("tracepoint/sched/sched_process_free/v2")
int tracepoint__sched_process_free(struct sched_process_free_ctx *ctx)
{
  return do_process_free(ctx, ctx->pid);
}

SEC("tracepoint/sched/sched_process_free/v1")
int tracepoint__sched_process_free_pre616(struct sched_process_free_ctx_pre616 *ctx)
{
  return do_process_free(ctx, ctx->pid);
}

SEC("tracepoint/sched/sched_process_exec")
int tracepoint__sched_process_exec(struct sched_process_exec_ctx *ctx)
{
  if (pid_ns_translation_mode != PID_NS_TRANSLATION_MODE_NONE) {
    // See do_process_free: the tracepoint pid is in the root/init PID namespace.
    return 0;
  }

  u32 pid = ctx->pid;
  if (!bpf_map_lookup_elem(&reported_pids, &pid) && !pid_information_exists(pid)) {
    return 0;
  }

  PIDExecInfo exec_info = {
    .ktime   = bpf_ktime_get_boot_ns(),
    .exec_id = get_self_exec_id(),
  };
  bpf_map_update_elem(&pid_exec_info, &pid, &exec_info, BPF_ANY);

  if (report_pid(ctx, (u64)pid << 32 | pid, RATELIMIT_ACTION_RESET)) {
    increment_metric(metricID_NumProcExec);
  }
  return 0;
}
