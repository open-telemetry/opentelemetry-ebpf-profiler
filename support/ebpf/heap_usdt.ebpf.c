// SPDX-License-Identifier: Apache-2.0
//
// USDT (uprobe) handlers for heap profiling.
//
// Provider:  "otel_memory" — the current provider emitted by the reference
//            sampler implementation; expected to track the eventual
//            OTel-standard memory-profiling provider name once defined.
//
// Probes:    alloc(void *user, uint64_t size, uint64_t weighted_bytes)
//            free(void *ptr)
//
// These programs are attached PID-scoped from userspace by the `usdt`
// package once per (process, probe site) discovered via .note.stapsdt
// scanning.
//
#include "bpfdefs.h"
#include "tracemgmt.h"
#include "types.h"
#include "usdt_args.h"

// Set during load time by the heap probe's Load() method.
BPF_RODATA_VAR(u16, origin_id_heap_alloc, 0)
BPF_RODATA_VAR(u16, origin_id_heap_free, 0)
// Per-PID soft cap on live entries in heap_alloc_live; 0 disables the cap.
BPF_RODATA_VAR(u32, heap_pid_alloc_limit, 0)

// Live-tracked PIDs (those with otel_memory:free attached) and their current
// entry count in heap_alloc_live. Presence enables live tracking for the PID.
struct heap_pid_alloc_count_t {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 1024);
  __type(key, u32);
  __type(value, u32);
} heap_pid_alloc_count SEC(".maps") PROBE_OWNED;

// Live-heap correlation map: (pid, ptr) -> weighted_bytes.
// Written by uprobe_heap_alloc for PIDs in heap_pid_alloc_count, deleted by
// uprobe_heap_free or on process exit in userspace.
typedef struct {
  u32 pid;
  u32 _pad;
  u64 ptr;
} HeapAllocKey;

typedef struct {
  u64 weighted_bytes;
} HeapAllocVal;

struct heap_alloc_live_t {
  __uint(type, BPF_MAP_TYPE_HASH);
  // Base capacity; scaled by MapScaleFactor in userspace (default 2 -> 65536).
  __uint(max_entries, 16384);
  __type(key, HeapAllocKey);
  __type(value, HeapAllocVal);
} heap_alloc_live SEC(".maps") PROBE_OWNED;

// heap:alloc(user, size, weighted_bytes)
SEC("uprobe/heap_alloc")
int uprobe_heap_alloc(struct pt_regs *ctx)
{
  u32 pid          = 0;
  u32 tid          = 0;
  u64 group_leader = 0;
  if (!get_pid_tgid_leader(&pid, &tid, &group_leader)) {
    return 0;
  }

  USDTSpec *spec = bpf_usdt_spec(ctx, pid);
  if (!spec) {
    return 0;
  }

  u64 user           = 0;
  u64 size           = 0;
  u64 weighted_bytes = 0;
  if (
    bpf_usdt_arg(ctx, spec, 0, &user) || bpf_usdt_arg(ctx, spec, 1, &size) ||
    bpf_usdt_arg(ctx, spec, 2, &weighted_bytes)) {
    return 0;
  }

  DEBUG_PRINT("heap_usdt: alloc pid=%u ptr=%lx", pid, user);
  DEBUG_PRINT("heap_usdt: alloc size=%lu weighted_bytes=%lu", size, weighted_bytes);

  PerCPURecord *record __free(record) =
    prepare_trace(origin_id_heap_alloc, pid, tid, group_leader, bpf_ktime_get_boot_ns());
  if (!record) {
    return 0;
  }
  // Push context values for the weighted byte value, allocation pointer,
  // and raw size. They lead variable_data, ahead of the native frames
  // unwinding appends. They are filled in once live tracking below has
  // decided whether to report the pointer.
  u64 *values = push_context_values(&record->trace, 3);
  if (!values) {
    return 0;
  }

  // unwind_trace() also reports unknown PIDs, but live tracking below needs to
  // know up front whether this trace will reach userspace.
  if (!pid_information_exists(pid)) {
    u64 pid_tgid_val = (u64)pid << 32 | tid;
    if (report_pid(ctx, pid_tgid_val, RATELIMIT_ACTION_DEFAULT)) {
      increment_metric(metricID_NumProcNew);
    }
    return 0;
  }

  // Only record in heap_alloc_live past the unknown-PID check above and for
  // PIDs with the free probe attached (present in heap_pid_alloc_count). If
  // live tracking fails, values[1] stays zero so userspace does not retain an
  // entry that can never be freed.
  bool live_tracked = false;
  u32 *count        = bpf_map_lookup_elem(&heap_pid_alloc_count, &pid);
  if (count) {
    // Soft per-PID limit: concurrent allocs across CPUs may overshoot slightly,
    // which is fine since heap_alloc_live enforces the hard global cap.
    if (heap_pid_alloc_limit > 0 && *count >= heap_pid_alloc_limit) {
      // Over per-PID soft cap; leave live_tracked false.
    } else {
      HeapAllocKey key = {.pid = pid, .ptr = user};
      HeapAllocVal val = {.weighted_bytes = weighted_bytes};
      if (bpf_map_update_elem(&heap_alloc_live, &key, &val, BPF_NOEXIST) < 0) {
        // Use BPF_EXIST so only a duplicate ptr overwrites (without bumping
        // count) and a map-full race with free cannot insert uncounted.
        if (bpf_map_update_elem(&heap_alloc_live, &key, &val, BPF_EXIST) == 0) {
          live_tracked = true;
        }
      } else {
        live_tracked = true;
        __sync_fetch_and_add(count, 1);
      }
    }
  }

  values[0] = weighted_bytes;
  values[1] = live_tracked ? user : 0;
  values[2] = size;

  // Deliberately not capturing kernel frames here: this is a uprobe, so
  // the process is executing user-space code at the point of the trap, not
  // genuinely running in the kernel. bpf_get_stack()'s kernel-mode stack at
  // this point would just be the uprobe/int3 trap-handling machinery itself,
  // not anything the profiled application was doing; capturing it would
  // mislabel that internal noise as application kernel frames. Contrast with
  // collect_trace()'s callers (kprobes, perf_event overflow), which do fire
  // while the task is genuinely executing in the kernel.
  return unwind_trace(ctx, record, false);
}

// heap:free(ptr): hot path on every free; return immediately if unsampled.
SEC("uprobe/heap_free")
int uprobe_heap_free(struct pt_regs *ctx)
{
  if (origin_id_heap_free == 0) {
    return 0;
  }

  u32 pid = 0;
  u32 tid = 0;
  if (!get_pid_tgid(&pid, &tid)) {
    return 0;
  }

  USDTSpec *spec = bpf_usdt_spec(ctx, pid);
  u64 ptr        = 0;
  if (!spec || bpf_usdt_arg(ctx, spec, 0, &ptr)) {
    return 0;
  }

  HeapAllocKey key  = {.pid = pid, .ptr = ptr};
  HeapAllocVal *val = bpf_map_lookup_elem(&heap_alloc_live, &key);
  if (!val) {
    return 0;
  }

  u64 weighted_bytes = val->weighted_bytes;

  // Reserve ring-buffer space before committing the delete so a full ring
  // buffer leaves eBPF and userspace in sync (both retain the entry until
  // ptr reuse or exit), and bypass PerCPURecord contention on preempted uprobes.
  const u16 values_sz = sizeof(u64[2]);
  const u64 send_size = __builtin_offsetof(struct Trace, variable_data) + values_sz;
  Trace *trace        = bpf_ringbuf_reserve(&trace_events, send_size, 0);
  if (!trace) {
    increment_metric(metricID_BPFRingbufOutputErr);
    return 0;
  }

  if (bpf_map_delete_elem(&heap_alloc_live, &key) < 0) {
    bpf_ringbuf_discard(trace, 0);
    return 0;
  }

  u32 *count = bpf_map_lookup_elem(&heap_pid_alloc_count, &pid);
  if (count && *count > 0) {
    __sync_fetch_and_add(count, (u32)-1);
  }

  DEBUG_PRINT(
    "heap_usdt: free pid=%u ptr=%llx weighted_bytes=%llu",
    pid,
    (unsigned long long)ptr,
    (unsigned long long)weighted_bytes);

  __builtin_memset(trace, 0, __builtin_offsetof(struct Trace, variable_data));
  trace->origin = origin_id_heap_free;
  trace->pid    = pid;
  trace->tid    = tid;
  trace->ktime  = bpf_ktime_get_boot_ns();
  trace->cpu_id = bpf_get_smp_processor_id();
  if (bpf_get_current_comm(&trace->comm, sizeof(trace->comm)) < 0) {
    increment_metric(metricID_ErrBPFCurrentComm);
  }
  trace->context_value_end = values_sz;
  trace->variable_data_end = values_sz;

  u64 *values = (void *)trace->variable_data;
  values[0]   = weighted_bytes;
  values[1]   = ptr;

  bpf_ringbuf_submit(trace, BPF_RB_NO_WAKEUP);
  return 0;
}
