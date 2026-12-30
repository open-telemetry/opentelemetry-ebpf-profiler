// Provides functionality for adding frames to traces and updating trace counts

#pragma once
#include "bpfdefs.h"
#include "errors.h"
#include "extmaps.h"
#include "frametypes.h"
#include "types.h"

#define DEBUG_UNWIND_STATE(state)                                                                  \
  DEBUG_PRINT("pc: %lx sp: %lx fp: %lx", (state)->pc, (state)->sp, (state)->fp)

// inverse_pac_mask is declared in native_stack_trace.ebpf.c
extern u64 inverse_pac_mask;

// filter_min_process_age_ns is declared in native_stack_trace.ebpf.c
extern u64 filter_min_process_age_ns;

// task_group_leader_offset is declared in native_stack_trace.ebpf.c
extern u32 task_group_leader_offset;

// task_stack_offset is declared in native_stack_trace.ebpf.c
extern u32 task_stack_offset;

// task_start_boottime_offset is declared in native_stack_trace.ebpf.c
extern u32 task_start_boottime_offset;

// stack_ptregs_offset is declared in native_stack_trace.ebpf.c
extern u32 stack_ptregs_offset;

// vma_lookup_enabled is declared in native_stack_trace.ebpf.c
extern bool vma_lookup_enabled;

// vma_vm_file_offset is declared in native_stack_trace.ebpf.c
extern u32 vma_vm_file_offset;

// vma_vm_flags_offset is declared in native_stack_trace.ebpf.c
extern u32 vma_vm_flags_offset;

// origin_id_sampling is declared in native_stack_trace.ebpf.c
extern u16 origin_id_sampling;

// pid_ns_translation_mode is declared in native_stack_trace.ebpf.c
extern u8 pid_ns_translation_mode;

// target_pid_ns_inode is declared in native_stack_trace.ebpf.c
extern u64 target_pid_ns_inode;

// target_pid_ns_dev is declared in native_stack_trace.ebpf.c
extern u64 target_pid_ns_dev;

// target_pid_ns_level is declared in native_stack_trace.ebpf.c
extern u32 target_pid_ns_level;

// pid_namespace_layout is declared in native_stack_trace.ebpf.c
extern PIDNamespaceLayout pid_namespace_layout;

// Mirrors the kernel's struct bpf_pidns_info for use with bpf_get_ns_current_pid_tgid().
// pid:  thread PID as seen within the target PID namespace.
// tgid: thread group ID (= process PID in userspace) within the target PID namespace.
struct bpf_pidns_info {
  u32 pid;
  u32 tgid;
};

// Resolve the PID of task as visible in the configured target namespace.
// Using the target PID namespace level (L) determined at startup:
// Tasks visible in the target namespace have their PID at numbers[L] (see kernel pid_nr_ns).
static inline EBPF_INLINE bool get_pid_in_target_namespace(u64 task, u32 *result)
{
  u64 pid_address = 0;
  if (
    bpf_probe_read_kernel(
      &pid_address,
      sizeof(pid_address),
      (void *)(task + pid_namespace_layout.task_thread_pid_offset)) ||
    pid_address == 0) {
    return false;
  }

  u32 active_level = 0;
  if (bpf_probe_read_kernel(
        &active_level,
        sizeof(active_level),
        (void *)(pid_address + pid_namespace_layout.pid_level_offset))) {
    return false;
  }

  if (active_level < target_pid_ns_level || target_pid_ns_level > 32) {
    return false;
  }

  u64 upid_address = pid_address + pid_namespace_layout.pid_numbers_offset +
                     ((u64)target_pid_ns_level * pid_namespace_layout.upid_size);

  __attribute__((aligned(8))) u8 upid_buf[16];
  if (bpf_probe_read_kernel(upid_buf, sizeof(upid_buf), (void *)upid_address)) {
    return false;
  }

  if (
    pid_namespace_layout.upid_ns_offset + sizeof(u64) > sizeof(upid_buf) ||
    pid_namespace_layout.upid_nr_offset + sizeof(u32) > sizeof(upid_buf)) {
    return false;
  }

  u64 namespace_address = *(u64 *)(upid_buf + pid_namespace_layout.upid_ns_offset);
  if (namespace_address == 0) {
    return false;
  }

  u32 namespace_inode = 0;
  if (
    bpf_probe_read_kernel(
      &namespace_inode,
      sizeof(namespace_inode),
      (void *)(namespace_address + pid_namespace_layout.pid_namespace_inum_offset)) ||
    namespace_inode != (u32)target_pid_ns_inode) {
    return false;
  }

  u32 translated_pid = *(u32 *)(upid_buf + pid_namespace_layout.upid_nr_offset);
  if (translated_pid == 0) {
    return false;
  }

  *result = translated_pid;
  return true;
}

// get_pid_tgid_leader resolves the current task's PID and TGID, translating them into the
// configured target PID namespace if pid_ns_translation_mode is set. If thread_group is
// non-NULL, it receives the thread-group leader task pointer if resolved during descendant
// translation (otherwise 0). Returns false if the task could not be resolved (e.g. it is not
// part of the target namespace), in which case the caller should skip the current event.
static inline EBPF_INLINE bool get_pid_tgid_leader(u32 *pid, u32 *tid, u64 *thread_group)
{
  if (thread_group) {
    *thread_group = 0;
  }

  if (pid_ns_translation_mode != PID_NS_TRANSLATION_MODE_NONE) {
    struct bpf_pidns_info ns_info = {0};
    long ret                      = bpf_get_ns_current_pid_tgid(
      target_pid_ns_dev, target_pid_ns_inode, &ns_info, sizeof(ns_info));
    if (ret == 0) {
      // ns_info.tgid is the thread group ID (= process PID in userspace) in the namespace.
      // ns_info.pid is the thread PID in the namespace.
      // Match the convention of the non-namespace path where pid holds the TGID.
      *pid = ns_info.tgid;
      *tid = ns_info.pid;
      return true;
    }

    if (pid_ns_translation_mode != PID_NS_TRANSLATION_MODE_RECURSIVE) {
      return false;
    }

    u64 task         = bpf_get_current_task();
    u64 group_leader = 0;
    if (
      task == 0 ||
      bpf_probe_read_kernel(
        &group_leader, sizeof(group_leader), (void *)(task + task_group_leader_offset)) ||
      group_leader == 0) {
      return false;
    }

    // A helper miss can mean either a descendant namespace or an unrelated
    // namespace. Both translations validate the target namespace inode, so
    // untranslated host PIDs are never returned from this path.
    if (
      !get_pid_in_target_namespace(group_leader, pid) || !get_pid_in_target_namespace(task, tid)) {
      return false;
    }

    if (thread_group) {
      *thread_group = group_leader;
    }
    return true;
  }

  // bpf_get_current_pid_tgid returns (tgid << 32 | pid).
  u64 id = bpf_get_current_pid_tgid();
  *pid   = id >> 32;
  *tid   = id & 0xFFFFFFFF;
  return true;
}

// get_pid_tgid resolves the current task's PID and TGID.
static inline EBPF_INLINE bool get_pid_tgid(u32 *pid, u32 *tid)
{
  return get_pid_tgid_leader(pid, tid, NULL);
}

// Strips the PAC tag from a pointer.
//
// While all pointers can contain PAC tags, we only apply this function to code pointers, because
// that's where normalization is required to make the stack delta lookups work. Note that if that
// should ever change, we'd need a different mask for the data pointers, because it might diverge
// from the mask for code pointers.
static inline EBPF_INLINE u64 normalize_pac_ptr(u64 ptr)
{
#if defined(__aarch64__)
  // Mask off PAC bits. Since we're always applying this to usermode pointers that should have all
  // the high bits set to 0, we don't need to consider the case of having to fill up the resulting
  // hole with 1s (like we'd have to for kernel ptrs).
  return ptr & inverse_pac_mask;
#else
  return ptr;
#endif
}

// increment_metric increments the value of the given metricID by 1
static inline EBPF_INLINE void increment_metric(u32 metricID)
{
  u64 *count = bpf_map_lookup_elem(&metrics, &metricID);
  if (count) {
    ++*count;
  } else {
    DEBUG_PRINT("Failed to lookup metrics map for metricID %d", metricID);
  }
}

// process_is_too_new returns true when a trace should be skipped because a process is too new.
// ts must be a CLOCK_BOOTTIME timestamp (bpf_ktime_get_boot_ns), as it is compared against
// task_struct::start_boottime.
// If group_leader is non-zero, it reuses the pointer instead of reading it from current task.
static inline EBPF_INLINE bool process_is_too_new(u64 ts, u64 group_leader)
{
  if (!filter_min_process_age_ns) {
    return false;
  }

  if (group_leader == 0) {
    u64 task             = bpf_get_current_task();
    u64 group_leader_ptr = task + task_group_leader_offset;
    // task_struct::group_leader is a pointer to the thread-group leader task, whose PID
    // is the PID from userspace's perspective. Follow it so process age filtering uses
    // the initial thread's start_boottime instead of the current thread's start_boottime.
    if (bpf_probe_read_kernel(&group_leader, sizeof(group_leader), (void *)group_leader_ptr)) {
      DEBUG_PRINT("Failed to read group_leader");
      return false;
    }
  }

  u64 start_boottime_ptr = group_leader + task_start_boottime_offset;
  u64 start_boottime;
  if (bpf_probe_read_kernel(&start_boottime, sizeof(start_boottime), (void *)start_boottime_ptr)) {
    DEBUG_PRINT("Failed to read start_boottime");
    return false;
  }

  if (ts >= start_boottime && ts - start_boottime < filter_min_process_age_ns) {
    increment_metric(metricID_SamplesSkippedProcessTooNew);
    return true;
  }

  return false;
}

// Send immediate notifications for event triggers to Go.
// Notifications for GENERIC_PID will be automatically inhibited until HA resets the type.
static inline EBPF_INLINE void event_send_trigger(struct pt_regs *ctx, u32 event_type)
{
  u32 inhibit_key    = event_type;
  bool inhibit_value = true;

  // This is a global notification mechanism that may trigger eBPF map
  // iteration+processing in Go (EVENT_TYPE_GENERIC_PID).
  // To avoid redundant notifications while userspace processing for them is already taking
  // place, we allow latch-like inhibition, where eBPF sets it and Go has to manually reset
  // it, before new notifications are triggered.
  //
  // Check the latch with a lock-free lookup first to avoid taking the hash bucket lock
  // on every call. The lock is only taken on the first insert after Go resets the latch.
  // There is a TOCTOU race window here which shouldn't affect correctness for PID events:
  // Userspace will periodically drain the PID events map regardless of notification.
  if (bpf_map_lookup_elem(&inhibit_events, &inhibit_key)) {
    DEBUG_PRINT("Event type %d inhibited", event_type);
    return;
  }
  if (bpf_map_update_elem(&inhibit_events, &inhibit_key, &inhibit_value, BPF_NOEXIST) < 0) {
    return;
  }

  switch (event_type) {
  case EVENT_TYPE_GENERIC_PID: increment_metric(metricID_NumGenericPID); break;
  default:
    // no action
    break;
  }

  Event event = {.event_type = event_type};
  int ret = bpf_perf_event_output(ctx, &report_events, BPF_F_CURRENT_CPU, &event, sizeof(event));
  if (ret < 0) {
    DEBUG_PRINT("event_send_trigger failed to send event %d: error %d", event_type, ret);
  }
}

// Forward declaration
struct bpf_perf_event_data;

// pid_information looks up the per-PID marker in pid_page_to_mapping_info.
static inline EBPF_INLINE PIDPageMappingInfo *pid_information(u32 pid)
{
  PIDPage key   = {};
  key.prefixLen = BIT_WIDTH_PID + BIT_WIDTH_PAGE;
  key.pid       = __constant_cpu_to_be32(pid);
  key.page      = 0;

  return bpf_map_lookup_elem(&pid_page_to_mapping_info, &key);
}

// pid_information_exists checks if the given pid exists in pid_page_to_mapping_info or not.
static inline EBPF_INLINE bool pid_information_exists(u32 pid)
{
  return pid_information(pid) != NULL;
}

static inline EBPF_INLINE bool pid_uses_anonymous_mappings(PIDPageMappingInfo *info)
{
  return (info->file_id & PID_PAGE_MAPPING_INFO_FLAG_USES_ANONYMOUS_MAPPINGS) != 0;
}

// Reset the ratelimit cache
#define RATELIMIT_ACTION_RESET    0
// Use default timer
#define RATELIMIT_ACTION_DEFAULT  1
// Set PID to fast timer mode
#define RATELIMIT_ACTION_FAST     2
// Deliver once per activity burst. Once a priority event has been delivered, further
// events, including subsequent priority events, fall back to the normal window until
// the PID goes quiet again, so a process cannot defeat rate limiting by spamming
// priority events.
#define RATELIMIT_ACTION_PRIORITY 3

// pid_event_ratelimit determines if the PID event should be inhibited or not
// based on rate limiting rules.
static inline EBPF_INLINE bool pid_event_ratelimit(u32 pid, int ratelimit_action)
{
  if (ratelimit_action == RATELIMIT_ACTION_RESET) {
    return false;
  }

  const u8 default_max_attempts = 8; // 25 seconds
  const u8 fast_max_attempts    = 4; // 1.6 seconds
  const u8 fast_timer_flag      = 0x10;
  const u8 priority_sent_flag   = 0x20;
  u64 *token_ptr                = bpf_map_lookup_elem(&reported_pids, &pid);
  u64 ts                        = bpf_ktime_get_boot_ns();
  u8 attempt                    = 0;
  u8 fast_timer                 = (ratelimit_action == RATELIMIT_ACTION_FAST) ? fast_timer_flag : 0;
  u8 priority_sent              = 0;

  if (token_ptr) {
    u64 token   = *token_ptr;
    u64 diff_ts = ts - (token & ~0x3fULL);
    attempt     = token & 0xf;
    fast_timer |= token & fast_timer_flag;
    priority_sent       = token & priority_sent_flag;
    // Calculate the limit window size. 100ms << attempt.
    u64 limit_window_ts = (100 * 1000000ULL) << attempt;

    // A priority event is delivered on the leading edge of an activity burst: it
    // bypasses the minimum-interval inhibition below. Only the first priority event of
    // a burst is treated this way.
    bool priority_event = (ratelimit_action == RATELIMIT_ACTION_PRIORITY) && !priority_sent;

    if (diff_ts < limit_window_ts) {
      // Minimum event interval.
      if (!priority_event) {
        DEBUG_PRINT("PID %d event limited: too fast", pid);
        return true;
      }
    } else if (diff_ts < limit_window_ts + (5000 * 1000000ULL)) {
      // PID event within 5 seconds, increase limit window size if possible
      if (attempt < (fast_timer ? fast_max_attempts : default_max_attempts)) {
        attempt++;
      }
    } else {
      // Silence for at least 5 seconds. Reset back to zero and re-arm the priority
      // slot so the next activity burst gets a fresh delivery.
      attempt       = 0;
      priority_sent = 0;
    }
  }

  // A delivered priority event marks the burst so the next one is throttled.
  if (ratelimit_action == RATELIMIT_ACTION_PRIORITY) {
    priority_sent = priority_sent_flag;
  }

  // Create new token:
  // 58 bits - the high bits of timestamp of last event
  //  1 bit  - set if a priority event has been delivered this activity burst
  //  1 bit  - set if the PID should be in fast timer mode
  //  4 bits - number of bursts left at event time
  DEBUG_PRINT("PID %d event send, attempt=%d", pid, attempt);
  u64 token = (ts & ~0x3fULL) | priority_sent | fast_timer | attempt;

  // Update the map entry. Technically this is not SMP safe, but doing
  // an atomic update would require EBPF atomics. At worst we send an
  // extra sync event and the likelihood for this race is very low, so
  // we can live with this.
  int err = bpf_map_update_elem(&reported_pids, &pid, &token, BPF_ANY);
  if (err != 0) {
    // Should never happen
    DEBUG_PRINT("Failed to report PID %d: %d", pid, err);
    increment_metric(metricID_ReportedPIDsErr);
    return true;
  }

  return false;
}

// report_pid informs userspace about a PID that needs to be processed.
// See pid_event_ratelimit for ratelimit_action functional specifics.
// Returns true if userspace was notified, false if the event was dropped or (for
// RATELIMIT_ACTION_PRIORITY) deferred.
static inline EBPF_INLINE bool report_pid(void *ctx, u64 pid_tgid, int ratelimit_action)
{
  u32 pid = pid_tgid >> 32;

  bool inhibited = pid_event_ratelimit(pid, ratelimit_action);

  // Rate-limited priority events are deferred rather than dropped: still recorded in
  // pid_events (coalescing) but not signalled, so the next periodic drain picks them up.
  // No trigger means a process cannot drive resyncs by spamming priority events.
  if (inhibited && ratelimit_action != RATELIMIT_ACTION_PRIORITY) {
    return false;
  }

  bool value = true;
  int errNo  = bpf_map_update_elem(&pid_events, &pid_tgid, &value, BPF_ANY);
  if (errNo != 0) {
    __attribute__((unused)) u32 tid = pid_tgid & 0xFFFFFFFF;
    DEBUG_PRINT("Failed to update pid_events with PID %d TID: %d: %d", pid, tid, errNo);
    increment_metric(metricID_PIDEventsErr);
    return false;
  }
  if (ratelimit_action == RATELIMIT_ACTION_RESET) {
    bpf_map_delete_elem(&reported_pids, &pid);
  }

  if (inhibited) {
    // Deferred priority event: recorded but not signalled.
    increment_metric(metricID_NumPriorityEventDeferred);
    return false;
  }

  // Notify userspace that there is a PID waiting to be processed.
  // At this point, the PID was successfully written to maps/pid_events,
  // therefore there is no need to track success/failure of event_send_trigger
  // and we can simply return success.
  event_send_trigger(ctx, EVENT_TYPE_GENERIC_PID);
  return true;
}

// report_uncovered_file notifies userspace directly via report_events when a sampled PC
// hits STACK_DELTA_UNCOVERED for exe_id (host.FileID).
// The per-file latch lives in bit 31 of StackDeltaMeta.numPages inside the executable's
// exe_id_to_stack_deltas inner map (zero extra BPF maps). The bit is set only after
// bpf_perf_event_output succeeds; if the perf buffer is full, it stays unset so a later
// sample can retry. Concurrent first hits across CPUs write the same bit into an otherwise
// immutable field, and Go-side ReportUncoveredFile deduplicates under its mutex.
static inline EBPF_INLINE bool report_uncovered_file(struct pt_regs *ctx, u64 exe_id)
{
#ifndef TESTING_COREDUMP
  void *inner_map = bpf_map_lookup_elem(&exe_id_to_stack_deltas, &exe_id);
  if (!inner_map) {
    return false;
  }

  u32 metaIdx          = 0;
  StackDeltaMeta *meta = bpf_map_lookup_elem(inner_map, &metaIdx);
  if (!meta) {
    return false;
  }

  if (meta->numPages & STACK_DELTA_META_UNCOVERED_REPORTED) {
    return false;
  }

  UncoveredFileEvent event = {
    .header = {.event_type = EVENT_TYPE_UNCOVERED_FILE},
    .pad    = 0,
    .exeID  = exe_id,
  };
  int ret = bpf_perf_event_output(ctx, &report_events, BPF_F_CURRENT_CPU, &event, sizeof(event));
  if (ret < 0) {
    DEBUG_PRINT("report_uncovered_file failed to send event for %lx: %d", exe_id, ret);
    return false;
  }

  meta->numPages |= STACK_DELTA_META_UNCOVERED_REPORTED;
  return true;
#else
  (void)ctx;
  (void)exe_id;
  return false;
#endif
}

// Return the per-cpu record for the running chain. As each per-cpu
// array only has 1 entry, we hard-code 0 as the key. The return value can
// never be NULL; checks only exist to pass the verifier.
//
// Only to be used in "multi" programs, assigned to an auto-cleanup variable:
//   PerCPURecord *record __free(record) = record_get();
static inline EBPF_INLINE PerCPURecord *record_get(void)
{
  int key0 = 0;
  return bpf_map_lookup_elem(&per_cpu_records, &key0);
}

// Release the claim taken by record_acquire(); atomic decrement, no-op in
// the coredump build.
static inline EBPF_INLINE void record_release(PerCPURecord *record)
{
#ifndef TESTING_COREDUMP
  // Decrement via atomic add: BPF xadd has no sub on kernels < 5.12.
  __sync_fetch_and_add(&record->inUse, (u32)-1);
#endif
}

static inline EBPF_INLINE void __free_record(PerCPURecord **owner)
{
  if (*owner) {
    record_release(*owner);
  }
}

// Claim the record for a new unwind and reset it to pristine state. Returns
// NULL when another in-flight unwind already owns it: the caller drops the
// event (counted by the NestedEventDrop metric).
static inline EBPF_INLINE PerCPURecord *record_acquire()
{
  PerCPURecord *record = record_get();
  if (!record)
    return record;

#ifndef TESTING_COREDUMP
  // Use BPF xadd without result check. Better primitives require 5.12+ kernel.
  __sync_fetch_and_add(&record->inUse, 1);
  if (record->inUse != 1) {
    __sync_fetch_and_add(&record->inUse, (u32)-1);
    increment_metric(metricID_NestedEventDrop);
    return NULL;
  }
#endif
  record->state = (UnwindState){
    .error_metric = -1,
    .unwind_error = ERR_OK,
  };
  record->perlUnwindState.stackinfo         = 0;
  record->perlUnwindState.cop               = 0;
  record->pythonUnwindState.py_frame        = 0;
  record->phpUnwindState.zend_execute_data  = 0;
  record->rubyUnwindState.stack_ptr         = 0;
  record->rubyUnwindState.last_stack_frame  = 0;
  record->rubyUnwindState.cfunc_saved_frame = 0;
  record->rubyUnwindState.jit_detected      = false;
  record->unwindersDone                     = 0;
  record->tailCalls                         = 0;
  record->ratelimitAction                   = RATELIMIT_ACTION_DEFAULT;
  record->usesAnonymousMappings             = false;
  record->goOffsets                         = (GoRuntimeOffsets){};

  Trace *trace             = &record->trace;
  trace->context_value_end = 0;
  trace->kernel_frame_end  = 0;
  trace->frame_data_end    = 0;
  trace->golang_label_end  = 0;
  trace->thread_label_end  = 0;
  trace->variable_data_end = 0;
  trace->num_frames        = 0;
  trace->pid               = 0;
  trace->tid               = 0;

  trace->trace_id.as_int.hi = 0;
  trace->trace_id.as_int.lo = 0;
  trace->span_id.as_int     = 0;

  return record;
}

// unwinder_is_done checks if a given unwinder program is done for the trace
// extraction round.
static inline EBPF_INLINE bool unwinder_is_done(const PerCPURecord *record, int unwinder)
{
  return (record->unwindersDone & (1U << unwinder)) != 0;
}

// unwinder_mark_done will mask out a given unwinder program so that it will
// not be called again for the same trace. Used when interpreter unwinder has
// extracted all interpreter frames it can extract.
static inline EBPF_INLINE void unwinder_mark_done(PerCPURecord *record, int unwinder)
{
  record->unwindersDone |= 1U << unwinder;
}

// unwinder_mark_nonleaf_frame marks the current frame as a non-leaf
// frame from the perspective of the user-mode stack.
// That is, frames that are making a syscall (thus the leaf for the user-mode
// stack, though not the leaf for the entire logical stack) *are*
// considered leaf frames in this sense.
//
// On both x86 and aarch64, this means we need to subtract 1 from
// the address during later processing.
//
// Additionally, on aarch64, this means that we will not trust the current value of
// `lr` to be the return address for this frame.
static inline EBPF_INLINE void unwinder_mark_nonleaf_frame(UnwindState *state)
{
  state->return_address = true;
#if defined(__aarch64__)
  state->lr_invalid = true;
#endif
}

// unwinder_analyze_frame_pointer is intended to be called once at the beginning
// of an unwinder program that wants to use frame pointer unwinding. It prepares
// the state. This can be improved in the future to analyze and recover from
// an epilogue/prologue.
static inline EBPF_INLINE void unwinder_analyze_frame_pointer(UnwindState *state)
{
  if (state->sp) {
    state->fp_bound = state->sp;
  }
}

// unwinder_check_frame_size checks that the current frame size does not exceed
// 'sz' maximum size, and that it is linear. Do not use with split stacks.
static inline EBPF_INLINE bool unwinder_check_frame_size(UnwindState *state, size_t sz)
{
  u64 fp = state->fp, fp_bound = state->fp_bound;
  if (fp < fp_bound || fp >= fp_bound + sz) {
    DEBUG_PRINT("frame size too large: %lx / %lx", fp, fp_bound);
    return false;
  }
  return true;
}

// unwinder_unwind_frame_pointer_regs unwinds using the already read Frame FP/PC.
static inline EBPF_INLINE bool unwinder_unwind_frame_pointer_regs(UnwindState *state, u64 *regs)
{
  u64 fp = state->fp;

#if defined(__x86_64__)
  // On x86-64 the epilogue and prologue guarantee that sp correlates to
  // the frame pointer. Only return address, and previous FP are pushed
  // to the stack when the frame pointer is set from the stack pointer.
  state->sp = fp + 2 * sizeof(u64);
#else
  // Make no assumption about SP relation to FP. This is true on aarch64.
  // SP can still restore by the unwinder when frame pointer based unwinder
  // is done: V8 restores it for Entry Frame, and the Dotnet runtime native
  // code calling JIT code have .eh_frame rules of the format CFA=FP+n
  // (restoring SP from FP).
  state->sp = 0;
#endif
  // At least RA and FP must be in the Frame.
  state->fp_bound = fp + 2 * sizeof(u64);
  state->fp       = regs[0];
  state->pc       = normalize_pac_ptr(regs[1]);
  unwinder_mark_nonleaf_frame(state);
  return true;
}

// unwinder_unwind_frame_pointer unwinds using the Frame Pointer.
static inline EBPF_INLINE bool unwinder_unwind_frame_pointer(UnwindState *state)
{
  u64 regs[2];

  if (bpf_probe_read_user(regs, sizeof(regs), (void *)state->fp)) {
    return false;
  }
  return unwinder_unwind_frame_pointer_regs(state, regs);
}

// reserve_variable_data reserves 'alloc_sz' bytes of variable_data from a trace.
// The 'reserve_sz' is the number of additional bytes to reserve for potential
// other portions.
static inline EBPF_INLINE void *reserve_variable_data(Trace *trace, u16 alloc_sz, u16 reserve_sz)
{
  // Force a reload, or in loops clang keeps it in a register and the verifier loses the bound.
  u16 index = *(volatile u16 *)&trace->variable_data_end;
  // Older verifiers need a constant bound before comparing against a variable
  // allocation size.
  if (index > sizeof(trace->variable_data)) {
    return NULL;
  }
  if (index > sizeof(trace->variable_data) - alloc_sz - reserve_sz) {
    return NULL;
  }
  return &trace->variable_data[index];
}

// commit_variable_data advances the write pointer for variable data. The total
// sum commit_variable_data 'commit_sz' should not exceed the matching 'alloc_sz'
// in the preceding reserve_variable_data call.
static inline EBPF_INLINE void commit_variable_data(Trace *trace, u16 commit_sz)
{
  trace->variable_data_end += commit_sz;
}

// end_variable_data finalizes a variable data section, and returns the end pointer.
// 'item_sz' is the unit data size used for commit_variable_data, to optimize
// away the alignment code when possible.
static inline EBPF_INLINE u16 end_variable_data(Trace *trace, u16 item_sz)
{
  u16 end = trace->variable_data_end;
  if (item_sz & 7U) {
    trace->variable_data_end = (end + 7U) & ~7U;
  }
  return end;
}

// push_context_values appends 'n' origin-specific context values to the trace
// and returns them for the caller to fill in, like push_frame. Context values
// must be pushed before unwind_trace; userspace rejects traces where they
// follow kernel frames. Returns NULL if the values do not fit.
static inline EBPF_INLINE u64 *push_context_values(Trace *trace, u8 n)
{
  const u16 values_sz = sizeof(u64[n]);

  u64 *pos = reserve_variable_data(trace, values_sz, MAX_FRAME_TRAILER_DATA_SZ);
  if (!pos) {
    return NULL;
  }
  commit_variable_data(trace, values_sz);
  trace->context_value_end = end_variable_data(trace, sizeof(u64));
  return pos;
}

static inline EBPF_INLINE u64 frame_header(u8 frame_type, u8 flags, u8 length, u64 data)
{
  // frame header format (fixed size):
  //  #bits   usage
  //      4   frame type
  //      4   frame flags
  //      4   number of 64-bit 'variable' fields
  //     52   type specific data
  return ((u64)frame_type << 60) | ((u64)flags << 56) | ((u64)length << 52) |
         (data & ((1ULL << 52) - 1));
}

// Push a data frame with variable length payload. This function allocates space from
// the 'trace' for one frame and populates a common header for it. Frame type and flags
// are used to determine the symbolization plugin and how to cache and interpret it.
// The header has a 52 bit 'data' field for use of the interpreter, along with variable
// number of 64-bit 'variable' fields.
// On success, a pointer to the first 'variable' field is returned.
// On failure, NULL is returned. The 'UnwindState' is updated for too long stack error.
static inline EBPF_INLINE u64 *push_frame(
  UnwindState *state, Trace *trace, u8 frame_type, u8 frame_flags, u64 frame_data, u8 frame_varlen)
{
  const u16 error_sz = sizeof(u64);
  const u16 frame_sz = sizeof(u64[1 + frame_varlen]);

  u64 *pos = reserve_variable_data(trace, frame_sz, error_sz + MAX_FRAME_TRAILER_DATA_SZ);
  if (!pos) {
    state->error_metric = metricID_UnwindErrStackLengthExceeded;
    return NULL;
  }
  trace->num_frames++;
  commit_variable_data(trace, frame_sz);
  pos[0] = frame_header(frame_type, frame_flags, 1 + frame_varlen, frame_data);
  return &pos[1];
}

// Record a native frame
static inline EBPF_INLINE ErrorCode
push_native(UnwindState *state, Trace *trace, u64 file, u64 line, bool return_address)
{
  const u8 ra_flag = return_address ? FRAME_FLAG_RETURN_ADDRESS : 0;

  u64 *data = push_frame(state, trace, FRAME_MARKER_NATIVE, ra_flag, line, 1);
  if (!data) {
    return ERR_STACK_LENGTH_EXCEEDED;
  }
  data[0] = file;
  return ERR_OK;
}

// Push an interpreter specific error frame.
static inline EBPF_INLINE ErrorCode
push_error(UnwindState *state, Trace *trace, u8 frame_type, ErrorCode error)
{
  u64 *data = push_frame(state, trace, frame_type, FRAME_FLAG_ERROR, error, 0);
  if (data) {
    return ERR_OK;
  }
  return ERR_STACK_LENGTH_EXCEEDED;
}

// Push a critical error frame.
static inline EBPF_INLINE void push_abort(Trace *trace, ErrorCode error)
{
  u64 *pos = reserve_variable_data(trace, sizeof(u64), MAX_FRAME_TRAILER_DATA_SZ);
  if (pos) {
    pos[0] = frame_header(FRAME_MARKER_UNKNOWN, FRAME_FLAG_ERROR, 1, error);
    commit_variable_data(trace, sizeof(u64));
    trace->num_frames++;
  }
}

// push_kernel_frames captures the kernel stack via bpf_get_stack() and stores
// the raw addresses in the variable data, after any context values. Must be
// called before any userspace frames are pushed.
static inline EBPF_INLINE void push_kernel_frames(void *ctx, Trace *trace)
{
  const u32 max_bytes = sizeof(u64[PERF_MAX_STACK_DEPTH]);
  _Static_assert(MAX_FRAME_DATA_SZ > max_bytes, "frame data too small");

  void *data = reserve_variable_data(trace, max_bytes, MAX_FRAME_TRAILER_DATA_SZ);
  if (!data) {
    return;
  }
  long bytes = bpf_get_stack(ctx, data, max_bytes, 0);
  if (bytes > 0) {
    commit_variable_data(trace, bytes);
    // bpf_get_stack returns a multiple of sizeof(u64).
    trace->kernel_frame_end = end_variable_data(trace, sizeof(u64));
  }
}

// Send the trace to userspace via the `trace_events` ringbuffer.
static inline EBPF_INLINE void record_send(PerCPURecord *record)
{
  Trace *trace  = &record->trace;
  u64 send_size = __builtin_offsetof(struct Trace, variable_data) + trace->variable_data_end;

  // Explicitly clamp the send size to satisfy verifier.
  send_size = MIN(send_size, sizeof(Trace));

  trace->cpu_id = bpf_get_smp_processor_id();

  // We specify BPF_RB_NO_WAKEUP here as userspace is polling on a timer (instead
  // of blocking on epoll). If epoll blocking is implemented we should remove
  // BPF_RB_NO_WAKEUP to switch to 'adaptive' notifications. Unlike perf events,
  // there's no "lost events" counter that userspace can access. We can however
  // capture an error here and increment the associated metric.
  if (bpf_ringbuf_output(&trace_events, trace, send_size, BPF_RB_NO_WAKEUP) < 0) {
    increment_metric(metricID_BPFRingbufOutputErr);
  }
}

// is_kernel_address checks if the given address looks like virtual address to kernel memory.
static inline EBPF_INLINE bool is_kernel_address(u64 addr)
{
  return addr & 0xFF00000000000000UL;
}

// Reads a bias_and_unwind_program value from PIDPageMappingInfo
static inline EBPF_INLINE void
decode_bias_and_unwind_program(u64 bias_and_unwind_program, u64 *bias, int *unwind_program)
{
  *bias           = bias_and_unwind_program & 0x00FFFFFFFFFFFFFF;
  *unwind_program = bias_and_unwind_program >> 56;
}

typedef struct VMAInfo {
  // found is set when bpf_find_vma invokes find_vma_callback for the PC.
  // It does not imply that executable/anonymous shape fields were readable.
  bool found;
  // executable and anonymous are best-effort VMA shape values. They keep
  // neutral defaults if offsets are unavailable or probe reads fail.
  bool executable;
  bool anonymous;
} VMAInfo;

static inline EBPF_INLINE bool vma_shape_available()
{
  return vma_vm_file_offset != 0 && vma_vm_flags_offset != 0;
}

// Keep this symbol name stable: disableVMAHelperCalls matches the find_vma_callback prefix
// when removing callback references and subprogram bodies on kernels without VMA lookup support.
static long
find_vma_callback(UNUSED struct task_struct *task, struct vm_area_struct *vma, void *callback_ctx)
{
  VMAInfo *info = callback_ctx;
  // The callback only runs when the kernel found a VMA containing the PC.
  info->found   = true;

  // Keep defaults neutral if the shape reads below are unavailable or fail.
  info->executable = true;
  info->anonymous  = false;

  if (!vma_shape_available()) {
    return 0;
  }

  u64 vm_file  = 0;
  u64 vm_flags = 0;

  if (bpf_probe_read_kernel(&vm_file, sizeof(vm_file), (void *)((u64)vma + vma_vm_file_offset))) {
    return 0;
  }
  if (bpf_probe_read_kernel(
        &vm_flags, sizeof(vm_flags), (void *)((u64)vma + vma_vm_flags_offset))) {
    return 0;
  }

  info->anonymous  = (vm_file == 0);
  info->executable = ((vm_flags & VM_EXEC) != 0);
  return 0;
}

// resolve_unwind_mapping decodes the current PC's mapping and prepares unwinding information.
// The state text_section_id and text_section_offset are updated accordingly. The unwinding program
// index that should be used is written to the given `unwinder` pointer.
static inline EBPF_INLINE ErrorCode resolve_unwind_mapping(PerCPURecord *record, int *unwinder)
{
  UnwindState *state = &record->state;
  u32 pid            = record->trace.pid;
  u64 pc             = state->pc;

  if (is_kernel_address(pc)) {
    // This should not happen as we should only be unwinding usermode stacks.
    // Seeing PC point to a kernel address indicates a bad unwind.
    DEBUG_PRINT("PC value %lx is a kernel address", pc);
    state->error_metric = metricID_UnwindNativeErrKernelAddress;
    return ERR_NATIVE_UNEXPECTED_KERNEL_ADDRESS;
  }

  if (pc < 0x1000) {
    // The kernel will always return a start address for user space memory mappings that is
    // above the value defined in /proc/sys/vm/mmap_min_addr.
    // As such small PC values happens regularly (e.g. by handling or extracting the
    // PC value incorrectly) we track them but don't proceed with unwinding.
    DEBUG_PRINT("small pc value %lx, ignoring", pc);
    state->error_metric = metricID_UnwindNativeSmallPC;
    return ERR_NATIVE_SMALL_PC;
  }

  PIDPage key   = {};
  key.prefixLen = BIT_WIDTH_PID + BIT_WIDTH_PAGE;
  key.pid       = __constant_cpu_to_be32(pid);
  key.page      = __constant_cpu_to_be64(pc);

  // Check if we have the data for this virtual address
  PIDPageMappingInfo *val = bpf_map_lookup_elem(&pid_page_to_mapping_info, &key);
  if (!val) {
    DEBUG_PRINT("Failure to look up interval memory mapping for PC 0x%lx", pc);
    state->error_metric = metricID_UnwindNativeErrWrongTextSection;
    return ERR_NATIVE_NO_PID_PAGE_MAPPING;
  }

  decode_bias_and_unwind_program(val->bias_and_unwind_program, &state->text_section_bias, unwinder);
  state->text_section_id     = val->file_id;
  state->text_section_offset = pc - state->text_section_bias;
  DEBUG_PRINT(
    "Text section id for PC %lx is %lx (unwinder %d)", pc, state->text_section_id, *unwinder);
  DEBUG_PRINT(
    "Text section bias is %lx, and offset is %lx",
    state->text_section_bias,
    state->text_section_offset);

  return ERR_OK;
}

static inline EBPF_INLINE void
refine_missing_mapping_error(UnwindState *state, bool interpreter_uses_anonymous_mappings)
{
  if (state->error_metric != metricID_UnwindNativeErrWrongTextSection) {
    return;
  }

  if (!vma_lookup_enabled) {
    return;
  }

  bool update_unwind_error = state->unwind_error == ERR_NATIVE_NO_PID_PAGE_MAPPING;
  VMAInfo vma              = {};
  struct task_struct *task = bpf_get_current_task_btf();
  long ret                 = bpf_find_vma(task, state->pc, find_vma_callback, &vma, 0);
  if (ret == -ENOENT) {
    state->error_metric = metricID_UnwindNativeErrNoVMA;
    if (update_unwind_error) {
      state->unwind_error = ERR_NATIVE_NO_VMA;
    }
    return;
  }
  if (ret != 0 || !vma.found) {
    // bpf_find_vma returned an error before lookup (e.g. EBUSY), or the callback did not run. Do
    // not refine to ERR_NATIVE_NO_VMA so unwind_stop still requests a PID sync.
    DEBUG_PRINT(
      "bpf_find_vma did not reach the callback for PC 0x%lx: %ld", (unsigned long)state->pc, ret);
    return;
  }

  if (!vma_shape_available()) {
    return;
  }

  if (!vma.executable) {
    state->error_metric = metricID_UnwindNativeErrNonExecutableVMA;
    if (update_unwind_error) {
      state->unwind_error = ERR_NATIVE_NON_EXECUTABLE_VMA;
    }
    return;
  }
  if (vma.anonymous && !interpreter_uses_anonymous_mappings) {
    state->error_metric = metricID_UnwindNativeErrUnsupportedAnonymousMapping;
    if (update_unwind_error) {
      state->unwind_error = ERR_NATIVE_UNSUPPORTED_MAPPING;
    }
  }
}

// matches_interpreter_range checks if the given text section offset falls within
// the valid address ranges of a known interpreter. An OffsetRange can contain up to
// two disjoint ranges (lower_offset1-upper_offset1 and lower_offset2-upper_offset2)
// to accommodate interpreters that may have code sections split across non-contiguous
// memory regions. Returns true if the offset matches either range.
static inline EBPF_INLINE bool matches_interpreter_range(u64 section_offset, OffsetRange *range)
{
  return ((section_offset >= range->lower_offset1) && (section_offset <= range->upper_offset1)) ||
         ((section_offset >= range->lower_offset2) && (section_offset <= range->upper_offset2));
}

// get_next_interpreter tries to get the next interpreter unwinder from the section id.
// If the section id happens to be within the range of a known interpreter it will
// return the interpreter unwinder otherwise the native unwinder.
static inline EBPF_INLINE int get_next_interpreter(PerCPURecord *record)
{
  UnwindState *state = &record->state;
  u64 section_id     = state->text_section_id;
  u64 section_offset = state->text_section_offset;
  // Check if the section id happens to be in the interpreter map.
  OffsetRange *range = bpf_map_lookup_elem(&interpreter_offsets, &section_id);
  if (range != 0) {
    if (matches_interpreter_range(section_offset, range)) {
      DEBUG_PRINT("interpreter_offsets match %d", range->program_index);
      if (!unwinder_is_done(record, range->program_index)) {
        increment_metric(metricID_UnwindCallInterpreter);
        return range->program_index;
      }
      DEBUG_PRINT("interpreter unwinder done");
    }
  }
  return PROG_UNWIND_NATIVE;
}

// get_next_unwinder_after_native_frame determines the next unwinder program to run
// after a native stack frame has been unwound.
static inline EBPF_INLINE ErrorCode
get_next_unwinder_after_native_frame(PerCPURecord *record, int *unwinder)
{
  UnwindState *state = &record->state;
  *unwinder          = PROG_UNWIND_STOP;

  if (state->pc == 0) {
    DEBUG_PRINT("Stopping unwind due to unwind failure (PC == 0)");
    state->error_metric = metricID_UnwindErrZeroPC;
    return ERR_NATIVE_ZERO_PC;
  }

  DEBUG_PRINT("==== Resolve next frame unwinder: frame %d ====", record->trace.num_frames);
  ErrorCode error = resolve_unwind_mapping(record, unwinder);
  if (error) {
    return error;
  }

  if (*unwinder == PROG_UNWIND_NATIVE) {
    *unwinder = get_next_interpreter(record);
  }

  return ERR_OK;
}

// get_next_unwinder_after_interpreter determines the next unwinder program to run
// after an interpreter (non-native) frame sequence has been unwound.
static inline EBPF_INLINE int get_next_unwinder_after_interpreter()
{
  // Since interpreter-only frame decoding is no longer supported, this
  // currently equals to just resuming native unwinding.
  return PROG_UNWIND_NATIVE;
}

// Tail call to the next unwinder program on behalf of the record owner,
// handling the tail call budget accounting.
static inline EBPF_INLINE int record_tail_call(PerCPURecord *record, void *ctx, int next)
{
  if (record->tailCalls >= 29) {
    // The maximum tail call count we need to support on older kernels is 32. At this point
    // there is a chance that continuing unwinding the stack would further increase the number of
    // tail calls. As a result we might lose the unwound stack as no further tail calls are left
    // to report it to user space. To make sure we do not run into this issue we stop unwinding the
    // stack at this point and report it to userspace.
    next                       = PROG_UNWIND_STOP;
    record->state.unwind_error = ERR_MAX_TAIL_CALLS;
    increment_metric(metricID_MaxTailCalls);
  }
  record->tailCalls += 1;

#ifdef TESTING_COREDUMP
  return call_unwind_program(ctx, next);
#else
  bpf_tail_call(ctx, &perf_progs, next);
  return -1;
#endif
}

#ifndef __USER32_CS
  // defined in arch/x86/include/asm/segment.h
  #define GDT_ENTRY_DEFAULT_USER32_CS 4
  #define GDT_ENTRY_DEFAULT_USER_DS   5
  #define __USER32_CS                 (GDT_ENTRY_DEFAULT_USER32_CS * 8 + 3)
  #define __USER_DS                   (GDT_ENTRY_DEFAULT_USER_DS * 8 + 3)
#endif

// Initialize state from pt_regs
static inline EBPF_INLINE ErrorCode
copy_state_regs(UnwindState *state, struct pt_regs *regs, bool interrupted_kernelmode)
{
#if defined(__x86_64__)
  // Check if the process is running in 32-bit mode on the x86_64 system.
  // This check follows the Linux kernel implementation of user_64bit_mode() in
  // arch/x86/include/asm/ptrace.h.
  if ((u16)regs->cs == __USER32_CS) {
    return ERR_NATIVE_X64_32BIT_COMPAT_MODE;
  }
  state->pc  = regs->ip;
  state->sp  = regs->sp;
  state->fp  = regs->bp;
  state->rax = regs->ax;
  state->rdi = regs->di;
  state->r8  = regs->r8;
  state->r9  = regs->r9;
  state->r11 = regs->r11;
  state->r13 = regs->r13;
  state->r15 = regs->r15;

  // Treat syscalls as return addresses, but not IRQ handling, page faults, etc..
  // https://github.com/torvalds/linux/blob/2ef5971ff3/arch/x86/include/asm/syscall.h#L31-L39
  // https://github.com/torvalds/linux/blob/2ef5971ff3/arch/x86/entry/entry_64.S#L847
  state->return_address = interrupted_kernelmode && regs->orig_ax != -1UL;
#elif defined(__aarch64__)
  // For backwards compatibility aarch64 can run 32-bit code.
  // Check if the process is running in this 32-bit compat mod.
  if (regs->pstate & PSR_MODE32_BIT) {
    return ERR_NATIVE_AARCH64_32BIT_COMPAT_MODE;
  }
  state->pc  = normalize_pac_ptr(regs->pc);
  state->sp  = regs->sp;
  state->fp  = regs->regs[29];
  state->lr  = normalize_pac_ptr(regs->regs[30]);
  state->r20 = regs->regs[20];
  state->r22 = regs->regs[22];
  state->r28 = regs->regs[28];

  // Treat syscalls as return addresses, but not IRQ handling, page faults, etc..
  // https://github.com/torvalds/linux/blob/2ef5971ff3/arch/arm64/include/asm/ptrace.h#L118
  // https://github.com/torvalds/linux/blob/2ef5971ff3/arch/arm64/include/asm/ptrace.h#L206-L209
  //
  // Note: We do not use `unwinder_mark_nonleaf_frame` here,
  // because the frame is a leaf frame from the perspective of the user stack,
  // regardless of whether we are in a syscall.
  state->return_address = interrupted_kernelmode && regs->syscallno != -1;
  state->lr_invalid     = false;
#endif

  return ERR_OK;
}

#ifndef TESTING_COREDUMP

// Read the task's entry stack pt_regs. This has identical functionality
// to bpf_task_pt_regs which is emulated to support older kernels.
// Once kernel requirement is increased to 5.15 this can be replaced with
// the bpf_task_pt_regs() helper.
static inline EBPF_INLINE u64 get_task_pt_regs(struct task_struct *task)
{
  u64 stack_base, stack_ptr = (u64)task + task_stack_offset;
  if (bpf_probe_read_kernel(&stack_base, sizeof(stack_base), (void *)stack_ptr)) {
    return 0;
  }
  return stack_base + stack_ptregs_offset;
}

// Determine whether the given pt_regs are from user-mode register context.
// This needs to detect also invalid pt_regs in case we its kernel thread stack
// without valid user mode pt_regs so is_kernel_address(pc) is not enough.
static inline EBPF_INLINE bool ptregs_is_usermode(struct pt_regs *regs)
{
  #if defined(__x86_64__)
  // On x86_64 the user mode SS should always be __USER_DS.
  if ((u16)regs->ss != __USER_DS) {
    return false;
  }
  return true;
  #elif defined(__aarch64__)
  // Check if the processor state is in the EL0t what linux uses for usermode.
  if ((regs->pstate & PSR_MODE_MASK) != PSR_MODE_EL0t) {
    return false;
  }
  return true;
  #else
    #error add support for new architecture
  #endif
}

// Extract the usermode pt_regs for current task. Use context given pt_regs
// if it is usermode regs, or resolve it via struct task_struct.
//
// State registers are not touched (record_acquire already reset it)
// if something fails. ERR_EMPTY_STACK indicates that the user-mode stack is
// is not available (e.g. kernel worker thread).
static inline EBPF_INLINE ErrorCode get_usermode_regs(struct pt_regs *ctx, UnwindState *state)
{
  ErrorCode error;

  if (!ptregs_is_usermode(ctx)) {
    // Use the current task's entry pt_regs
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    u64 ptregs_addr          = get_task_pt_regs(task);

    struct pt_regs regs;
    if (!ptregs_addr || bpf_probe_read_kernel(&regs, sizeof(regs), (void *)ptregs_addr)) {
      increment_metric(metricID_UnwindNativeErrReadKernelModeRegs);
      return ERR_NATIVE_READ_KERNELMODE_REGS;
    }

    if (!ptregs_is_usermode(&regs)) {
      // No usermode registers context found.
      return ERR_EMPTY_STACK;
    }
    error = copy_state_regs(state, &regs, true);
  } else {
    // User mode code interrupted, registers are available via the ebpf context.
    error = copy_state_regs(state, ctx, false);
  }
  return error;
}

#else // TESTING_COREDUMP

static inline EBPF_INLINE ErrorCode get_usermode_regs(struct pt_regs *ctx, UnwindState *state)
{
  // Coredumps provide always usermode pt_regs directly.
  return copy_state_regs(state, ctx, false);
}

#endif // TESTING_COREDUMP

// prepare_trace resets the per-CPU record and fills in the trace header. It
// returns NULL if the trace should be dropped. Callers must adopt the
// returned claim with __free(record) so it is released on every return path.
static inline EBPF_INLINE PerCPURecord *
prepare_trace(u16 origin, u32 pid, u32 tid, u64 group_leader, u64 trace_timestamp)
{
  // Only continue processing the trace with a valid origin.
  if (origin == 0) {
    return NULL;
  }

  if (process_is_too_new(trace_timestamp, group_leader)) {
    return NULL;
  }

  // The trace is reused on each call to this function so we have to reset the
  // variables used to maintain state.
  DEBUG_PRINT("Resetting CPU record");
  PerCPURecord *record = record_acquire();
  if (!record) {
    return NULL;
  }

  Trace *trace  = &record->trace;
  trace->origin = origin;
  trace->pid    = pid;
  trace->tid    = tid;
  trace->ktime  = trace_timestamp;
  if (bpf_get_current_comm(&(trace->comm), sizeof(trace->comm)) < 0) {
    increment_metric(metricID_ErrBPFCurrentComm);
  }
  return record;
}

// unwind_trace optionally captures kernel frames, then tail-calls into the
// unwinder for a record set up by prepare_trace.
static inline EBPF_INLINE int
unwind_trace(struct pt_regs *ctx, PerCPURecord *record, bool kernel_frames)
{
  Trace *trace = &record->trace;
  u32 pid      = trace->pid;

  if (kernel_frames) {
    // Capture kernel stack and push each frame into frame_data.
    push_kernel_frames(ctx, trace);
  }

  ErrorCode error = ERR_OK;
  int unwinder    = PROG_UNWIND_STOP;
  if (pid == 0) {
    goto exit;
  }

  // Preload this trace's go_procs entry into record->goOffsets.
  GoRuntimeOffsets *go_offsets = bpf_map_lookup_elem(&go_procs, &pid);
  if (go_offsets) {
    record->goOffsets = *go_offsets;
  }

  // Recursive unwind frames
  error = get_usermode_regs(ctx, &record->state);
  if (error) {
    if (error == ERR_EMPTY_STACK) {
      error = ERR_OK;
    }
    goto exit;
  }

  PIDPageMappingInfo *pidInfo = pid_information(pid);
  if (!pidInfo) {
    u64 pid_tgid = (u64)pid << 32 | trace->tid;
    if (report_pid(ctx, pid_tgid, RATELIMIT_ACTION_DEFAULT)) {
      increment_metric(metricID_NumProcNew);
    }
    return 0;
  }

  DEBUG_UNWIND_STATE(&record->state);

  record->usesAnonymousMappings = pid_uses_anonymous_mappings(pidInfo);

  error = get_next_unwinder_after_native_frame(record, &unwinder);

exit:
  record->state.unwind_error = error;
  return record_tail_call(record, ctx, unwinder);
}

// collect_trace captures a trace without context values, including kernel
// frames, and tail-calls into the unwinder.
static inline EBPF_INLINE int collect_trace(
  struct pt_regs *ctx, u16 origin, u32 pid, u32 tid, u64 group_leader, u64 trace_timestamp)
{
  PerCPURecord *record __free(record) =
    prepare_trace(origin, pid, tid, group_leader, trace_timestamp);
  if (!record) {
    return 0;
  }
  return unwind_trace(ctx, record, true);
}
