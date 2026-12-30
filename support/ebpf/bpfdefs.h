#pragma once
#include "kernel.h"

// with_debug_output is declared in native_stack_trace.ebpf.c
extern u32 with_debug_output;

// UNUSED is a macro that marks a parameter or variable as intentionally unused.
// It prevents compiler warnings about unused variables while keeping them in the code.
#define UNUSED __attribute__((unused))

// BTF-style map definition macros from tools/lib/bpf/bpf_helpers.h
#define __uint(name, val)  int(*name)[val]
#define __type(name, val)  typeof(val) *name
#define __array(name, val) typeof(val) *name[]

// Kernel style cleanup attribute definition
#define __free(name) __attribute__((cleanup(__free_##name)))

#if defined(TESTING_COREDUMP)

  // BPF_RODATA_VAR declares a global variable in the .rodata section,
  // ensuring it's not optimized away by the compiler or linker.
  //
  // Arguments:
  //   _type: The data type of the variable (e.g., u32, int, struct my_config).
  //   _name: The name of the global variable.
  //   _value: The initial value for the variable.
  #define BPF_RODATA_VAR(_type, _name, _value) _type _name = _value;

  // PROBE_OWNED marks a map owned by a probe.
  #define PROBE_OWNED

  // tools/coredump uses CGO to build the eBPF code. Provide here the glue to
  // dispatch the BPF API to helpers implemented in ebpfhelpers.go.
  #define SEC(NAME)
  #define EBPF_INLINE

  #define printt(fmt, ...)      bpf_log(fmt, ##__VA_ARGS__)
  #define DEBUG_PRINT(fmt, ...) bpf_log(fmt, ##__VA_ARGS__)

// BPF helpers. Mostly stubs to dispatch the call to Go code with the context ID.
int call_unwind_program(void *ctx, int index);
u64 bpf_ktime_get_ns(void);
u64 bpf_ktime_get_boot_ns(void);
int bpf_get_current_comm(void *, int);
long bpf_perf_event_output(void *, void *, u64, void *, u64);
long bpf_ringbuf_output(void *, void *, u64, u64);
static inline void *bpf_ringbuf_reserve(UNUSED void *ringbuf, UNUSED u64 size, UNUSED u64 flags)
{
  return NULL;
}
static inline void bpf_ringbuf_submit(UNUSED void *data, UNUSED u64 flags) {}
static inline void bpf_ringbuf_discard(UNUSED void *data, UNUSED u64 flags) {}
static inline struct task_struct *bpf_get_current_task_btf(void)
{
  return NULL;
}

static inline long bpf_find_vma(
  UNUSED struct task_struct *task,
  UNUSED u64 addr,
  UNUSED void *callback_fn,
  UNUSED void *callback_ctx,
  UNUSED u64 flags)
{
  return 0;
}

static inline long bpf_probe_read_user(void *buf, u32 sz, const void *ptr)
{
  long __bpf_probe_read_user(u64, void *, u32, const void *);
  return __bpf_probe_read_user(__cgo_ctx->id, buf, sz, ptr);
}

static inline long bpf_probe_read_user_with_test_fault(void *buf, u32 sz, const void *ptr)
{
  long __bpf_probe_read_user_with_test_fault(u64, void *, u32, const void *);
  return __bpf_probe_read_user_with_test_fault(__cgo_ctx->id, buf, sz, ptr);
}

static inline long bpf_probe_read_kernel(UNUSED void *buf, UNUSED u32 sz, UNUSED const void *ptr)
{
  return -1;
}

static inline u64 bpf_get_current_pid_tgid(void)
{
  return __cgo_ctx->id;
}

static inline long bpf_get_ns_current_pid_tgid(u64 dev, u64 ino, void *info, u32 size)
{
  return -1;
}

static inline u64 bpf_get_current_task(void)
{
  return 0;
}

static inline void *bpf_map_lookup_elem(void *map, const void *key)
{
  void *__bpf_map_lookup_elem(u64, void *, const void *);
  return __bpf_map_lookup_elem(__cgo_ctx->id, map, key);
}

static inline int bpf_map_update_elem(
  UNUSED void *map, UNUSED const void *key, UNUSED const void *val, UNUSED u64 flags)
{
  return -1;
}

static inline int bpf_map_delete_elem(UNUSED void *map, UNUSED const void *key)
{
  return -1;
}

static inline u32 bpf_get_smp_processor_id(void)
{
  return 0;
}

static inline long
bpf_get_stack(UNUSED void *ctx, UNUSED void *buf, UNUSED u32 size, UNUSED u64 flags)
{
  return -1;
}

#else // TESTING_COREDUMP

  // Native eBPF build

  // BPF_RODATA_VAR declares a global variable in the .rodata section,
  // ensuring it's not optimized away by the compiler or linker.
  //
  // Arguments:
  //   _type: The data type of the variable (e.g., u32, int, struct my_config).
  //   _name: The name of the global variable.
  //   _value: The initial value for the variable.
  #define BPF_RODATA_VAR(_type, _name, _value)                                                     \
    _type _name __attribute__((section(".rodata.var"), used)) = _value;

  // PROBE_OWNED marks a map that the probe using it creates, not the tracer.
  // This keeps probe-only maps out of the core map set and avoids their
  // memory cost when no probe uses them.
  #define PROBE_OWNED __attribute__((btf_decl_tag(PROBE_OWNED_TAG)))

// definitions of bpf helper functions we need, as found in
// https://elixir.bootlin.com/linux/v4.11/source/samples/bpf/bpf_helpers.h

static void *(*bpf_map_lookup_elem)(void *map, void *key) = (void *)BPF_FUNC_map_lookup_elem;
static int (*bpf_map_update_elem)(void *map, void *key, void *value, u64 flags) = (void *)
  BPF_FUNC_map_update_elem;
static int (*bpf_map_delete_elem)(void *map, void *key) = (void *)BPF_FUNC_map_delete_elem;
static u64 (*bpf_ktime_get_ns)(void)                    = (void *)BPF_FUNC_ktime_get_ns;
static u64 (*bpf_ktime_get_boot_ns)(void)               = (void *)BPF_FUNC_ktime_get_boot_ns;
static u64 (*bpf_get_current_pid_tgid)(void)            = (void *)BPF_FUNC_get_current_pid_tgid;
static long (*bpf_get_ns_current_pid_tgid)(u64 dev, u64 ino, void *info, u32 size) = (void *)
  BPF_FUNC_get_ns_current_pid_tgid;
static int (*bpf_get_current_comm)(void *buf, int buf_size)  = (void *)BPF_FUNC_get_current_comm;
static u64 (*bpf_get_current_task)(void)                     = (void *)BPF_FUNC_get_current_task;
static struct task_struct *(*bpf_get_current_task_btf)(void) = (void *)
  BPF_FUNC_get_current_task_btf;
static long (*bpf_find_vma)(
  struct task_struct *task, u64 addr, void *callback_fn, void *callback_ctx, u64 flags) = (void *)
  BPF_FUNC_find_vma;
static int (*bpf_perf_event_output)(void *ctx, void *map, u64 flags, void *data, u64 size) =
  (void *)BPF_FUNC_perf_event_output;
static long (*bpf_ringbuf_output)(void *ringbuf, void *data, u64 size, u64 flags) = (void *)
  BPF_FUNC_ringbuf_output;
static void *(*bpf_ringbuf_reserve)(void *ringbuf, u64 size, u64 flags) = (void *)
  BPF_FUNC_ringbuf_reserve;
static void (*bpf_ringbuf_submit)(void *data, u64 flags)  = (void *)BPF_FUNC_ringbuf_submit;
static void (*bpf_ringbuf_discard)(void *data, u64 flags) = (void *)BPF_FUNC_ringbuf_discard;
static u32 (*bpf_get_smp_processor_id)(void)              = (void *)BPF_FUNC_get_smp_processor_id;
static long (*bpf_get_stack)(void *ctx, void *buf, u32 size, u64 flags) = (void *)
  BPF_FUNC_get_stack;
static u64 (*bpf_get_prandom_u32)(void) = (void *)BPF_FUNC_get_prandom_u32;

__attribute__((format(printf, 1, 3))) static int (*bpf_trace_printk)(
  const char *fmt, int fmt_size, ...) = (void *)BPF_FUNC_trace_printk;

static long (*bpf_probe_read_user)(void *dst, u32 size, const void *unsafe_ptr) = (void *)
  BPF_FUNC_probe_read_user;
static long (*bpf_probe_read_kernel)(void *dst, u32 size, const void *unsafe_ptr) = (void *)
  BPF_FUNC_probe_read_kernel;
static long (*bpf_send_signal_thread)(u32 sig)                = (void *)BPF_FUNC_send_signal_thread;
static void (*bpf_tail_call)(void *ctx, void *map, int index) = (void *)BPF_FUNC_tail_call;

  #define bpf_probe_read_user_with_test_fault bpf_probe_read_user

  #define printt(fmt, ...)                                                                         \
    ({                                                                                             \
      static const char ____fmt[] = fmt;                                                           \
      bpf_trace_printk(____fmt, sizeof(____fmt), ##__VA_ARGS__);                                   \
    })

  #define DEBUG_PRINT(fmt, ...)                                                                    \
    ({                                                                                             \
      if (__builtin_expect(with_debug_output, 0)) {                                                \
        printt(fmt, ##__VA_ARGS__);                                                                \
      }                                                                                            \
    })

  // Sends `SIGTRAP` to the current task, killing it and capturing a coredump.
  //
  // Only use this in code paths that you expect to be hit by a very specific process that you
  // intend to debug. Placing it into frequently taken code paths might otherwise take down
  // important system processes like sshd or your window manager. For frequently taken cases,
  // prefer using the `DEBUG_CAPTURE_COREDUMP_IF_TGID` macro.
  #define DEBUG_CAPTURE_COREDUMP()                                                                 \
    ({                                                                                             \
      if (__builtin_expect(with_debug_output, 0)) {                                                \
        bpf_send_signal_thread(SIGTRAP);                                                           \
      }                                                                                            \
    })

  // Like `DEBUG_CAPTURE_COREDUMP`, but only coredumps if the current task is a member of the
  // given thread group ID ("process").
  #define DEBUG_CAPTURE_COREDUMP_IF_TGID(tgid)                                                     \
    ({                                                                                             \
      if (__builtin_expect(with_debug_output, 0) && bpf_get_current_pid_tgid() >> 32 == (tgid)) {  \
        printt("coredumping process %d", (tgid));                                                  \
        bpf_send_signal_thread(SIGTRAP);                                                           \
      }                                                                                            \
    })

  // Definition of SEC as used by the Linux kernel in tools/lib/bpf/bpf_helpers.h for clang
  // compilations.
  #define SEC(name)                                                                                \
    _Pragma("GCC diagnostic push") _Pragma("GCC diagnostic ignored \"-Wignored-attributes\"")      \
      __attribute__((section(name), used)) _Pragma("GCC diagnostic pop")
  #define EBPF_INLINE __attribute__((__always_inline__))

#endif // !TESTING_COREDUMP

#define MIN(a, b) (((a) < (b)) ? (a) : (b))
