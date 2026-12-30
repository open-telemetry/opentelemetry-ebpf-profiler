// Provides type definitions shared by the eBPF and Go components

#pragma once
#include "errors.h"
#include "kernel.h"

// PROBE_OWNED_TAG is the btf_decl_tag of maps that the tracer does not create,
// see PROBE_OWNED in bpfdefs.h.
#define PROBE_OWNED_TAG "probe_owned"

// ID values used as index to maps/metrics array.
// If you add enums below please update the following places too:
//  - The actual metric knob in:
//    metrics/metrics.json
//  - The mapping of this enum to the metric in Go:
//    support/types_def.go
enum {
  // number of calls to interpreter unwinding in get_next_interpreter()
  metricID_UnwindCallInterpreter = 0,

  // number of failures due to PC == 0 in unwind_next_frame()
  metricID_UnwindErrZeroPC,

  // number of times MAX_STACK_LEN has been exceeded
  metricID_UnwindErrStackLengthExceeded,

  // number of failures to read the TSD address
  metricID_UnwindErrBadTSDAddr,

  // number of failures to read the TSD base in get_tls_base()
  metricID_UnwindErrBadTPBaseAddr,

  // number of attempted unwinds
  metricID_UnwindNativeAttempts,

  // number of unwound frames
  metricID_UnwindNativeFrames,

  // number of native unwinds successfully ending with a stop delta
  metricID_UnwindNativeStackDeltaStop,

  // number of failures to look up ranges for text section in get_stack_delta()
  metricID_UnwindNativeErrLookupTextSection,

  // number of failed range searches within 20 steps in get_stack_delta()
  metricID_UnwindNativeErrLookupIterations,

  // number of failures to get StackUnwindInfo from stack delta map in get_stack_delta()
  metricID_UnwindNativeErrLookupRange,

  // number of kernel addresses passed to get_text_section()
  metricID_UnwindNativeErrKernelAddress,

  // number of failures to find the text section in get_text_section()
  metricID_UnwindNativeErrWrongTextSection,

  // number of invalid stack deltas in the native unwinder
  metricID_UnwindNativeErrStackDeltaInvalid,

  // number of failures to read PC from stack
  metricID_UnwindNativeErrPCRead,

  // number of attempted perl unwinds
  metricID_UnwindPerlAttempts,

  // number of perl frames unwound
  metricID_UnwindPerlFrames,

  // number of failures to read perl TSD info
  metricID_UnwindPerlTSD,

  // number of failures to read perl stack info
  metricID_UnwindPerlReadStackInfo,

  // number of failures to read perl context stack entry
  metricID_UnwindPerlReadContextStackEntry,

  // number of failures to resolve perl EGV
  metricID_UnwindPerlResolveEGV,

  // number of attempted python unwinds
  metricID_UnwindPythonAttempts,

  // number of unwound python frames
  metricID_UnwindPythonFrames,

  // number of failures to read from pyinfo->pyThreadStateCurrentAddr
  metricID_UnwindPythonErrBadPyThreadStateCurrentAddr,

  // number of PyThreadState being 0x0
  metricID_UnwindPythonErrZeroThreadState,

  // number of failures to read PyThreadState.frame in unwind_python()
  metricID_UnwindPythonErrBadThreadStateFrameAddr,

  // number of failures to read PyFrameObject->f_back in walk_python_stack()
  metricID_UnwindPythonErrBadFrameObjectBackAddr,

  // number of failures to read PyFrameObject->f_code in process_python_frame()
  metricID_UnwindPythonErrBadFrameCodeObjectAddr,

  // number of NULL code objects found in process_python_frame()
  metricID_UnwindPythonZeroFrameCodeObject,

  // number of failures to get the last instruction address in process_python_frame()
  metricID_UnwindPythonErrBadFrameLastInstructionAddr,

  // number of failures to get code object's argcount in process_python_frame()
  metricID_UnwindPythonErrBadCodeObjectArgCountAddr,

  // number of failures to get code object's kwonlyargcount in process_python_frame()
  metricID_UnwindPythonErrBadCodeObjectKWOnlyArgCountAddr,

  // number of failures to get code object's flags in process_python_frame()
  metricID_UnwindPythonErrBadCodeObjectFlagsAddr,

  // number of failures to get code object's first line number in process_python_frame()
  metricID_UnwindPythonErrBadCodeObjectFirstLineNumberAddr,

  // number of attempted PHP unwinds
  metricID_UnwindPHPAttempts,

  // number of unwound PHP frames
  metricID_UnwindPHPFrames,

  // number of failures to read PHP current execute data pointer
  metricID_UnwindPHPErrBadCurrentExecuteData,

  // number of failures to read PHP execute data contents
  metricID_UnwindPHPErrBadZendExecuteData,

  // number of failures to read PHP zend function contents
  metricID_UnwindPHPErrBadZendFunction,

  // number of failures to read PHP zend opline contents
  metricID_UnwindPHPErrBadZendOpline,

  // number of times unwind_stop is called without a trace
  metricID_ErrEmptyStack,

  // number of attempted Hotspot unwinds
  metricID_UnwindHotspotAttempts,

  // number of unwound Hotspot frames
  metricID_UnwindHotspotFrames,

  // number of failures to get codeblob address (no heap or bad segmap)
  metricID_UnwindHotspotErrNoCodeblob,

  // number of failures to get codeblob data or match it to current unwind state
  metricID_UnwindHotspotErrInvalidCodeblob,

  // number of failures to unwind interpreter due to invalid FP
  metricID_UnwindHotspotErrInterpreterFP,

  // number of failures to unwind because return address was not found with heuristic
  metricID_UnwindHotspotErrInvalidRA,

  // number of times the unwind instructions requested LR unwinding mid-trace
  metricID_UnwindHotspotErrLrUnwindingMidTrace,

  // number of times we encountered frame sizes larger than the supported maximum
  metricID_UnwindHotspotUnsupportedFrameSize,

  // number of times that PC hold a value smaller than 0x1000
  metricID_UnwindNativeSmallPC,

  // number of times that a lookup of a inner map for stack deltas failed
  metricID_UnwindNativeErrLookupStackDeltaInnerMap,

  // number of times the bpf helper failed to get the current comm of the task
  metricID_ErrBPFCurrentComm,

  // number of attempted Ruby unwinds
  metricID_UnwindRubyAttempts,

  // number of unwound Ruby frames
  metricID_UnwindRubyFrames,

  // number of attempted V8 unwinds
  metricID_UnwindV8Attempts,

  // number of unwound V8 frames
  metricID_UnwindV8Frames,

  // number of failures to read V8 frame pointer data
  metricID_UnwindV8ErrBadFP,

  // number of failures to read V8 JSFunction object
  metricID_UnwindV8ErrBadJSFunc,

  // number of failures to read V8 Code object
  metricID_UnwindV8ErrBadCode,

  // number of times frame unwinding failed because of LR == 0
  metricID_UnwindNativeLr0,

  // number of times we failed to update maps/reported_pids
  metricID_ReportedPIDsErr,

  // number of times we failed to update maps/pid_events
  metricID_PIDEventsErr,

  // number of "process new" PIDs written to maps/pid_events
  metricID_NumProcNew,

  // number of "process exit" PIDs written to maps/pid_events
  metricID_NumProcExit,

  // number of "unknown PC" PIDs written to maps/pid_events
  metricID_NumUnknownPC,

  // number of GENERIC_PID event sent to user space (perf_event)
  metricID_NumGenericPID,

  // number of failures to read _PyCFrame.current_frame in unwind_python()
  metricID_UnwindPythonErrBadCFrameFrameAddr,

  // number of times stack unwinding was stopped to not exceed the limit of tail calls
  metricID_MaxTailCalls,

  // number of times we didn't find an entry for this process in the Python process info array
  metricID_UnwindPythonErrNoProcInfo,

  // number of failures to read autoTLSkey
  metricID_UnwindPythonErrBadAutoTlsKeyAddr,

  // number of failures to read the thread state pointer from TLD
  metricID_UnwindPythonErrReadThreadStateAddr,

  // number of failures to determine the base address for thread-specific data
  metricID_UnwindPythonErrReadTsdBase,

  // number of times no entry for a process existed in the Ruby process info array
  metricID_UnwindRubyErrNoProcInfo,

  // number of failures to read the stack pointer from the Ruby context
  metricID_UnwindRubyErrReadStackPtr,

  // number of failures to read the size of the VM stack from the Ruby context
  metricID_UnwindRubyErrReadStackSize,

  // number of failures to read the control frame pointer from the Ruby context
  metricID_UnwindRubyErrReadCfp,

  // number of failures to read the expression path from the Ruby frame
  metricID_UnwindRubyErrReadEp,

  // number of failures to read the instruction sequence body
  metricID_UnwindRubyErrReadIseqBody,

  // number of failures to read the instruction sequence encoded size (deprecated)
  metricID_UnwindRubyErrReadIseqEncoded,

  // number of failures to read the instruction sequence size (deprecated)
  metricID_UnwindRubyErrReadIseqSize,

  // number of times the unwind instructions requested LR unwinding mid-trace
  metricID_UnwindNativeErrLrUnwindingMidTrace,

  // number of failures to read the kernel-mode registers
  metricID_UnwindNativeErrReadKernelModeRegs,

  // number of failures to read the IRQ stack link
  metricID_UnwindNativeErrChaseIrqStackLink,

  // number of times no entry for a process exists in the V8 process info array
  metricID_UnwindV8ErrNoProcInfo,

  // number of times a stack delta rule index was invalid
  metricID_UnwindNativeErrBadUnwindInfoIndex,

  // number of attempted Dotnet unwinds
  metricID_UnwindDotnetAttempts,

  // number of unwound Dotnet frames
  metricID_UnwindDotnetFrames,

  // number of times no entry for a process exists in the Dotnet process info array
  metricID_UnwindDotnetErrNoProcInfo,

  // number of failures to read Dotnet frame pointer data
  metricID_UnwindDotnetErrBadFP,

  // number of failures to read Dotnet CodeHeader object
  metricID_UnwindDotnetErrCodeHeader,

  // number of failures to unwind code object due to its large size
  metricID_UnwindDotnetErrCodeTooLarge,

  // number of attempts to read Go custom labels
  metricID_UnwindGoLabelsAttempts,

  // number of failures to read Go custom labels
  metricID_UnwindGoLabelsFailures,

  // number of invalid instruction sequences sequence
  metricID_UnwindRubyErrInvalidIseq,

  // number of failures to read the Ruby method definition
  metricID_UnwindRubyErrReadMethodDef,

  // number of failures to read the Ruby method type
  metricID_UnwindRubyErrReadMethodType,

  // number of failures to read the Ruby svar while finding CME
  metricID_UnwindRubyErrReadSvar,

  // number of failures to read the Ruby rbasic flags
  metricID_UnwindRubyErrReadRbasicFlags,

  // number of failed attempts to read a CME by exceeding max EP checks
  metricID_UnwindRubyErrCmeMaxEp,

  // number of failures to read TLS variables via the DTV
  metricID_UnwindErrBadDTVRead,

  // number of bpf_ringbuf_output failures
  metricID_BPFRingbufOutputErr,

  // number of times bpf_find_vma found no VMA for the current PC
  metricID_UnwindNativeErrNoVMA,

  // number of native-only anonymous executable VMA misses suppressed in eBPF
  metricID_UnwindNativeErrUnsupportedAnonymousMapping,

  // number of times the current PC was found in a non-executable VMA
  metricID_UnwindNativeErrNonExecutableVMA,

  // number of attempts to unwind LuaJIT
  metricID_UnwindLuaJITAttempts,

  // number of failures to read LuaJIT proc info
  metricID_UnwindLuaJITErrNoProcInfo,

  // number of samples skipped because the process is too new
  metricID_SamplesSkippedProcessTooNew,

  // number of PID resynchronizations triggered by the prctl monitor
  metricID_NumSyncsFromPrctl,

  // number of priority PID events deferred (recorded but not signalled) due to rate limiting
  metricID_NumPriorityEventDeferred,

  // number of attempted Go asmcgocall stack-switch unwinds
  metricID_UnwindGoAsmcgocallAttempts,

  // number of successful Go asmcgocall unwinds
  metricID_UnwindGoAsmcgocallSuccess,

  // number of Go asmcgocall unwind failures
  metricID_UnwindGoAsmcgocallUnwindFailure,

  // number of failures to read the thread context buffer pointer out of TLS
  metricID_UnwindThreadContextErrReadTlsPtr,

  // number of failures to read the thread context buffer, header or payload
  metricID_UnwindThreadContextErrReadThreadCtxBuf,

  // number of successful reads of thread context info
  metricID_UnwindThreadContextReadSuccesses,

  // number of thread context attribute payloads truncated to fit the buffer
  metricID_UnwindThreadContextAttrsTruncated,

  // number of probe events dropped because the per-CPU record was already in
  // use by an in-flight unwind of another probe on the same CPU
  metricID_NestedEventDrop,

  // number of failures to read V8 heap objects on the Node.js thread context walk
  metricID_UnwindThreadContextNodeErrRead,

  // number of Node.js thread context walks stopped at an inconsistent V8 object
  metricID_UnwindThreadContextNodeErrInvalid,

  // number of uncovered stack deltas (PC outside extracted unwind ranges) in the native unwinder
  metricID_UnwindNativeErrStackDeltaUncovered,

  //
  // Metric IDs above are for counters (cumulative values)
  //

  metricID_BeginCumulative,

  //
  // Metric IDs below are for gauges (instantaneous values)
  //

  // used as size for maps/metrics (BPF_MAP_TYPE_PERCPU_ARRAY)
  metricID_Max
};

// TracePrograms provide the offset for each eBPF trace program in the
// map that holds them.
// The values of this enum must fit in a single byte.
typedef enum TracePrograms {
  PROG_UNWIND_STOP,
  PROG_UNWIND_NATIVE,
  PROG_UNWIND_HOTSPOT,
  PROG_UNWIND_PERL,
  PROG_UNWIND_PYTHON,
  PROG_UNWIND_PHP,
  PROG_UNWIND_RUBY,
  PROG_UNWIND_V8,
  PROG_UNWIND_DOTNET,
  PROG_UNWIND_DOTNET10,
  PROG_UNWIND_BEAM,
  PROG_UNWIND_LUAJIT,
  NUM_TRACER_PROGS,
} TracePrograms;

// TSDInfo contains data needed to extract Thread Specific Data (TSD) values
typedef struct TSDInfo {
  // Offset is the pointer difference from "tpbase" pointer to the C-library
  // specific struct pthread's member containing the thread specific data:
  // .tsd (musl), .specific (glibc metadata), or the first block's data
  // field (glibc disassembly).
  // Note: on x86_64 it's positive value, and arm64 it is negative value as
  // "tpbase" register has different purpose and pointer value per platform ABI.
  s16 offset;
  // Multiplier is the TSD specific value array element size.
  // Typically 8 bytes on 64bit musl and 16 bytes on 64bit glibc
  u8 multiplier;
  // Indirect is a flag indicating if the "tpbase + Offset" points to a member
  // which is a pointer to a flat array (musl) rather than inline data.
  u8 indirect;
  // Exclusive upper bound for keys. Must be initialized.
  u16 keyLimit;
  // Entries per block for two-level glibc lookup. Zero selects a flat array.
  u8 blockEntries;
  // Offset of the first entry's data field from the block pointer.
  u8 dataOffset;
} TSDInfo;

// TLSVarInfo locates a thread-local variable at unwind time, covering both
// static and dynamic TLS.
typedef struct TLSVarInfo {
  // TP-relative when dtv_pos is 0, else within the module's TLS block.
  // Signed because variant II puts the static block below the thread pointer.
  s32 tls_offset;
  // Byte offset of the module's entry in the DTV array, that is its TLS module
  // ID times the entry size. 0 for static TLS, and the only static/dynamic
  // discriminant.
  u32 dtv_pos;
  // Offset of the DTV pointer from the thread pointer. Indirect on both glibc
  // and musl: TP+dtv_offset holds a pointer to the DTV, which is allocated
  // apart from the thread control block. Unused for static TLS.
  s16 dtv_offset;
  // Needed because a zeroed TLSVarInfo is otherwise a valid static descriptor:
  // aarch64 musl gives tls_offset 0 to a library whose executable has no PT_TLS.
  bool valid;
} TLSVarInfo;

// PerlProcInfo is a container for the data needed to build a stack trace for a Perl process.
typedef struct PerlProcInfo {
  u64 stateAddr;
  TSDInfo tsdInfo;
  // Introspection data
  u16 interpreter_curcop, interpreter_curstackinfo;
  u8 stateInTSD, si_cxstack, si_next, si_cxix, si_type;
  u8 context_type, context_blk_oldcop, context_blk_sub_retop, context_blk_sub_cv, context_sizeof;
  u8 sv_flags, sv_any, svu_gp, xcv_flags, xcv_gv, gp_egv;
} PerlProcInfo;

// PyProcInfo is a container for the data needed to build a stack trace for a Python process.
typedef struct PyProcInfo {
  // The address of the autoTLSkey variable
  u64 autoTLSKeyAddr;
  u64 noneStructAddr;
  // Location of _Py_tss_gilstate on Python 3.15+. It is invalid if
  // _Py_tss_gilstate was not found, or if it is in dynamic TLS and the DTV
  // layout was not known when this was filled in.
  TLSVarInfo tls_tstate;
  TSDInfo tsdInfo;
  // The Python object member offsets
  u8 PyThreadState_frame;
  u8 PyCFrame_current_frame;
  u8 PyFrameObject_f_back, PyFrameObject_f_code, PyFrameObject_f_lasti;
  u8 PyFrameObject_entry_member, PyFrameObject_entry_val;
  u8 PyCodeObject_co_argcount, PyCodeObject_co_kwonlyargcount;
  u8 PyCodeObject_co_flags, PyCodeObject_co_firstlineno;
  u8 PyCodeObject_sizeof;
  u8 lasti_is_codeunit, frame_is_cframe;
  u8 PyFrameObject_tlbc_index;
} PyProcInfo;

// PHPProcInfo is a container for the data needed to build a stack trace for a PHP process.
typedef struct PHPProcInfo {
  u64 current_execute_data;
  // Return address for JIT code (in Hybrid mode)
  u64 jit_return_address;
  // Offsets for structures we need to access in ebpf
  u8 zend_execute_data_function, zend_execute_data_opline, zend_execute_data_prev_execute_data;
  u8 zend_execute_data_this_type_info, zend_function_type, zend_op_lineno;
} PHPProcInfo;

// HotspotProcInfo is a container for the data needed to build a stack trace
// for a Java Hotspot VM process.
typedef struct HotspotProcInfo {
  // The global JIT heap mapping. All JIT code is between these two address.
  u64 codecache_start, codecache_end;

  // Offsets of large structures, sizeof it is near or over 256 bytes.
  u16 nmethod_deopt_offset, nmethod_compileid, nmethod_orig_pc_offset;

  // Offsets and other data fitting in a uchar
  u8 codeblob_name;
  u8 codeblob_codestart, codeblob_codeend;
  u8 codeblob_framecomplete, codeblob_framesize;
  u8 heapblock_size, method_constmethod, cmethod_size;
  u8 jvm_version, new_bcp_slot, segment_shift, nmethod_uses_offsets;
} HotspotProcInfo;

// RubyProcInfo is a container for the data needed to build a stack trace for a Ruby process.
typedef struct RubyProcInfo {
  // Locates ruby_current_ec. Invalid when it was not resolved, and for dynamic
  // TLS until UpdateLibcInfo supplies the DTV layout; unwind_ruby then falls
  // back to the ractor and global lookups.
  TLSVarInfo tls_ec;

  // current_ctx_ptr holds the address of the symbol ruby_current_execution_context_ptr.
  u64 current_ctx_ptr;

  // JIT regions, for detecting if a native PC was JIT
  u64 jit_start, jit_end;

  // Offsets and sizes of Ruby internal structs

  // rb_vm_struct offsets
  u16 vm_objspace;

  // rb_ractor_struct offset:
  u16 running_ec;

  // rb_execution_context_struct offsets:
  u8 vm_stack, vm_stack_size, cfp, thread_ptr;

  // rb_thread_struct offsets
  u8 thread_vm;

  // rb_objspace offsets
  u8 objspace_flags, objspace_size_of_flags;

  // rb_control_frame_struct offsets:
  u8 pc, iseq, ep, size_of_control_frame_struct;

  // rb_iseq_struct offsets:
  u8 body;

  // rb_callable_method_entry_struct
  u8 cme_method_def;

  // size_of_value holds the size of the macro VALUE as defined in
  // https://github.com/ruby/ruby/blob/5445e0435260b449decf2ac16f9d09bae3cafe72/vm_core.h#L1136
  u8 size_of_value;

  // is reading gc state from objspace supported for this version?
  bool has_objspace;

  // is ruby too old to unwind native stack
  bool no_native_resume;

} RubyProcInfo;

// V8ProcInfo is a container for the data needed to build a stack trace for a V8 process.
// Fields are ordered by size so that there is no padding between them.
typedef struct V8ProcInfo {
  // Address of IsolateGroup::default_isolate_group_. It is read at unwind time
  // as V8 only sets it in V8::Initialize(), which may be after attach.
  u64 default_isolate_group_addr;
  u32 js_dispatch_table_offset;
  // Introspection data
  u16 type_JSFunction_first, type_JSFunction_last, type_Code, type_SharedFunctionInfo;
  u8 off_HeapObject_map, off_Map_instancetype, off_JSFunction_code, off_JSFunction_shared;
  u8 code_instructions_is_pointer;
  u8 off_Code_instruction_start, off_Code_instruction_size, off_Code_flags;
  u8 fp_marker, fp_function, fp_bytecode_offset;
  u8 codekind_shift, codekind_mask, codekind_baseline;
  u8 leaptiering;
} V8ProcInfo;

// BEAMProcInfo is a container for the data needed to build a stack trace for a BEAM process.
typedef struct BEAMProcInfo {
  u64 bias;
  u64 r;
  u64 the_active_code_index;
  u64 beam_normal_exit;
  bool frame_pointers_enabled;
  // Introspection Struct Offsets
  u8 ranges_sizeof;
} BEAMProcInfo;

// Stub until we land the full LuaJIT interpreter.
typedef struct LuaJITProcInfo {
  u8 dummy;
} LuaJITProcInfo;

// COMM_LEN defines the maximum length we will receive for the comm of a task.
#define COMM_LEN 16

// 128-bit trace ID.
typedef union TraceID {
  u8 raw[16];
  struct {
    u64 lo;
    u64 hi;
  } as_int;
} TraceID;

_Static_assert(sizeof(TraceID) == 16, "unexpected trace ID size");

// 64-bit span ID.
typedef union SpanID {
  u8 raw[8];
  u64 as_int;
} SpanID;

_Static_assert(sizeof(SpanID) == 8, "unexpected span ID size");

typedef struct __attribute__((packed)) SpanTraceInfo {
  TraceID trace_id;
  SpanID span_id;
} SpanTraceInfo;

// Thread context buffer an instrumented process publishes through the
// otel_thread_ctx_v1 thread-local, per OTEP #4947. The attribute payload
// follows it.
typedef struct __attribute__((packed)) ThreadContextBuf {
  TraceID trace_id;
  SpanID span_id;
  // 1 when the record is complete. Any other value is invalid.
  u8 valid;
  u8 _reserved;
  // Payload length in bytes.
  u16 attrs_data_size;
} ThreadContextBuf;

// NodeThreadCtx is the discovery struct a Node.js process publishes through the
// otel_thread_ctx_nodejs_v1 thread-local, per
// design-docs/01861-nodejs-thread-context.
typedef struct NodeThreadCtx {
  // Address of the isolate's CPED slot. Zero gates all other fields.
  u64 cped_slot;
  // v8::Global of the published AsyncLocalStorage, the frame map key.
  u64 als_handle;
  // JS identity hash of that AsyncLocalStorage, selecting the bucket.
  s32 als_identity_hash;
  // Offset of the record pointer within the wrapper JSObject.
  u8 record_slot_offset;
  u8 _reserved[3];
  // Tagged address of the isolate's undefined.
  u64 undefined_addr;
} NodeThreadCtx;

typedef struct GolangLabel {
  u8 key[16];
  u8 val[48];
} GolangLabel;

// Maximum Golang labels to recover
#define MAX_GO_LABELS 10

// Maximum size used for frame data entries. This limits the number
// of frames we can unwind, but also increases the memory needed for
// buffering everything. The 3kB entries here is chosen to allow
// about 1024 frames in a trace to be sent.
#define MAX_FRAME_DATA_SZ sizeof(u64[3072])

// Maximum size used for Go labels.
#define MAX_GO_LABEL_DATA_SZ sizeof(GolangLabel[MAX_GO_LABELS])

// Maximum size used for thread context labels.
// OTEP #4947 recommends keeping the entire thread context record within 640 bytes,
// so this budget accommodates the recommended attribute payload.
// https://github.com/open-telemetry/opentelemetry-specification/blob/main/oteps/profiles/4947-thread-ctx.md#thread-local-context-record
#define MAX_THREAD_LABEL_DATA_SZ 640

// Bytes reserved after frames, shared by thread context and Go labels. Usually,
// a process should have only one of these label sources. The reserve is the
// larger of their limits, guaranteeing one full payload from either source
// even when frame data is full. Both sections can also use unused frame-data
// space, so both usually fit when present.
// unwind_stop writes Go labels first, since Go usually hosts the process.
// Thread context labels use the remaining space and are omitted if their
// payload, capped at MAX_THREAD_LABEL_DATA_SZ, does not fit.
#define MAX_FRAME_TRAILER_DATA_SZ                                                                  \
  (MAX_GO_LABEL_DATA_SZ > MAX_THREAD_LABEL_DATA_SZ ? MAX_GO_LABEL_DATA_SZ                          \
                                                   : MAX_THREAD_LABEL_DATA_SZ)

// The variable data portion of trace layout as:
//   u64          context_value[];
//   u64          kernel_frame[];
//   u64          frame_data[];
//   GolangLabel  golang_labels[];
//   u8           thread_labels[];
// The length of each dynamic portion is determined by the subsequent
// Trace.*_end pointers. The _end pointers are byte aligned for accurate
// length, but subsequent section start is aligned to 64-bits. Zero means absent.
typedef u8 __attribute__((aligned(8))) TraceData[MAX_FRAME_DATA_SZ + MAX_FRAME_TRAILER_DATA_SZ];
_Static_assert(sizeof(TraceData) % 8 == 0, "wrong size for TraceData");

// Container for a stack trace
typedef struct Trace {
  // The process ID
  // NOTE: Confusingly, this is what Linux calls "tgid"
  u32 pid;
  // The thread ID
  // NOTE: Confusingly, this is what Linux calls "pid".
  u32 tid;
  // Capture time in nanoseconds on CLOCK_BOOTTIME (bpf_ktime_get_boot_ns). Unlike
  // CLOCK_MONOTONIC this clock keeps advancing while the system is suspended.
  u64 ktime;
  // The current COMM of the thread of this Trace.
  u8 comm[COMM_LEN];
  // Span ID or all-zero if not present.
  SpanID span_id;
  // Trace ID or all-zero if not present.
  TraceID trace_id;

  // The CPU that captured this trace.
  u32 cpu_id;

  // Variable data offsets
  // context_value_end marks the end of the origin-specific context values,
  // pushed by push_context_values before unwinding. The first entry, if any, is
  // the primary profile value (e.g. off-CPU time in nanoseconds); origins
  // without a value (e.g. sampling) push none. Userspace exposes them as
  // processmanager.TraceContext.ContextValues.
  u16 context_value_end;
  u16 kernel_frame_end;
  u16 frame_data_end;
  u16 golang_label_end;
  u16 thread_label_end;
  u16 variable_data_end;

  // The number of (variable length) frames present.
  u16 num_frames;
  // origin indicates the source of the trace and it is set as
  // RODATA variable at load time.
  u16 origin;

  // NOTE: both send_trace in BPF and the user space trace decoding require `variable_data`
  // to be the last item in the struct. When sending via the ringbuffer, only the
  // elements up to 'variable_data_end' are sent.
#ifndef EBPF_TRACE_HEADER_ONLY
  TraceData variable_data;
#endif
} Trace;

// Trace can be defined with or without TraceData, and the offsetof variable_data
// is expected to match sizeof the header portion. This holds true as long as the
// alignment of the struct and the field matches. See tracer/tracer.go.
_Static_assert(_Alignof(Trace) == _Alignof(TraceData), "Trace alignment mismatch");

// Container for unwinding state
typedef struct UnwindState {
  // CPU register state
  union {
    // regs is for the native unwinder to index the registers
    // indexed by #define UNWIND_REG_*
    u64 regs[16];
    // The anonymous struct offers readable code access to the array.
    // The defined UNWIND_REG_* indexes must match the below names.
    struct {
      u64 inval, cfa, pc, sp, fp, lr;
      // The per-CPU registers which are not unwound, but needed to be accessed
      // on leaf frames.
#if defined(__x86_64__)
      u64 rax, rdi, r8, r9, r11, r13, r15;
#elif defined(__aarch64__)
      u64 r20, r22, r28;
#endif
    };
  };
  // Bound to calculate frame size from.
  u64 fp_bound;

  // The executable ID/hash associated with PC
  u64 text_section_id;
  // PC converted into the offset relative to the executables text section
  u64 text_section_offset;
  // The current mapping load bias
  u64 text_section_bias;

  // Unwind error condition to process and report in unwind_stop()
  s32 error_metric;
  // If unwinding was aborted due to an error, this contains the reason why.
  ErrorCode unwind_error;

  // Set if the PC is a return address. That is, it points to the next instruction
  // after a CALL instruction, and requires to be adjusted during symbolization.
  //
  // Consider calling unwinder_mark_nonleaf_frame rather than setting this directly.
  bool return_address;

#if defined(__aarch64__)
  // On aarch64, whether to forbid LR-based unwinding.
  // LR unwinding is only allowed for leaf user-mode frames. Frames making a syscall
  // are also considered leaf frames for this purpose, because LR is preserved across
  // syscalls.
  //
  // Consider calling unwinder_mark_nonleaf_frame rather than setting this directly.
  bool lr_invalid;
#endif
} UnwindState;

// Container for unwinding state needed by the Perl unwinder. Keeping track of
// current stackinfo, first seen COP, and the info about current context stack.
typedef struct PerlUnwindState {
  // Pointer to the next stackinfo to unwind
  const void *stackinfo;
  // First Control OP seen for the frame filename/linenumber info for next function frame
  const void *cop;
  // Current context state, pointer to the base and current entries
  const void *cxbase, *cxcur;
} PerlUnwindState;

// Container for unwinding state needed by the Python unwinder. At the moment
// the only thing we need to pass between invocations of the unwinding programs
// is the pointer to the next PyFrameObject to unwind.
typedef struct PythonUnwindState {
  // Pointer to the next PyFrameObject to unwind
  void *py_frame;
} PythonUnwindState;

// Container for unwinding state needed by the PHP unwinder. At the moment
// the only thing we need to pass between invocations of the unwinding programs
// is the pointer to the next zend_execute_data to unwind.
typedef struct PHPUnwindState {
  // Pointer to the next zend_execute_data to unwind
  const void *zend_execute_data;
} PHPUnwindState;

// Container for unwinding state needed by the Ruby unwinder.
typedef struct RubyUnwindState {
  // Pointer to the next control frame struct in the Ruby VM stack we want to unwind.
  void *stack_ptr;
  // Pointer to the last control frame struct in the Ruby VM stack we want to handle.
  void *last_stack_frame;
  // Frame for last cfunc before we switched to native unwinder
  u64 cfunc_saved_frame;
  // Detect if JIT code ran in the process (at any time)
  bool jit_detected;
} RubyUnwindState;

// Container for additional scratch space needed by the HotSpot unwinder.
typedef struct DotnetUnwindScratchSpace {
  // Buffer to read nibble map to locate code start. One map entry allows seeking backwards
  // 32*8 = 256 bytes of code. This defines the maximum size for a JITted function we
  // can recognize: 256 bytes/element * 128 elements = 32kB function size.
  // Multiplied by two for extra space to read to this array a fixed amount of bytes
  // to a dynamic offset.
  union {
    u32 map[2 * 128];
    u64 map64[128];
  };
} DotnetUnwindScratchSpace;

// Container for additional scratch space needed by the HotSpot unwinder.
typedef struct HotspotUnwindScratchSpace {
  // Read buffer for storing the codeblob. It's not needed across calls, but the buffer is too
  // large to be allocated on stack. With my debug build of JDK17, the largest possible variant of
  // codeblob that we care about (nmethod) is 376 bytes in size. 512 bytes should thus be plenty.
  u8 codeblob[512];
} HotspotUnwindScratchSpace;

// The number of bytes read from frame pointer for V8 context
#define V8_FP_CONTEXT_SIZE 64

// Container for additional scratch space needed by the V8 unwinder.
typedef struct V8UnwindScratchSpace {
  // Read buffer for storing the V8 FP stored context. Needs to be in non-stack
  // area to allow variable indexing. Need extra 16 bytes for the Frame Pointer data.
  u8 fp_ctx[V8_FP_CONTEXT_SIZE + 16];
  // Read buffer for V8 Code object. Currently we need about 60 bytes to get
  // code instruction_size and flags.
  u8 code[96];
} V8UnwindScratchSpace;

// Container for additional scratch space needed by the Python unwinder.
typedef struct PythonUnwindScratchSpace {
  // Read buffer for storing the PyInterpreterFrame (PyFrameObject).
  // Python 3.11 is about 80 bytes, but Python 3.7 has larger requirement.
  u8 frame[128];
  // Read buffer for storing the PyCodeObject. Currently we need 148 bytes of the header. But
  // the structure is 192 bytes in Python 3.11.
  u8 code[192];
} PythonUnwindScratchSpace;

// https://github.com/golang/go/blob/6885bad7dd/src/cmd/compile/internal/types/size.go#L28
struct GoString {
  char *str;
  u64 len;
};

// https://github.com/golang/go/blob/6885bad7dd/src/cmd/compile/internal/types/size.go#L20
struct GoSlice {
  void *array;
  u64 len;
  s64 cap;
};

// https://github.com/golang/go/blob/6885bad7dd86880be6929c02085/src/internal/abi/map.go#L12
#define GO_MAP_BUCKET_SIZE 8

// https://github.com/golang/go/blob/6885bad7dd86880be6929c02085/src/runtime/map.go#L143
typedef struct GoMapBucket {
  u8 tophash[GO_MAP_BUCKET_SIZE];
  struct GoString keys[GO_MAP_BUCKET_SIZE];
  struct GoString values[GO_MAP_BUCKET_SIZE];
  void *overflow;
} GoMapBucket;

typedef struct GoRuntimeOffsets {
  u32 m_offset;
  u32 m_gsignal;
  u32 curg;
  u32 labels;
  u32 hmap_count;
  u32 hmap_log2_bucket_count;
  u32 hmap_buckets;
  s32 tls_offset;
  u32 sched_sp_off;
  u32 sched_pc_off;
  u32 sched_lr_off;
  u32 sched_bp_off;
} GoRuntimeOffsets;

// Container for additional scratch space needed by the Go unwinder.
typedef struct GoUnwindScratchSpace {
  // Max size for a single bpf_probe_read, so the larger of runtime.m[0:curg+8) and
  // runtime.g[0:sched_bp_off+8). The m prefix is the larger one and needs 200 bytes.
  u64 buf[25];
} GoUnwindScratchSpace;

// Per-CPU info for the stack being built. This contains the stack as well as
// meta-data on the number of eBPF tail-calls used so far to construct it.
typedef struct PerCPURecord {
  // The output record, including the stack being built.
  Trace trace;
  // The current unwind state.
  UnwindState state;
  // The current Perl unwinder state
  PerlUnwindState perlUnwindState;
  // The current Python unwinder state.
  PythonUnwindState pythonUnwindState;
  // The current PHP unwinder state.
  PHPUnwindState phpUnwindState;
  // The current Ruby unwinder state.
  RubyUnwindState rubyUnwindState;
  // Per-process Go runtime offsets, preloaded once per trace from go_procs in
  // collect_trace. m_offset is always non-zero for a Go process.
  GoRuntimeOffsets goOffsets;
  union {
    // Scratch space for the Dotnet unwinder.
    DotnetUnwindScratchSpace dotnetUnwindScratch;
    // Scratch space for the HotSpot unwinder.
    HotspotUnwindScratchSpace hotspotUnwindScratch;
    // Scratch space for the V8 unwinder
    V8UnwindScratchSpace v8UnwindScratch;
    // Scratch space for the Python unwinder
    PythonUnwindScratchSpace pythonUnwindScratch;
    // Scratch space for the Go unwinder
    GoUnwindScratchSpace goUnwindScratch;
    // Go labels scratch
    GoMapBucket goMapBucket;
    // Scratch for Go 1.24 labels
    struct GoString goLabels[MAX_GO_LABELS * 2];
    // Signal frame registers for unwind_one_frame (avoids 272-byte stack alloc on arm64).
    // Sized to match the kernel rt_sigframe register array for the target architecture.
#if defined(__x86_64__)
    u64 rt_regs[18];
#elif defined(__aarch64__)
    u64 rt_regs[34];
#endif
  };
  // Mask to indicate which unwinders are complete
  u32 unwindersDone;

  // Set while an unwind owns this record.
  u32 inUse;

  // tailCalls tracks the number of calls to bpf_tail_call().
  u8 tailCalls;

  // ratelimitAction determines the PID event rate limiting mode
  u8 ratelimitAction;
  // usesAnonymousMappings is copied from the per-PID marker in
  // pid_page_to_mapping_info during trace initialization.
  bool usesAnonymousMappings;
} PerCPURecord;

// https://github.com/torvalds/linux/blob/e9a6fb0bcdd7609be6969112f3fbfcce3b1d4a7c/include/linux/percpu.h#L24C39-L24C47
_Static_assert(sizeof(struct PerCPURecord) <= (32 << 10), "Per CPU record too large");

// UNWIND_REF_* values are used for 'baseReg' and auxBaseReg'.
// This must be in sync with the registers struct in struct UnwindState.
#define UNWIND_REG_INVALID 0
#define UNWIND_REG_CFA     1
#define UNWIND_REG_PC      2
#define UNWIND_REG_SP      3
#define UNWIND_REG_FP      4
#define UNWIND_REG_LR      5

#define UNWIND_REG_X86_RAX 6
#define UNWIND_REG_X86_RDI 7
#define UNWIND_REG_X86_R8  8
#define UNWIND_REG_X86_R9  9
#define UNWIND_REG_X86_R11 10
#define UNWIND_REG_X86_R13 11
#define UNWIND_REG_X86_R15 12

// Flag to indicate a command (used inside Go stack delta generation only)
#define UNWIND_FLAG_COMMAND   (1 << 0)
// Flag to indicate that a full LR+FR frame is present on aarch64
#define UNWIND_FLAG_FRAME     (1 << 1)
// Flag to indicate that unwinding is valid on leaf frames only (uses untracked register)
#define UNWIND_FLAG_LEAF_ONLY (1 << 2)
// Flag to indicate that the resolve CFA value should be dereferenced
#define UNWIND_FLAG_DEREF_CFA (1 << 3)

// If flags has UNWIND_FLAG_DEREF_CFA set, the lowest bits of 'param' are used
// as second adder as post-deref operation. This contains the mask for that.
// This assumes that stack and CFA are aligned to register size, so that the
// lowest bits of the offsets are always unset.
#define UNWIND_DEREF_MASK       7
// The argument after dereference is multiplied by this to allow some range.
// This assumes register size offsets are used.
#define UNWIND_DEREF_MULTIPLIER 8

// Stack delta map layout
//
// Each executable has a stack delta map: an array map of 8-byte entries, which
// is an inner map of exe_id_to_stack_deltas. The layout is as follows:
//   StackDeltaMeta                 locates the page descriptors
//   StackDeltaPageDesc[numPages]   one for each 64kB page from firstPage on
//   StackDelta{Ext}Rule[]          indexed by the unwindInfo of a StackDelta
//   StackDeltaPair[]               two StackDelta each, sorted by address

// StackDeltaMeta is the first entry of the stack delta map. All values fit
// 32 bits: the page numbers are 64kB offsets of the user space text.
// The top bit of numPages latches whether an uncovered unwind gap diagnostic
// event has already been emitted for this executable.
#define STACK_DELTA_META_UNCOVERED_REPORTED (1U << 31)
#define STACK_DELTA_META_NUM_PAGES_MASK     (~STACK_DELTA_META_UNCOVERED_REPORTED)

typedef struct StackDeltaMeta {
  u32 firstPage; // page number of the first StackDeltaPageDesc entry
  u32 numPages;  // number of StackDeltaPageDesc entries (bit 31: uncovered reported flag)
} StackDeltaMeta;

_Static_assert(sizeof(StackDeltaMeta) == 8, "StackDeltaMeta must be 8 bytes");

// StackDeltaPageDesc locates the stack deltas of a single 64kB page in the
// stack delta map. Page slices are padded to pair boundaries, so the bsearch
// compares pair first elements only.
typedef struct StackDeltaPageDesc {
  u32 firstPair;    // absolute index of the first StackDeltaPair of the page slice
  u16 numPairs;     // number of StackDeltaPair entries in the page slice
  u16 fallbackInfo; // unwind info covering the addresses below the page's first own delta
} StackDeltaPageDesc;

_Static_assert(sizeof(StackDeltaPageDesc) == 8, "StackDeltaPageDesc must be 8 bytes");

// StackDeltaRule is the compact form of StackDeltaExtRule for the common unwind
// rules where:
//  - CFA is "SP + param" or "FP + param"
//  - x86-64: FP is unchanged (auxParam is zero), or read from "CFA + auxParam"
//  - aarch64: RA is in the link register, or read from "CFA + auxParam". The
//    FP is read from the preceding stack slot if STACK_DELTA_RULE_FRAME is set.
typedef struct StackDeltaRule {
  s32 param;    // offset from the base register to CFA
  s16 auxParam; // offset from CFA to the saved FP (x86-64) or RA (aarch64)
  u8 flags;     // flags: STACK_DELTA_RULE_*
  u8 merge;     // distance to the merged stack delta if any, see below
} StackDeltaRule;

_Static_assert(sizeof(StackDeltaRule) == 8, "StackDeltaRule must be 8 bytes");

// CFA is calculated from FP instead of SP
#define STACK_DELTA_RULE_BASE_FP (1 << 0)
// A full FP+RA frame record is present (aarch64)
#define STACK_DELTA_RULE_FRAME   (1 << 1)
// RA is in the link register (aarch64)
#define STACK_DELTA_RULE_RA_LR   (1 << 2)

// Two consecutive stack deltas can be merged to one StackDeltaRule. 'merge' is
// then the distance from the stack delta's address to the merged one:
//  - x86-64: in bytes. After it 'param' is 8 bytes larger (push), or smaller
//    (pop) if STACK_DELTA_MERGE_NEGATIVE is set.
//  - aarch64: in instructions. Before it the function entry rule applies: CFA
//    is SP, and RA is in the link register.
#define STACK_DELTA_MERGE_NEGATIVE 0x80

// StackDeltaExtRule contains the unwind information needed to unwind one frame
// from a specific address. It is used for the unwind rules that StackDeltaRule
// can't express, and takes two consecutive entries of the stack delta map.
typedef struct StackDeltaExtRule {
  u8 flags;      // flags: UNWIND_FLAG_*
  u8 baseReg;    // base register to calculate CFA from
  u8 auxBaseReg; // base register to calculate FP (x86-64) or RA[+FP] (aarch64)
  u8 reserved;   // unused, must be zero
  s32 param;     // parameter for the CFA expression
  s32 auxParam;  // parameter for the FP expression
  u32 reserved2; // unused, must be zero
} StackDeltaExtRule;

_Static_assert(sizeof(StackDeltaExtRule) == 16, "StackDeltaExtRule must be 16 bytes");

// StackDelta contains address and its unwind information data.
typedef struct StackDelta {
  u16 addrLow;    // the low 16-bits of the ELF virtual address to which this stack delta applies
  u16 unwindInfo; // command or unwind info index, see STACK_DELTA_COMMAND_FLAG
} StackDelta;

_Static_assert(sizeof(StackDelta) == 4, "StackDelta must be a u16 pair");

// StackDeltaPair is the ebpf array map entry for stack deltas: the kernel
// rounds the element size up to 8 bytes, so pack two deltas into one element.
typedef struct StackDeltaPair {
  StackDelta first;
  StackDelta second;
} StackDeltaPair;

_Static_assert(sizeof(StackDeltaPair) == 8, "StackDeltaPair must be 8 bytes");

// unwindInfo flag indicating that the value is UNWIND_COMMAND_* value and not an index.
#define STACK_DELTA_COMMAND_FLAG 0x8000UL

// unwindInfo flag indicating that the index is to a StackDeltaExtRule, and not
// to a StackDeltaRule.
// Valid only when STACK_DELTA_COMMAND_FLAG is not set.
#define STACK_DELTA_INDEX_EXTENDED_FLAG 0x4000UL

// Commands carrying this bit are implemented by the native unwinder only. The combined
// interpreter+native programs report such a frame to their caller instead of unwinding it
// themselves, so that the implementation is not inlined into them. Keeping this a property
// of the command means a new native-only command cannot forget to opt in.
// Valid only when STACK_DELTA_COMMAND_FLAG is set.
#define STACK_DELTA_COMMAND_NATIVE_FLAG 0x4000UL

// Unsupported or no value for the register
#define UNWIND_COMMAND_INVALID       0
// For CFA: stop unwinding, this function is a stack root function
#define UNWIND_COMMAND_STOP          1
// Unwind a PLT entry
#define UNWIND_COMMAND_PLT           2
// Unwind a signal frame
#define UNWIND_COMMAND_SIGNAL        3
// Unwind using standard frame pointer
#define UNWIND_COMMAND_FRAME_POINTER 4
// Cross the Go runtime.asmcgocall stack-switch boundary (arm64) by reading the
// goroutine saved context from gobuf
#define UNWIND_COMMAND_GO_ASMCGOCALL (STACK_DELTA_COMMAND_NATIVE_FLAG | 5)
// Unwind past Go runtime.morestack by reading the caller registers it saved
// into the goroutine's gobuf
#define UNWIND_COMMAND_GO_MORESTACK  (STACK_DELTA_COMMAND_NATIVE_FLAG | 6)
// PC falls in a gap with no extracted unwind info (distinct from INVALID DWARF rules)
#define UNWIND_COMMAND_UNCOVERED     7

// Keep stack deltas in 64kB pages to limit search space and to fit the low address
// bits into the addrLow field of struct StackDelta.
#define STACK_DELTA_PAGE_BITS 16UL

// The binary mask for STACK_DELTA_PAGE_BITS, which can be used to and/nand an address
// for its page number and offset within that page.
#define STACK_DELTA_PAGE_MASK ((1UL << STACK_DELTA_PAGE_BITS) - 1)

// In order to determine whether a given PC falls into the main interpreter loop
// of an interpreter, we need to store some data: The lower boundary of the loop,
// the upper boundary of the loop, and the relevant index to call in the prog
// array.
typedef struct OffsetRange {
  u64 lower_offset1;
  u64 upper_offset1;
  // Fields {lower,upper}_offset2 may be used to specify an optional second range
  // of an interpreter function. This may be useful if the interpreter function
  // consists of two non-contiguous memory ranges, which may happen due to Hot/Cold
  // split compiler optimization
  u64 lower_offset2;
  u64 upper_offset2;
  u16 program_index; // The interpreter-specific program index to call.
} OffsetRange;

// System analysis work types. The values start from 1 so that a zeroed
// map entry never matches.
enum SystemAnalysisWork {
  SYS_ANALYSIS_READ_MEM  = 1,
  SYS_ANALYSIS_READ_TASK = 2,
};

// SystemAnalysis is the structure in system_analysis map
typedef struct SystemAnalysis {
  u32 type;
  u32 tid;
  u32 size;
  s32 err;
  u64 address;
  u8 code[128];
} SystemAnalysis;

// Event is the header for all events sent through the report_events
// perf event output channel (event_send_trigger).
typedef struct Event {
  u32 event_type; // EVENT_TYPE_xxx selector of event
} Event;

// UncoveredFileEvent is sent through report_events when a sampled PC hits
// STACK_DELTA_UNCOVERED for an executable not yet latched in StackDeltaMeta.
typedef struct UncoveredFileEvent {
  Event header;
  u32 pad;
  u64 exeID; // host.FileID of the executable with uncovered unwind gaps
} UncoveredFileEvent;

// Event types that notifications are sent for through event_send_trigger.
#define EVENT_TYPE_GENERIC_PID    1
#define EVENT_TYPE_UNCOVERED_FILE 2

// PID namespace translation modes.
enum PIDNamespaceTranslationMode {
  PID_NS_TRANSLATION_MODE_NONE      = 0,
  PID_NS_TRANSLATION_MODE_EXACT     = 1,
  PID_NS_TRANSLATION_MODE_RECURSIVE = 2,
};

// PIDNamespaceLayout contains kernel structure offsets used to translate PIDs from descendant
// namespaces.
typedef struct PIDNamespaceLayout {
  u32 task_thread_pid_offset;
  u32 pid_level_offset;
  u32 pid_numbers_offset;
  u32 upid_size;
  u32 upid_nr_offset;
  u32 upid_ns_offset;
  u32 pid_namespace_inum_offset;
} PIDNamespaceLayout;

// PIDPage represents the key of the eBPF map pid_page_to_mapping_info.
typedef struct PIDPage {
  u32 prefixLen; // Number of bits for pid and page that defines the
                 // longest prefix.

  __be32 pid;  // Unique ID of the process.
  __be64 page; // Address to a certain part of memory within PID.
} PIDPage;

// BIT_WIDTH_PID defines the number of bits used in the value pid of the PIDPage struct.
#define BIT_WIDTH_PID  32
// BIT_WIDTH_PAGE defines the number of bits used in the value page of the PIDPage struct.
#define BIT_WIDTH_PAGE 64

// Constants for accessing bitfields within HotSpot text_section_offset/file_id.
#define HS_TSID_IS_STUB_BIT       63
#define HS_TSID_HAS_FRAME_BIT     62
#define HS_TSID_STACK_DELTA_BIT   56
#define HS_TSID_STACK_DELTA_MASK  ((1UL << 6) - 1)
#define HS_TSID_STACK_DELTA_SCALE 8
#define HS_TSID_SEG_MAP_BIT       0
#define HS_TSID_SEG_MAP_MASK      ((1UL << 56) - 1)

// PIDPageMappingInfo represents the value of the eBPF map pid_page_to_mapping_info.
typedef struct PIDPageMappingInfo {
  u64 file_id; // Unique identifier for the executable file

  // Load bias (7 bytes) + unwinding program to use (1 byte, shifted 7 bytes to the left), encoded
  // in a u64. We can do so because the load bias is for userspace addresses, for which the most
  // significant byte is always 0 on relevant architectures. This encoding may have to be changed if
  // bias can be negative.
  u64 bias_and_unwind_program;
} PIDPageMappingInfo;

// Stored in file_id for the per-PID dummy pid_page_to_mapping_info entry.
#define PID_PAGE_MAPPING_INFO_FLAG_USES_ANONYMOUS_MAPPINGS (1ULL << 0)

// UNKNOWN_FILE indicates for unknown files.
#define UNKNOWN_FILE      0x0
// FUNC_TYPE_UNKNOWN indicates an unknown interpreted function.
#define FUNC_TYPE_UNKNOWN 0xfffffffffffffffe

// Avoid including all of arch/arm64/include/uapi/asm/ptrace.h by copying the
// actually used values.
#define PSR_MODE32_BIT 0x00000010
#define PSR_MODE_MASK  0x0000000f
#define PSR_MODE_EL0t  0x00000000

// THREAD_CTX_SCHEMA_TLSDESC defines the OTEP #4947 thread-local, a pointer to
// the thread context record.
#define THREAD_CTX_SCHEMA_TLSDESC 0
// THREAD_CTX_SCHEMA_NODEJS defines the otel_thread_ctx_nodejs_v1 thread-local,
// the discovery struct the record is reached from through the V8 heap.
#define THREAD_CTX_SCHEMA_NODEJS  1

// ThreadContextProcInfo is a container for the data needed to locate the
// thread context TLS variable of a process.
typedef struct ThreadContextProcInfo {
  TLSVarInfo tls;
  // One of THREAD_CTX_SCHEMA_*, selecting what the thread-local holds.
  u8 schema;
} ThreadContextProcInfo;
