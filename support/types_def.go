//go:build ignore

// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package support // import "go.opentelemetry.io/ebpf-profiler/support"

import (
	"go.opentelemetry.io/ebpf-profiler/metrics"
)

/*
#include "./ebpf/types.h"
#include "./ebpf/usdt_defs.h"
#include "./ebpf/frametypes.h"
#include "./ebpf/v8_tracer.h"
#include "./ebpf/nodejs_thread_context_defs.h"
#include "./ebpf/luajit.h"
*/
import "C"

const (
	FrameMarkerUnknown = C.FRAME_MARKER_UNKNOWN
	FrameMarkerPython  = C.FRAME_MARKER_PYTHON
	FrameMarkerNative  = C.FRAME_MARKER_NATIVE
	FrameMarkerPHP     = C.FRAME_MARKER_PHP
	FrameMarkerPHPJIT  = C.FRAME_MARKER_PHP_JIT
	FrameMarkerKernel  = C.FRAME_MARKER_KERNEL
	FrameMarkerHotSpot = C.FRAME_MARKER_HOTSPOT
	FrameMarkerRuby    = C.FRAME_MARKER_RUBY
	FrameMarkerPerl    = C.FRAME_MARKER_PERL
	FrameMarkerV8      = C.FRAME_MARKER_V8
	FrameMarkerDotnet  = C.FRAME_MARKER_DOTNET
	FrameMarkerLuaJIT  = C.FRAME_MARKER_LUAJIT
	FrameMarkerBEAM    = C.FRAME_MARKER_BEAM
	FrameMarkerGo      = C.FRAME_MARKER_GO
	FrameMarkerCUDA    = C.FRAME_MARKER_CUDA
)

const (
	FrameFlagError         = C.FRAME_FLAG_ERROR
	FrameFlagReturnAddress = C.FRAME_FLAG_RETURN_ADDRESS
	FrameFlagPidSpecific   = C.FRAME_FLAG_PID_SPECIFIC
)

// ProbeOwnedTag is the btf_decl_tag of maps that probes create themselves.
const ProbeOwnedTag = C.PROBE_OWNED_TAG

const (
	ProgUnwindStop     = C.PROG_UNWIND_STOP
	ProgUnwindNative   = C.PROG_UNWIND_NATIVE
	ProgUnwindHotspot  = C.PROG_UNWIND_HOTSPOT
	ProgUnwindPython   = C.PROG_UNWIND_PYTHON
	ProgUnwindPHP      = C.PROG_UNWIND_PHP
	ProgUnwindRuby     = C.PROG_UNWIND_RUBY
	ProgUnwindPerl     = C.PROG_UNWIND_PERL
	ProgUnwindV8       = C.PROG_UNWIND_V8
	ProgUnwindDotnet   = C.PROG_UNWIND_DOTNET
	ProgUnwindDotnet10 = C.PROG_UNWIND_DOTNET10
	ProgUnwindBEAM     = C.PROG_UNWIND_BEAM
	ProgUnwindLuaJIT   = C.PROG_UNWIND_LUAJIT
)

const (
	DeltaCommandFlag       = C.STACK_DELTA_COMMAND_FLAG
	DeltaIndexExtendedFlag = C.STACK_DELTA_INDEX_EXTENDED_FLAG
)

const (
	EventTypeGenericPID    = C.EVENT_TYPE_GENERIC_PID
	EventTypeUncoveredFile = C.EVENT_TYPE_UNCOVERED_FILE
)

const (
	SysAnalysisReadMem  = C.SYS_ANALYSIS_READ_MEM
	SysAnalysisReadTask = C.SYS_ANALYSIS_READ_TASK
)

const (
	MetricIDBeginCumulative = C.metricID_BeginCumulative
)

const (
	BitWidthPID  = C.BIT_WIDTH_PID
	BitWidthPage = C.BIT_WIDTH_PAGE
)

const (
	USDTMaxArguments = C.USDT_MAX_ARGUMENTS

	USDTArgumentConstant            uint8 = C.USDT_ARGUMENT_CONSTANT
	USDTArgumentRegister            uint8 = C.USDT_ARGUMENT_REGISTER
	USDTArgumentRegisterDereference uint8 = C.USDT_ARGUMENT_REGISTER_DEREFERENCE

	USDTAMD64PtRegsRAXOffset uint16 = C.USDT_AMD64_PT_REGS_RAX_OFFSET
	USDTAMD64PtRegsRBXOffset uint16 = C.USDT_AMD64_PT_REGS_RBX_OFFSET
	USDTAMD64PtRegsRCXOffset uint16 = C.USDT_AMD64_PT_REGS_RCX_OFFSET
	USDTAMD64PtRegsRDXOffset uint16 = C.USDT_AMD64_PT_REGS_RDX_OFFSET
	USDTAMD64PtRegsRSIOffset uint16 = C.USDT_AMD64_PT_REGS_RSI_OFFSET
	USDTAMD64PtRegsRDIOffset uint16 = C.USDT_AMD64_PT_REGS_RDI_OFFSET
	USDTAMD64PtRegsRBPOffset uint16 = C.USDT_AMD64_PT_REGS_RBP_OFFSET
	USDTAMD64PtRegsRSPOffset uint16 = C.USDT_AMD64_PT_REGS_RSP_OFFSET
	USDTAMD64PtRegsR8Offset  uint16 = C.USDT_AMD64_PT_REGS_R8_OFFSET
	USDTAMD64PtRegsR9Offset  uint16 = C.USDT_AMD64_PT_REGS_R9_OFFSET
	USDTAMD64PtRegsR10Offset uint16 = C.USDT_AMD64_PT_REGS_R10_OFFSET
	USDTAMD64PtRegsR11Offset uint16 = C.USDT_AMD64_PT_REGS_R11_OFFSET
	USDTAMD64PtRegsR12Offset uint16 = C.USDT_AMD64_PT_REGS_R12_OFFSET
	USDTAMD64PtRegsR13Offset uint16 = C.USDT_AMD64_PT_REGS_R13_OFFSET
	USDTAMD64PtRegsR14Offset uint16 = C.USDT_AMD64_PT_REGS_R14_OFFSET
	USDTAMD64PtRegsR15Offset uint16 = C.USDT_AMD64_PT_REGS_R15_OFFSET
	USDTAMD64PtRegsRIPOffset uint16 = C.USDT_AMD64_PT_REGS_RIP_OFFSET

	USDTARM64PtRegsX0Offset     uint16 = C.USDT_ARM64_PT_REGS_X0_OFFSET
	USDTARM64PtRegsRegisterSize uint16 = C.USDT_ARM64_PT_REGS_REGISTER_SIZE
	USDTARM64PtRegsSPOffset     uint16 = C.USDT_ARM64_PT_REGS_SP_OFFSET
	USDTARM64PtRegsPCOffset     uint16 = C.USDT_ARM64_PT_REGS_PC_OFFSET
)

const (
	// StackDeltaPage[Bits|Mask] determine the paging size of stack delta map information
	StackDeltaPageBits = C.STACK_DELTA_PAGE_BITS
	StackDeltaPageMask = C.STACK_DELTA_PAGE_MASK
)

const (
	HSTSIDIsStubBit       = C.HS_TSID_IS_STUB_BIT
	HSTSIDHasFrameBit     = C.HS_TSID_HAS_FRAME_BIT
	HSTSIDStackDeltaBit   = C.HS_TSID_STACK_DELTA_BIT
	HSTSIDStackDeltaMask  = C.HS_TSID_STACK_DELTA_MASK
	HSTSIDStackDeltaScale = C.HS_TSID_STACK_DELTA_SCALE
	HSTSIDSegMapBit       = C.HS_TSID_SEG_MAP_BIT
	HSTSIDSegMapMask      = C.HS_TSID_SEG_MAP_MASK
)

type SpanID C.SpanID
type TraceID C.TraceID
type Event C.Event
type UncoveredFileEvent C.UncoveredFileEvent
type GolangLabel C.GolangLabel
type OffsetRange C.OffsetRange
type PIDPage C.PIDPage
type PIDPageMappingInfo C.PIDPageMappingInfo
type PIDNamespaceLayout C.PIDNamespaceLayout
type USDTArgumentSpec C.USDTArgumentSpec
type USDTSpec C.USDTSpec
type USDTSpecKey C.USDTSpecKey
type StackDelta C.StackDelta
type StackDeltaPair C.StackDeltaPair
type StackDeltaMeta C.StackDeltaMeta
type StackDeltaPageDesc C.StackDeltaPageDesc
type StackDeltaRule C.StackDeltaRule
type SystemAnalysis C.SystemAnalysis
type TSDInfo C.TSDInfo
type TLSVarInfo C.TLSVarInfo
type Trace C.Trace
type StackDeltaExtRule C.StackDeltaExtRule

type BEAMProcInfo C.BEAMProcInfo
type GoRuntimeOffsets C.GoRuntimeOffsets
type HotspotProcInfo C.HotspotProcInfo
type PHPProcInfo C.PHPProcInfo
type PerlProcInfo C.PerlProcInfo
type PyProcInfo C.PyProcInfo
type RubyProcInfo C.RubyProcInfo
type ThreadContextProcInfo C.ThreadContextProcInfo
type V8ProcInfo C.V8ProcInfo

const (
	Sizeof_StackDelta    = C.sizeof_StackDelta
	Sizeof_TraceHeader   = C.sizeof_Trace
	Sizeof_TraceWithData = C.sizeof_Trace + C.sizeof_TraceData
	Sizeof_GolangLabel   = C.sizeof_GolangLabel
	Sizeof_NodeThreadCtx = C.sizeof_NodeThreadCtx

	sizeof_PHPProcInfo           = C.sizeof_PHPProcInfo
	sizeof_RubyProcInfo          = C.sizeof_RubyProcInfo
	sizeof_ThreadContextProcInfo = C.sizeof_ThreadContextProcInfo
)

const (
	// ThreadContextProcInfo schema values from the C header file
	ThreadCtxSchemaTLSDesc uint8 = C.THREAD_CTX_SCHEMA_TLSDESC
	ThreadCtxSchemaNodeJS  uint8 = C.THREAD_CTX_SCHEMA_NODEJS
)

const (
	// Unwind register base values from the C header file
	UnwindRegInvalid uint8 = C.UNWIND_REG_INVALID
	UnwindRegCfa     uint8 = C.UNWIND_REG_CFA
	UnwindRegPc      uint8 = C.UNWIND_REG_PC
	UnwindRegSp      uint8 = C.UNWIND_REG_SP
	UnwindRegFp      uint8 = C.UNWIND_REG_FP
	UnwindRegLr      uint8 = C.UNWIND_REG_LR
	UnwindRegX86RAX  uint8 = C.UNWIND_REG_X86_RAX
	UnwindRegX86R9   uint8 = C.UNWIND_REG_X86_R9
	UnwindRegX86R11  uint8 = C.UNWIND_REG_X86_R11
	UnwindRegX86R13  uint8 = C.UNWIND_REG_X86_R13
	UnwindRegX86R15  uint8 = C.UNWIND_REG_X86_R15
	UnwindRegX86RDI  uint8 = C.UNWIND_REG_X86_RDI
	UnwindRegX86R8   uint8 = C.UNWIND_REG_X86_R8

	// UnwindFlag values from the C header file
	UnwindFlagCommand  uint8 = C.UNWIND_FLAG_COMMAND
	UnwindFlagFrame    uint8 = C.UNWIND_FLAG_FRAME
	UnwindFlagLeafOnly uint8 = C.UNWIND_FLAG_LEAF_ONLY
	UnwindFlagDerefCfa uint8 = C.UNWIND_FLAG_DEREF_CFA

	// DeltaRule flags from the C header file
	DeltaRuleBaseFP uint8 = C.STACK_DELTA_RULE_BASE_FP
	DeltaRuleFrame  uint8 = C.STACK_DELTA_RULE_FRAME
	DeltaRuleRALR   uint8 = C.STACK_DELTA_RULE_RA_LR

	DeltaMergeNegative uint8 = C.STACK_DELTA_MERGE_NEGATIVE

	// UnwindCommands from the C header file
	UnwindCommandInvalid      int32 = C.UNWIND_COMMAND_INVALID
	UnwindCommandStop         int32 = C.UNWIND_COMMAND_STOP
	UnwindCommandPLT          int32 = C.UNWIND_COMMAND_PLT
	UnwindCommandSignal       int32 = C.UNWIND_COMMAND_SIGNAL
	UnwindCommandFramePointer int32 = C.UNWIND_COMMAND_FRAME_POINTER
	UnwindCommandGoAsmcgocall int32 = C.UNWIND_COMMAND_GO_ASMCGOCALL
	UnwindCommandGoMorestack  int32 = C.UNWIND_COMMAND_GO_MORESTACK
	UnwindCommandUncovered    int32 = C.UNWIND_COMMAND_UNCOVERED

	// UnwindDeref handling from the C header file
	UnwindDerefMask       int32 = C.UNWIND_DEREF_MASK
	UnwindDerefMultiplier int32 = C.UNWIND_DEREF_MULTIPLIER
)

const (
	// Hotspot specific
	FrameHotspotStub        = C.FRAME_HOTSPOT_STUB
	FrameHotspotVtable      = C.FRAME_HOTSPOT_VTABLE
	FrameHotspotInterpreter = C.FRAME_HOTSPOT_INTERPRETER
	FrameHotspotNative      = C.FRAME_HOTSPOT_NATIVE

	// V8 specific
	V8SmiTag            = C.V8_SmiTag
	V8SmiTagMask        = C.V8_SmiTagMask
	V8SmiTagShift       = C.V8_SmiTagShift
	V8SmiValueShift     = C.V8_SmiValueShift
	V8HeapObjectTag     = C.V8_HeapObjectTag
	V8HeapObjectTagMask = C.V8_HeapObjectTagMask

	V8FpContextSize = C.V8_FP_CONTEXT_SIZE

	V8FrameTypeMarker     = C.V8_FRAME_TYPE_MARKER
	V8FrameTypeByteCode   = C.V8_FRAME_TYPE_BYTECODE
	V8FrameTypeNativeSFI  = C.V8_FRAME_TYPE_NATIVE_SFI
	V8FrameTypeNativeCode = C.V8_FRAME_TYPE_NATIVE_CODE
	V8FrameTypeMask       = C.V8_FRAME_TYPE_MASK

	V8DataDeltaMask     = C.V8_DATA_DELTA_MASK
	V8DataCodeKindShift = C.V8_DATA_CODE_KIND_SHIFT
	V8DataCodeKindMask  = C.V8_DATA_CODE_KIND_MASK

	NodeTCTaggedSize       = C.NODE_TC_TAGGED_SIZE
	NodeTCJSMapTableOffset = C.NODE_TC_JSMAP_TABLE_OFFSET
	NodeTCFixedArrayHeader = C.NODE_TC_FIXED_ARRAY_HEADER
	NodeTCHashCounts       = C.NODE_TC_HASH_COUNTS
	NodeTCHashEntrySize    = C.NODE_TC_HASH_ENTRY_SIZE
	NodeTCHashLoadFactor   = C.NODE_TC_HASH_LOAD_FACTOR
	NodeTCMaxChain         = C.NODE_TC_MAX_CHAIN
	NodeTCTestNone         = C.NODE_TC_TEST_NONE
	NodeTCTestExpected     = C.NODE_TC_TEST_EXPECTED
	NodeTCTestOther        = C.NODE_TC_TEST_OTHER

	RubyFrameTypeNone     = C.RUBY_FRAME_TYPE_NONE
	RubyFrameTypeCmeIseq  = C.RUBY_FRAME_TYPE_CME_ISEQ
	RubyFrameTypeCmeCfunc = C.RUBY_FRAME_TYPE_CME_CFUNC
	RubyFrameTypeIseq     = C.RUBY_FRAME_TYPE_ISEQ
	RubyFrameTypeGc       = C.RUBY_FRAME_TYPE_GC
	RubyFrameTypeJit      = C.RUBY_FRAME_TYPE_JIT

	LJCframeSpaceX86 = C.LUAJIT_CFRAME_SPACE_X86_64
	LJCframeSpaceArm = C.LUAJIT_CFRAME_SPACE_AARCH64
	LJJitMarker      = C.LUAJIT_JIT_MARKER
)

var MetricsTranslation = []metrics.MetricID{
	C.metricID_UnwindCallInterpreter:                      metrics.IDUnwindCallInterpreter,
	C.metricID_UnwindErrZeroPC:                            metrics.IDUnwindErrZeroPC,
	C.metricID_UnwindErrStackLengthExceeded:               metrics.IDUnwindErrStackLengthExceeded,
	C.metricID_UnwindErrBadTSDAddr:                        metrics.IDUnwindErrBadTLSAddr,
	C.metricID_UnwindErrBadTPBaseAddr:                     metrics.IDUnwindErrBadTPBaseAddr,
	C.metricID_UnwindNativeAttempts:                       metrics.IDUnwindNativeAttempts,
	C.metricID_UnwindNativeFrames:                         metrics.IDUnwindNativeFrames,
	C.metricID_UnwindNativeStackDeltaStop:                 metrics.IDUnwindNativeStackDeltaStop,
	C.metricID_UnwindNativeErrLookupTextSection:           metrics.IDUnwindNativeErrLookupTextSection,
	C.metricID_UnwindNativeErrLookupIterations:            metrics.IDUnwindNativeErrLookupIterations,
	C.metricID_UnwindNativeErrLookupRange:                 metrics.IDUnwindNativeErrLookupRange,
	C.metricID_UnwindNativeErrKernelAddress:               metrics.IDUnwindNativeErrKernelAddress,
	C.metricID_UnwindNativeErrWrongTextSection:            metrics.IDUnwindNativeErrWrongTextSection,
	C.metricID_UnwindNativeErrPCRead:                      metrics.IDUnwindNativeErrPCRead,
	C.metricID_UnwindPythonAttempts:                       metrics.IDUnwindPythonAttempts,
	C.metricID_UnwindPythonFrames:                         metrics.IDUnwindPythonFrames,
	C.metricID_UnwindPythonErrBadPyThreadStateCurrentAddr: metrics.IDUnwindPythonErrBadPyThreadStateCurrentAddr,
	C.metricID_UnwindPythonErrZeroThreadState:             metrics.IDUnwindPythonErrZeroThreadState,
	C.metricID_UnwindPythonErrBadThreadStateFrameAddr:     metrics.IDUnwindPythonErrBadThreadStateFrameAddr,
	C.metricID_UnwindPythonZeroFrameCodeObject:            metrics.IDUnwindPythonZeroFrameCodeObject,
	C.metricID_UnwindPythonErrBadCodeObjectArgCountAddr:   metrics.IDUnwindPythonErrBadCodeObjectArgCountAddr,
	C.metricID_UnwindNativeErrStackDeltaInvalid:           metrics.IDUnwindNativeErrStackDeltaInvalid,
	C.metricID_ErrEmptyStack:                              metrics.IDErrEmptyStack,
	C.metricID_UnwindHotspotAttempts:                      metrics.IDUnwindHotspotAttempts,
	C.metricID_UnwindHotspotFrames:                        metrics.IDUnwindHotspotFrames,
	C.metricID_UnwindHotspotErrNoCodeblob:                 metrics.IDUnwindHotspotErrNoCodeblob,
	C.metricID_UnwindHotspotErrInvalidCodeblob:            metrics.IDUnwindHotspotErrInvalidCodeblob,
	C.metricID_UnwindHotspotErrInterpreterFP:              metrics.IDUnwindHotspotErrInterpreterFP,
	C.metricID_UnwindHotspotErrLrUnwindingMidTrace:        metrics.IDUnwindHotspotErrLrUnwindingMidTrace,
	C.metricID_UnwindHotspotUnsupportedFrameSize:          metrics.IDHotspotUnsupportedFrameSize,
	C.metricID_UnwindNativeSmallPC:                        metrics.IDUnwindNativeSmallPC,
	C.metricID_UnwindNativeErrLookupStackDeltaInnerMap:    metrics.IDUnwindNativeErrLookupStackDeltaInnerMap,
	C.metricID_ErrBPFCurrentComm:                          metrics.IDErrBPFCurrentComm,
	C.metricID_UnwindPHPAttempts:                          metrics.IDUnwindPHPAttempts,
	C.metricID_UnwindPHPFrames:                            metrics.IDUnwindPHPFrames,
	C.metricID_UnwindPHPErrBadCurrentExecuteData:          metrics.IDUnwindPHPErrBadCurrentExecuteData,
	C.metricID_UnwindPHPErrBadZendExecuteData:             metrics.IDUnwindPHPErrBadZendExecuteData,
	C.metricID_UnwindPHPErrBadZendFunction:                metrics.IDUnwindPHPErrBadZendFunction,
	C.metricID_UnwindPHPErrBadZendOpline:                  metrics.IDUnwindPHPErrBadZendOpline,
	C.metricID_UnwindRubyAttempts:                         metrics.IDUnwindRubyAttempts,
	C.metricID_UnwindRubyFrames:                           metrics.IDUnwindRubyFrames,
	C.metricID_UnwindPerlAttempts:                         metrics.IDUnwindPerlAttempts,
	C.metricID_UnwindPerlFrames:                           metrics.IDUnwindPerlFrames,
	C.metricID_UnwindPerlTSD:                              metrics.IDUnwindPerlTLS,
	C.metricID_UnwindPerlReadStackInfo:                    metrics.IDUnwindPerlReadStackInfo,
	C.metricID_UnwindPerlReadContextStackEntry:            metrics.IDUnwindPerlReadContextStackEntry,
	C.metricID_UnwindPerlResolveEGV:                       metrics.IDUnwindPerlResolveEGV,
	C.metricID_UnwindHotspotErrInvalidRA:                  metrics.IDUnwindHotspotErrInvalidRA,
	C.metricID_UnwindV8Attempts:                           metrics.IDUnwindV8Attempts,
	C.metricID_UnwindV8Frames:                             metrics.IDUnwindV8Frames,
	C.metricID_UnwindV8ErrBadFP:                           metrics.IDUnwindV8ErrBadFP,
	C.metricID_UnwindV8ErrBadJSFunc:                       metrics.IDUnwindV8ErrBadJSFunc,
	C.metricID_UnwindV8ErrBadCode:                         metrics.IDUnwindV8ErrBadCode,
	C.metricID_ReportedPIDsErr:                            metrics.IDReportedPIDsErr,
	C.metricID_PIDEventsErr:                               metrics.IDPIDEventsErr,
	C.metricID_UnwindNativeLr0:                            metrics.IDUnwindNativeLr0,
	C.metricID_NumProcNew:                                 metrics.IDNumProcNew,
	C.metricID_NumProcExit:                                metrics.IDNumProcExit,
	C.metricID_NumUnknownPC:                               metrics.IDNumUnknownPC,
	C.metricID_NumGenericPID:                              metrics.IDNumGenericPID,
	C.metricID_UnwindPythonErrBadCFrameFrameAddr:          metrics.IDUnwindPythonErrBadCFrameFrameAddr,
	C.metricID_MaxTailCalls:                               metrics.IDMaxTailCalls,
	C.metricID_UnwindPythonErrNoProcInfo:                  metrics.IDUnwindPythonErrNoProcInfo,
	C.metricID_UnwindPythonErrBadAutoTlsKeyAddr:           metrics.IDUnwindPythonErrBadAutoTlsKeyAddr,
	C.metricID_UnwindPythonErrReadThreadStateAddr:         metrics.IDUnwindPythonErrReadThreadStateAddr,
	C.metricID_UnwindPythonErrReadTsdBase:                 metrics.IDUnwindPythonErrReadTsdBase,
	C.metricID_UnwindRubyErrNoProcInfo:                    metrics.IDUnwindRubyErrNoProcInfo,
	C.metricID_UnwindRubyErrReadStackPtr:                  metrics.IDUnwindRubyErrReadStackPtr,
	C.metricID_UnwindRubyErrReadStackSize:                 metrics.IDUnwindRubyErrReadStackSize,
	C.metricID_UnwindRubyErrReadCfp:                       metrics.IDUnwindRubyErrReadCfp,
	C.metricID_UnwindRubyErrReadEp:                        metrics.IDUnwindRubyErrReadEp,
	C.metricID_UnwindRubyErrReadIseqBody:                  metrics.IDUnwindRubyErrReadIseqBody,
	C.metricID_UnwindNativeErrLrUnwindingMidTrace:         metrics.IDUnwindNativeErrLrUnwindingMidTrace,
	C.metricID_UnwindNativeErrReadKernelModeRegs:          metrics.IDUnwindNativeErrReadKernelModeRegs,
	C.metricID_UnwindNativeErrChaseIrqStackLink:           metrics.IDUnwindNativeErrChaseIrqStackLink,
	C.metricID_UnwindV8ErrNoProcInfo:                      metrics.IDUnwindV8ErrNoProcInfo,
	C.metricID_UnwindNativeErrBadUnwindInfoIndex:          metrics.IDUnwindNativeErrBadUnwindInfoIndex,
	C.metricID_UnwindDotnetAttempts:                       metrics.IDUnwindDotnetAttempts,
	C.metricID_UnwindDotnetFrames:                         metrics.IDUnwindDotnetFrames,
	C.metricID_UnwindDotnetErrBadFP:                       metrics.IDUnwindDotnetErrBadFP,
	C.metricID_UnwindDotnetErrCodeHeader:                  metrics.IDUnwindDotnetErrCodeHeader,
	C.metricID_UnwindDotnetErrCodeTooLarge:                metrics.IDUnwindDotnetErrCodeTooLarge,
	C.metricID_UnwindRubyErrInvalidIseq:                   metrics.IDUnwindRubyErrInvalidIseq,
	C.metricID_UnwindRubyErrReadMethodDef:                 metrics.IDUnwindRubyErrReadMethodDef,
	C.metricID_UnwindRubyErrReadMethodType:                metrics.IDUnwindRubyErrReadMethodType,
	C.metricID_UnwindRubyErrReadSvar:                      metrics.IDUnwindRubyErrReadSvar,
	C.metricID_UnwindRubyErrReadRbasicFlags:               metrics.IDUnwindRubyErrReadRbasicFlags,
	C.metricID_UnwindRubyErrCmeMaxEp:                      metrics.IDUnwindRubyErrCmeMaxEp,
	C.metricID_UnwindErrBadDTVRead:                        metrics.IDUnwindErrBadDTVRead,
	C.metricID_BPFRingbufOutputErr:                        metrics.IDBPFRingbufOutputErr,
	C.metricID_UnwindNativeErrNoVMA:                       metrics.IDUnwindNativeErrNoVMA,
	C.metricID_UnwindNativeErrUnsupportedAnonymousMapping: metrics.IDUnwindNativeErrUnsupportedAnonymousMapping,
	C.metricID_UnwindNativeErrNonExecutableVMA:            metrics.IDUnwindNativeErrNonExecutableVMA,
	C.metricID_UnwindLuaJITAttempts:                       metrics.IDUnwindLuaJITAttempts,
	C.metricID_UnwindLuaJITErrNoProcInfo:                  metrics.IDUnwindLuaJITErrNoProcInfo,
	C.metricID_SamplesSkippedProcessTooNew:                metrics.IDSamplesSkippedProcessTooNew,
	C.metricID_NumSyncsFromPrctl:                          metrics.IDNumSyncsFromPrctl,
	C.metricID_NumPriorityEventDeferred:                   metrics.IDNumPriorityEventDeferred,
	C.metricID_UnwindGoAsmcgocallAttempts:                 metrics.IDUnwindGoAsmcgocallAttempts,
	C.metricID_UnwindGoAsmcgocallSuccess:                  metrics.IDUnwindGoAsmcgocallSuccess,
	C.metricID_UnwindGoAsmcgocallUnwindFailure:            metrics.IDUnwindGoAsmcgocallUnwindFailure,
	C.metricID_UnwindThreadContextErrReadTlsPtr:           metrics.IDUnwindThreadContextErrReadTlsPtr,
	C.metricID_UnwindThreadContextErrReadThreadCtxBuf:     metrics.IDUnwindThreadContextErrReadThreadCtxBuf,
	C.metricID_UnwindThreadContextReadSuccesses:           metrics.IDUnwindThreadContextReadSuccesses,
	C.metricID_UnwindThreadContextAttrsTruncated:          metrics.IDUnwindThreadContextAttrsTruncated,
	C.metricID_NestedEventDrop:                            metrics.IDNestedEventDrop,
	C.metricID_UnwindThreadContextNodeErrRead:             metrics.IDUnwindThreadContextNodeErrRead,
	C.metricID_UnwindThreadContextNodeErrInvalid:          metrics.IDUnwindThreadContextNodeErrInvalid,
	C.metricID_UnwindNativeErrStackDeltaUncovered:         metrics.IDUnwindNativeErrStackDeltaUncovered,
}
