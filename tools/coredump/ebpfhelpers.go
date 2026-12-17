// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

// This file contains Go functions exported to the C ebpf code. This needs to be
// in separate file:
// Using //export in a file places a restriction on the preamble: since it is copied
// into two different C output files, it must not contain any definitions, only
// declarations. If a file contains both definitions and declarations, then the two
// output files will produce duplicate symbols and the linker will fail. To avoid
// this, definitions must be placed in preambles in other files, or in C source files.

import (
	"math/bits"
	"unsafe"

	"golang.org/x/sys/unix"

	"go.opentelemetry.io/ebpf-profiler/internal/log"
	"go.opentelemetry.io/ebpf-profiler/support"
	"go.opentelemetry.io/ebpf-profiler/times"
)

/*
#define TESTING_COREDUMP
#include "../../support/ebpf/types.h"
#include "../../support/ebpf/extmaps.h"
*/
import "C"

//export __bpf_log
func __bpf_log(buf unsafe.Pointer, sz C.int) {
	log.Info(string(sliceBuffer(buf, sz)))
}

//export bpf_ktime_get_ns
func bpf_ktime_get_ns() C.u64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0
	}
	return C.u64(ts.Nano())
}

//export bpf_ktime_get_boot_ns
func bpf_ktime_get_boot_ns() C.u64 {
	return C.u64(times.GetKTime())
}

//export bpf_get_current_comm
func bpf_get_current_comm(buf unsafe.Pointer, sz C.int) C.int {
	copy(sliceBuffer(buf, sz), "comm")
	return 0
}

//export __bpf_probe_read_user
func __bpf_probe_read_user(id C.u64, buf unsafe.Pointer, sz C.int, ptr unsafe.Pointer) C.long {
	ctx := ebpfContextMap[id]
	dst := sliceBuffer(buf, sz)
	if _, err := ctx.remoteMemory.ReadAt(dst, int64(uintptr(ptr))); err != nil {
		return -1
	}
	return 0
}

//export __bpf_probe_read_user_with_test_fault
func __bpf_probe_read_user_with_test_fault(
	id C.u64, buf unsafe.Pointer, sz C.int, ptr unsafe.Pointer,
) C.long {
	ctx := ebpfContextMap[id]
	addr := uintptr(ptr)
	// Trace every call so coredump test authors can grep the test output to
	// pick a candidate address (e.g. the 192-byte read of a PyCodeObject) when
	// constructing a fault-injection test case.
	log.Debugf("bpf_probe_read_user_with_test_fault: sz=%d ptr=0x%x", int(sz), addr)
	if _, ok := ctx.faultAddresses[addr]; ok {
		// This log line stays at Info level so it's visible in CI when a
		// fault-injection test actually exercises the recovery path.
		log.Infof("bpf_probe_read_user_with_test_fault: injecting fault at 0x%x (sz=%d)",
			addr, int(sz))
		ctx.faultAddresses[addr]++
		return -1
	}
	dst := sliceBuffer(buf, sz)
	if _, err := ctx.remoteMemory.ReadAt(dst, int64(addr)); err != nil {
		return -1
	}
	return 0
}

// stackDeltaInnerMap is a special map returned to C code to indicate that
// we are accessing the inner map of exe_id_to_stack_deltas.
var stackDeltaInnerMap = C.malloc(1)

//export __bpf_map_lookup_elem
func __bpf_map_lookup_elem(id C.u64, mapdef unsafe.Pointer, keyptr unsafe.Pointer) unsafe.Pointer {
	ctx := ebpfContextMap[id]
	switch mapdef {
	case unsafe.Pointer(&C.pid_page_to_mapping_info):
		key := (*C.PIDPage)(keyptr)
		for key.prefixLen >= support.BitWidthPID {
			if val, ok := ctx.pidToPageMapping[*key]; ok {
				return val
			}
			key.prefixLen--
			shiftBits := support.BitWidthPID + support.BitWidthPage - key.prefixLen
			mask := uint64(0xffffffffffffffff) << shiftBits
			key.page &= C.u64(bits.ReverseBytes64(mask))
		}
	case unsafe.Pointer(&C.per_cpu_records):
		return ctx.perCPURecord
	case unsafe.Pointer(&C.interpreter_offsets):
		if innerMap, ok := ctx.maps[mapdef]; ok {
			if val, ok := innerMap[*(*C.u64)(keyptr)]; ok {
				return val
			}
		}
	case unsafe.Pointer(&C.beam_procs), unsafe.Pointer(&C.perl_procs),
		unsafe.Pointer(&C.php_procs), unsafe.Pointer(&C.py_procs),
		unsafe.Pointer(&C.hotspot_procs), unsafe.Pointer(&C.ruby_procs),
		unsafe.Pointer(&C.v8_procs), unsafe.Pointer(&C.go_procs),
		unsafe.Pointer(&C.thread_context_procs):
		if innerMap, ok := ctx.maps[mapdef]; ok {
			if val, ok := innerMap[*(*C.u32)(keyptr)]; ok {
				return val
			}
		}
        case unsafe.Pointer(&C.exe_id_to_stack_deltas):
                fileID := *(*C.u64)(keyptr)
                if _, ok := ctx.exeIDToStackDeltaMaps[fileID]; !ok {
                        return nil
                }
                ctx.stackDeltaFileID = fileID
                return stackDeltaInnerMap
		return stackDeltaInnerMap
	case unsafe.Pointer(&C.unwind_info_array):
		key := uintptr(*(*C.u32)(keyptr))
		return unsafe.Add(ctx.unwindInfoArray, key*C.sizeof_UnwindInfo)
	case stackDeltaInnerMap:
		key := uintptr(*(*C.u32)(keyptr))
		if deltas, ok := ctx.exeIDToStackDeltaMaps[ctx.stackDeltaFileID]; ok {
			return unsafe.Add(deltas, key*C.sizeof_StackDeltaPair)
		}
	}
	return unsafe.Pointer(uintptr(0))
}

//export __bpf_copy_frame
func __bpf_copy_frame(id C.u64, trace *C.Trace) C.long {
	ctx := ebpfContextMap[id]
	if trace.kernel_frame_end != 0 {
		log.Errorf("coredump trace unexpectedly has kernel_frame_end %d", trace.kernel_frame_end)
		return -1
	}
	// Copy the raw record the eBPF send_trace would hand to the ring
	// buffer.
	sz := unsafe.Offsetof(trace.variable_data) + uintptr(trace.variable_data_end)
	ctx.traceBuf = append(ctx.traceBuf[:0], sliceBuffer(unsafe.Pointer(trace), C.int(sz))...)
	return 0
}
