// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"math/bits"
	"unsafe"

	"go.opentelemetry.io/ebpf-profiler/host"
	"go.opentelemetry.io/ebpf-profiler/internal/log"
	"go.opentelemetry.io/ebpf-profiler/interpreter"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfunsafe"
	"go.opentelemetry.io/ebpf-profiler/lpm"
	"go.opentelemetry.io/ebpf-profiler/metrics"
	sdtypes "go.opentelemetry.io/ebpf-profiler/nativeunwind/stackdeltatypes"
	pmebpf "go.opentelemetry.io/ebpf-profiler/processmanager/ebpfapi"
	"go.opentelemetry.io/ebpf-profiler/support"
	"go.opentelemetry.io/ebpf-profiler/util"
)

/*
#define TESTING_COREDUMP
#include <stdlib.h>
#include "../../support/ebpf/types.h"
#include "../../support/ebpf/extmaps.h"
*/
import "C"

// ebpfMapsCoredump implements the Stack Delta Manager and the Interpreter Manager
// required EbpfMaps interfaces to access the core dump.
type ebpfMapsCoredump struct {
	ctx *ebpfContext
}

var _ interpreter.EbpfHandler = &ebpfMapsCoredump{}

func (emc *ebpfMapsCoredump) RemoveReportedPID(libpf.PID) {
}

func (emc *ebpfMapsCoredump) CollectMetrics() []metrics.Metric {
	return []metrics.Metric{}
}

func (emc *ebpfMapsCoredump) UpdateInterpreterOffsets(ebpfProgIndex uint16,
	fileID host.FileID, offsetRanges []util.Range) error {
	key, value, err := pmebpf.InterpreterOffsetKeyValue(ebpfProgIndex, fileID, offsetRanges)
	if err != nil {
		return err
	}
	emc.ctx.addMap(unsafe.Pointer(&C.interpreter_offsets), C.u64(key), pfunsafe.FromPointer(&value))
	return nil
}

func (emc *ebpfMapsCoredump) DeleteInterpreterOffsets(fileID host.FileID) error {
	emc.ctx.delMap(unsafe.Pointer(&C.interpreter_offsets), C.u64(fileID))
	return nil
}

// leftoverInterpreterOffsets logs the entries left in interpreter_offsets and
// returns their count.
func (ec *ebpfContext) leftoverInterpreterOffsets() int {
	entries := ec.maps[unsafe.Pointer(&C.interpreter_offsets)]
	for key := range entries {
		log.Infof("interpreter_offsets entry left for file ID 0x%x", key)
	}
	return len(entries)
}

type procDataMap struct {
	name string
	ptr  unsafe.Pointer
	size C.int
}

var procDataMaps = map[libpf.InterpreterType]procDataMap{
	libpf.Perl:    {"perl_procs", unsafe.Pointer(&C.perl_procs), C.sizeof_PerlProcInfo},
	libpf.PHP:     {"php_procs", unsafe.Pointer(&C.php_procs), C.sizeof_PHPProcInfo},
	libpf.Python:  {"py_procs", unsafe.Pointer(&C.py_procs), C.sizeof_PyProcInfo},
	libpf.HotSpot: {"hotspot_procs", unsafe.Pointer(&C.hotspot_procs), C.sizeof_HotspotProcInfo},
	libpf.Ruby:    {"ruby_procs", unsafe.Pointer(&C.ruby_procs), C.sizeof_RubyProcInfo},
	libpf.V8:      {"v8_procs", unsafe.Pointer(&C.v8_procs), C.sizeof_V8ProcInfo},
	libpf.BEAM:    {"beam_procs", unsafe.Pointer(&C.beam_procs), C.sizeof_BEAMProcInfo},
	libpf.Go:      {"go_procs", unsafe.Pointer(&C.go_procs), C.sizeof_GoRuntimeOffsets},
	libpf.LuaJIT:  {"luajit_procs", unsafe.Pointer(&C.luajit_procs), C.sizeof_LuaJITProcInfo},
	libpf.ThreadContext: {"thread_context_procs", unsafe.Pointer(&C.thread_context_procs),
		C.sizeof_ThreadContextProcInfo},
}

func (emc *ebpfMapsCoredump) UpdateProcData(t libpf.InterpreterType, pid libpf.PID,
	ptr unsafe.Pointer) error {
	if m, ok := procDataMaps[t]; ok {
		emc.ctx.addMap(m.ptr, C.u32(pid), sliceBuffer(ptr, m.size))
	}
	return nil
}

func (emc *ebpfMapsCoredump) ProcDataSize(t libpf.InterpreterType) (int, error) {
	if m, ok := procDataMaps[t]; ok {
		return int(m.size), nil
	}
	return 0, fmt.Errorf("type %d is not supported", t)
}

func (emc *ebpfMapsCoredump) DeleteProcData(t libpf.InterpreterType, pid libpf.PID) error {
	if m, ok := procDataMaps[t]; ok {
		emc.ctx.delMap(m.ptr, C.u32(pid))
	}
	return nil
}

func (emc *ebpfMapsCoredump) UpdatePidInterpreterMapping(pid libpf.PID,
	prefix lpm.Prefix, interpreterProgram uint8, fileID host.FileID, bias uint64) error {
	ctx := emc.ctx
	// pid_page_to_mapping_info is a LPM trie and expects the pid and page
	// to be in big endian format.
	bePid := bits.ReverseBytes32(uint32(pid))
	bePage := bits.ReverseBytes64(prefix.Key)

	biasAndUnwindProgram, err := support.EncodeBiasAndUnwindProgram(bias, interpreterProgram)
	if err != nil {
		return err
	}

	cKey := C.PIDPage{
		prefixLen: C.u32(support.BitWidthPID + prefix.Length),
		pid:       C.u32(bePid),
		page:      C.u64(bePage),
	}

	cValue := C.malloc(C.sizeof_PIDPageMappingInfo)
	*(*C.PIDPageMappingInfo)(cValue) = C.PIDPageMappingInfo{
		file_id:                 C.u64(fileID),
		bias_and_unwind_program: C.u64(biasAndUnwindProgram),
	}

	ctx.pidToPageMapping[cKey] = cValue
	return nil
}

func (emc *ebpfMapsCoredump) DeletePidInterpreterMapping(pid libpf.PID,
	prefix lpm.Prefix) error {
	ctx := emc.ctx
	// pid_page_to_mapping_info is a LPM trie and expects the pid and page
	// to be in big endian format.
	bePid := bits.ReverseBytes32(uint32(pid))
	bePage := bits.ReverseBytes64(prefix.Key)

	cKey := C.PIDPage{
		prefixLen: C.u32(support.BitWidthPID + prefix.Length),
		pid:       C.u32(bePid),
		page:      C.u64(bePage),
	}

	if value, ok := ctx.pidToPageMapping[cKey]; ok {
		C.free(value)
		delete(ctx.pidToPageMapping, cKey)
	}

	return nil
}

// Stack delta management
func (emc *ebpfMapsCoredump) UpdateUnwindInfo(index uint16, info sdtypes.UnwindInfo) error {
	if index >= support.UnwindInfoMaxEntries {
		return fmt.Errorf("unwind info array full (%d/%d items)",
			index, support.UnwindInfoMaxEntries)
	}

	cmd := (*support.UnwindInfo)(unsafe.Add(emc.ctx.unwindInfoArray,
		uintptr(index)*C.sizeof_UnwindInfo))
	*cmd = info
	return nil
}

// Stack delta management
func (emc *ebpfMapsCoredump) UpdateExeIDToStackDeltas(fileID host.FileID,
	deltaArrays []pmebpf.StackDelta, pageDescs []pmebpf.StackDeltaPageDesc,
	firstPage uint64,
) (uint16, error) {
	ctx := emc.ctx
	entSize := int(C.sizeof_StackDeltaPair)
	numPairs := (len(deltaArrays) + 1) / 2
	deltas := C.malloc(C.size_t((len(pageDescs) + numPairs) * entSize))
	// The page descriptors precede the stack delta pairs.
	for index, desc := range pageDescs {
		entry := (*C.StackDeltaPageDesc)(unsafe.Add(deltas, uintptr(index*entSize)))
		*entry = C.StackDeltaPageDesc{
			firstPair:    C.u32(desc.FirstPair),
			numPairs:     C.u16(desc.NumPairs),
			fallbackInfo: C.u16(desc.FallbackInfo),
		}
	}
	base := len(pageDescs)
	for index, delta := range deltaArrays {
		pair := (*C.StackDeltaPair)(unsafe.Add(deltas, uintptr((base+index/2)*entSize)))
		if index%2 == 0 {
			pair.first = C.StackDelta{
				addrLow:    C.u16(delta.AddrLow),
				unwindInfo: C.u16(delta.UnwindInfo),
			}
		} else {
			pair.second = C.StackDelta{
				addrLow:    C.u16(delta.AddrLow),
				unwindInfo: C.u16(delta.UnwindInfo),
			}
		}
	}
	// The coredump framework has only one map because we don't have the kernel limitation
	// of requiring fixed size inner maps. Return StackDeltaBucketSmallest as fixed mapID.
	mapID := uint16(support.StackDeltaBucketSmallest)
	ctx.exeIDToStackDeltaMaps[C.u64(fileID)] = deltas
	meta := C.malloc(C.sizeof_StackDeltaMeta)
	*(*C.StackDeltaMeta)(meta) = C.StackDeltaMeta{
		firstPage: C.u32(firstPage),
		numPages:  C.u32(len(pageDescs)),
		mapID:     C.u32(mapID),
	}
	ctx.exeIDToStackDeltaMeta[C.u64(fileID)] = meta
	return mapID, nil
}

func (emc *ebpfMapsCoredump) DeleteExeIDToStackDeltas(fileID host.FileID,
	_ uint16) error {
	ctx := emc.ctx
	key := C.u64(fileID)
	if value, ok := ctx.exeIDToStackDeltaMaps[key]; ok {
		C.free(value)
		delete(ctx.exeIDToStackDeltaMaps, key)
	}
	if meta, ok := ctx.exeIDToStackDeltaMeta[key]; ok {
		C.free(meta)
		delete(ctx.exeIDToStackDeltaMeta, key)
	}
	return nil
}

func (emc *ebpfMapsCoredump) UpdatePidPageMappingInfo(pid libpf.PID, prefix lpm.Prefix,
	fileID, bias uint64) error {
	return emc.UpdatePidInterpreterMapping(pid, prefix, support.ProgUnwindNative,
		host.FileID(fileID), bias)
}

func (emc *ebpfMapsCoredump) DeletePidPageMappingInfo(pid libpf.PID, prefixes []lpm.Prefix) (uint64,
	error) {
	var deleted uint64
	for _, prefix := range prefixes {
		if err := emc.DeletePidInterpreterMapping(pid, prefix); err != nil {
			return deleted, err
		}
		deleted++
	}
	return deleted, nil
}

func (emc *ebpfMapsCoredump) SupportsGenericBatchOperations() bool {
	return false
}

func (emc *ebpfMapsCoredump) SupportsGenericBatchLookupAndDelete() bool {
	return false
}

func (emc *ebpfMapsCoredump) SupportsLPMTrieBatchOperations() bool {
	return false
}

func (ec *ebpfContext) checkPIDEntriesRemoved() error {
	n := len(ec.pidToPageMapping)
	for key, value := range ec.pidToPageMapping {
		info := (*C.PIDPageMappingInfo)(value)
		bias, prog := support.DecodeBiasAndUnwindProgram(uint64(info.bias_and_unwind_program))
		log.Infof("pid_page_to_mapping_info entry left: page=0x%x/%d prog=%d(%s) "+
			"file_id=0x%x bias=0x%x",
			bits.ReverseBytes64(uint64(key.page)),
			uint32(key.prefixLen)-support.BitWidthPID,
			prog, support.ProgName(prog), uint64(info.file_id), bias)
	}
	for _, m := range procDataMaps {
		for key := range ec.maps[m.ptr] {
			log.Infof("%s entry left for PID %v", m.name, key)
		}
		n += len(ec.maps[m.ptr])
	}
	if n > 0 {
		return fmt.Errorf("%d per-PID eBPF map entries left after process exit", n)
	}
	return nil
}
