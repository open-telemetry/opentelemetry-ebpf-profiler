// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"debug/elf"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"sync"
	"time"
	"unsafe"

	"go.opentelemetry.io/ebpf-profiler/interpreter/interpreterconfig"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/nativeunwind/elfunwindinfo"
	"go.opentelemetry.io/ebpf-profiler/process"
	pm "go.opentelemetry.io/ebpf-profiler/processmanager"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
)

// #include <stdlib.h>
// #include "../../support/ebpf/types.h"
// int unwind_traces(u64 id, int debug, u64 tp_base, void *ctx);
// void initialize_rodata_variables(u64 new_inv_pac_mask, int new_ruby_skip_native_resume, u16 origin_id);
import "C"

// sliceBuffer creates a Go slice from C buffer
func sliceBuffer(buf unsafe.Pointer, sz C.int) []byte {
	return unsafe.Slice((*byte)(buf), int(sz))
}

func generateErrorMap() (map[libpf.AddressOrLineno]string, error) {
	file, err := os.Open("../errors-codegen/errors.json")
	if err != nil {
		return nil, fmt.Errorf("failed to open errors.json: %w", err)
	}

	type JSONError struct {
		ID   uint64 `json:"id"`
		Name string `json:"name"`
	}

	var errors []JSONError
	if err = json.NewDecoder(file).Decode(&errors); err != nil {
		return nil, fmt.Errorf("failed to parse errors.json: %w", err)
	}

	out := make(map[libpf.AddressOrLineno]string, len(errors))
	for _, item := range errors {
		out[libpf.AddressOrLineno(item.ID)] = item.Name
	}

	return out, nil
}

var errorMap = sync.OnceValues(generateErrorMap)

func formatFrame(frame *libpf.Frame) (string, error) {
	if frame.Type.IsError() {
		errMap, err := errorMap()
		if err != nil {
			return "", fmt.Errorf("unable to construct error map: %v", err)
		}
		errName, ok := errMap[frame.AddressOrLineno]
		if !ok {
			return "", fmt.Errorf(
				"got invalid error code %d. forgot to `make generate`",
				frame.AddressOrLineno)
		}
		if frame.Type.IsAbort() {
			return fmt.Sprintf("<unwinding aborted due to error %s>", errName), nil
		}
		return fmt.Sprintf("<error %s>", errName), nil
	}

	if frame.Type.IsInterpType(libpf.Native) && frame.FunctionName != libpf.NullString &&
		frame.Mapping.Valid() {
		return fmt.Sprintf("%s+0x%x (%s)", frame.Mapping.Value().File.Value().FileName,
			frame.AddressOrLineno, frame.FunctionName), nil
	}
	if frame.FunctionName != libpf.NullString {
		columnInfo := ""
		if frame.SourceColumn != 0 {
			columnInfo = fmt.Sprintf(":%d", frame.SourceColumn)
		}
		return fmt.Sprintf("%s+%d in %s:%d%s",
			frame.FunctionName, frame.FunctionOffset,
			frame.SourceFile, frame.SourceLine, columnInfo), nil
	}

	if frame.Mapping.Valid() {
		mf := frame.Mapping.Value().File.Value()
		return fmt.Sprintf("%s+0x%x",
			mf.FileName,
			frame.AddressOrLineno), nil
	}
	return fmt.Sprintf("?+0x%x", frame.AddressOrLineno), nil
}

type traceReporter struct {
	frames []string
}

func (t *traceReporter) ReportTraceEvent(trace *libpf.Trace, meta *samples.TraceEventMeta) error {
	t.frames = nil
	frames := make([]string, 0, len(trace.Frames))
	for _, f := range trace.Frames {
		frame := f.Value()
		frameText, err := formatFrame(&frame)
		if err != nil {
			return err
		}
		frames = append(frames, frameText)
	}
	t.frames = frames
	return nil
}

func ExtractTraces(pr process.Process, debug bool,
	lwpFilter libpf.Set[libpf.PID], faultAddresses map[uintptr]int,
	interpretersConfig interpreterconfig.Config) ([]ThreadInfo, error) {
	debugFlag := C.int(0)
	if debug {
		debugFlag = 1
	}

	// In host agent we have set the default value for monitorInterval to 5 seconds. But as coredump
	// nor the tests that are calling ExtractTraces() are initializing the reporter package we want
	// to set monitorInterval to a higher value.
	// monitorInterval is used in process manager to collect metrics for every monitorInterval
	// and call functions within the reporter package to report these metrics.
	// So if these functions in the reporter package are called in an uninitialized state the code
	// panics. To avoid these panics we set monitorInterval to a high value so these reporter
	// function are never used.
	monitorInterval := time.Hour * 24

	executableUnloadDelay := time.Minute * 5

	// Check compatibility.
	pid := pr.PID()
	machineData := pr.GetMachineData()
	goarch := ""
	switch machineData.Machine {
	case elf.EM_X86_64:
		goarch = "amd64"
	case elf.EM_AARCH64:
		goarch = "arm64"
	default:
		return nil, fmt.Errorf("unsupported target %v", machineData.Machine)
	}
	if runtime.GOARCH != goarch {
		return nil, fmt.Errorf("traces must be extracted with a build [%s] of the same "+
			"architecture as the coredump [%s]", runtime.GOARCH, goarch)
	}
	threadInfo, err := pr.GetThreads()
	if err != nil {
		return nil, fmt.Errorf("failed to get thread info for process %d: %v", pid, err)
	}

	// Interfaces for the managers
	ebpfCtx := newEBPFContext(pr, faultAddresses)
	defer ebpfCtx.release()

	// collect_trace rejects origin zero; register one and hand its ID to
	// the eBPF code via RODATA.
	origins := &pm.OriginRegistry{}
	originID, err := origins.Register(&pm.OriginEntry{
		Meta: &samples.TypeMetadata{
			SampleTypes:  []samples.SampleType{{Type: "samples", Unit: "count"}},
			AppendValues: samples.AppendFirstContextValue,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("registering sampling origin: %w", err)
	}

	inverse_pac_mask := ^(pr.GetMachineData().CodePACMask)
	rubySkipNativeResume := C.int(0)
	if interpretersConfig.Ruby.SkipNativeResume {
		rubySkipNativeResume = 1
	}
	C.initialize_rodata_variables(C.u64(inverse_pac_mask), rubySkipNativeResume, C.u16(originID))

	coredumpEbpfMaps := ebpfMapsCoredump{ctx: ebpfCtx}
	traceReporter := traceReporter{}

	manager, err := pm.New(pm.Config{
		InterpretersConfig:    interpretersConfig,
		MonitorInterval:       monitorInterval,
		ExecutableUnloadDelay: executableUnloadDelay,
		EbpfHandler:           &coredumpEbpfMaps,
		TraceReporter:         &traceReporter,
		StackDeltaProvider:    elfunwindinfo.NewStackDeltaProvider(),
		FrameCacheSize:        pm.DefaultFrameCacheSize,
		IncludeEnvVars:        libpf.Set[string]{},
		Origins:               origins,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to get Interpreter manager: %v", err)
	}
	defer manager.Close()

	manager.SynchronizeProcess(pr)

	info := make([]ThreadInfo, 0, len(threadInfo))
	for _, thread := range threadInfo {
		if len(lwpFilter) > 0 {
			if _, exists := lwpFilter[libpf.PID(thread.LWP)]; !exists {
				continue
			}
		}

		// Get traces by calling ebpf code via CGO
		if rc := C.unwind_traces(ebpfCtx.PIDandTGID, debugFlag, C.u64(thread.TPBase),
			unsafe.Pointer(&thread.GPRegs[0])); rc != 0 {
			return nil, fmt.Errorf("failed to unwind lwp %v: %v", thread.LWP, rc)
		}
		// Symbolize the trace synchronously with the process manager.
		if err := manager.HandleTraceSync(ebpfCtx.traceBuf); err != nil {
			return nil, fmt.Errorf("failed to handle trace for lwp %v: %v", thread.LWP, err)
		}
		info = append(info, ThreadInfo{
			LWP:    thread.LWP,
			Frames: traceReporter.frames,
		})
	}

	// Exit the process and unload its executables to catch entries keyed by
	// file ID that are never removed.
	manager.SynchronizeProcess(exitedProcess{pr})
	if err := manager.UnloadUnusedExecutables(); err != nil {
		return nil, fmt.Errorf("failed to unload executables: %v", err)
	}
	if n := ebpfCtx.leftoverInterpreterOffsets(); n > 0 {
		return nil, fmt.Errorf("%d interpreter_offsets entries left after process exit", n)
	}
	if err := ebpfCtx.checkPIDEntriesRemoved(); err != nil {
		return nil, err
	}

	return info, nil
}

// exitedProcess reports the process as gone to trigger the PID exit handling.
type exitedProcess struct {
	process.Process
}

func (exitedProcess) IterateMappings(func(m process.RawMapping) bool) (uint32, error) {
	return 0, os.ErrNotExist
}
