// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package processmanager

import (
	"debug/elf"
	"io/fs"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/host"
	"go.opentelemetry.io/ebpf-profiler/interpreter/interpreterconfig"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	"go.opentelemetry.io/ebpf-profiler/nativeunwind"
	sdtypes "go.opentelemetry.io/ebpf-profiler/nativeunwind/stackdeltatypes"
	"go.opentelemetry.io/ebpf-profiler/process"
	pmebpf "go.opentelemetry.io/ebpf-profiler/processmanager/ebpfapi"
	"go.opentelemetry.io/ebpf-profiler/times"
)

// loadCountingEbpfHandler counts the executables whose stack deltas are in the eBPF maps.
type loadCountingEbpfHandler struct {
	testEbpfHandler
	loaded int
}

func (h *loadCountingEbpfHandler) UpdateExeIDToStackDeltas(
	host.FileID, []pmebpf.StackDelta, []pmebpf.StackDeltaPageDesc, uint64,
) (uint16, error) {
	h.loaded++
	return 1, nil
}

func (h *loadCountingEbpfHandler) DeleteExeIDToStackDeltas(host.FileID, uint16) error {
	h.loaded--
	return nil
}

// oneBlockDeltaProvider returns the same stack deltas for every file.
type oneBlockDeltaProvider struct{}

func (oneBlockDeltaProvider) GetIntervalDataForFile(*pfelf.Reference) (*sdtypes.IntervalData, error) {
	data := &sdtypes.IntervalData{}
	data.Add(sdtypes.BasicBlock{
		Start:  0x1000,
		End:    0x2000,
		Deltas: sdtypes.StackDeltaArray{{Offset: 0, Info: sdtypes.UnwindInfoStop}},
	})
	return data, nil
}

func (oneBlockDeltaProvider) GetAndResetStatistics() nativeunwind.Statistics {
	return nativeunwind.Statistics{}
}

// exitingProcess is a process whose /proc/PID/maps read fails with iterErr after it has
// returned its mappings, as a read does when the process is reaped mid-read.
type exitingProcess struct {
	testProcess
	elfPath string
	iterErr error
}

func (p *exitingProcess) IterateMappings(callback func(process.RawMapping) bool) (uint32, error) {
	for _, m := range p.mappings {
		if !callback(m) {
			return 0, process.ErrCallbackStopped
		}
	}
	return 0, p.iterErr
}

func (p *exitingProcess) OpenMappingFile(*process.RawMapping) (fs.File, error) {
	return os.Open(p.elfPath)
}

func (p *exitingProcess) CalculateMappingFileID(*process.RawMapping) (libpf.FileID, error) {
	return libpf.NewFileID(0x1234, 0x5678), nil
}

func TestSynchronizeProcessReleasesExecutablesOfAFailedMappingsRead(t *testing.T) {
	elfPath, err := os.Executable()
	require.NoError(t, err)

	for name, iterErr := range map[string]error{
		"read completes, process exits later": nil,
		"process reaped mid-read": &os.PathError{Op: "read", Path: "/proc/123/maps",
			Err: syscall.ESRCH},
		"main thread exited, other thread unreadable": process.ErrNoMappings,
	} {
		t.Run(name, func(t *testing.T) {
			ebpf := &loadCountingEbpfHandler{}
			pm, err := New(Config{
				InterpretersConfig:    interpreterconfig.NoInterpreters(),
				MonitorInterval:       time.Hour,
				ExecutableUnloadDelay: time.Hour,
				EbpfHandler:           ebpf,
				StackDeltaProvider:    oneBlockDeltaProvider{},
				IncludeEnvVars:        libpf.Set[string]{},
			})
			require.NoError(t, err)
			t.Cleanup(pm.Close)

			pm.SynchronizeProcess(&exitingProcess{
				testProcess: testProcess{
					pid: 123,
					mappings: []process.RawMapping{{
						Vaddr:  0x1000,
						Length: 0x1000,
						Flags:  elf.PF_R | elf.PF_X,
						Device: 1,
						Inode:  2,
						Path:   elfPath,
					}},
				},
				elfPath: elfPath,
				iterErr: iterErr,
			})
			require.Equal(t, 1, ebpf.loaded, "the mapping's stack deltas were not loaded")

			pm.processPIDExit(123)
			pm.processedUntil(times.GetKTime())
			require.NoError(t, pm.eim.CleanupUnused(0))
			require.Zero(t, ebpf.loaded,
				"stack deltas of a mapping from a failed read stay in the eBPF maps")
		})
	}
}
