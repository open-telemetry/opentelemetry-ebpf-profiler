// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package processmanager // import "go.opentelemetry.io/ebpf-profiler/processmanager"

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	commonpb "go.opentelemetry.io/proto/slim/otlp/common/v1"
	processcontextpb "go.opentelemetry.io/proto/slim/otlp/processcontext/v1development"
	resourcepb "go.opentelemetry.io/proto/slim/otlp/resource/v1"
	"google.golang.org/protobuf/proto"

	"go.opentelemetry.io/ebpf-profiler/host"
	"go.opentelemetry.io/ebpf-profiler/interpreter"
	golang "go.opentelemetry.io/ebpf-profiler/interpreter/go"
	"go.opentelemetry.io/ebpf-profiler/interpreter/interpreterconfig"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfunsafe"
	"go.opentelemetry.io/ebpf-profiler/process"
	pmebpf "go.opentelemetry.io/ebpf-profiler/processmanager/ebpfapi"
	"go.opentelemetry.io/ebpf-profiler/remotememory"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
	"go.opentelemetry.io/ebpf-profiler/support"
	"go.opentelemetry.io/ebpf-profiler/times"
	"go.opentelemetry.io/ebpf-profiler/util"
)

func TestSynchronizeProcessDetachesOldImageBeforeAttachingNewImage(t *testing.T) {
	exe, err := os.Executable()
	require.NoError(t, err)

	interpreters := interpreterconfig.NoInterpreters()
	interpreters.Go = golang.Config{}
	maps := &execTestMaps{entries: make(map[libpf.PID]int)}
	pm, err := New(Config{
		InterpretersConfig:    interpreters,
		MonitorInterval:       time.Hour,
		ExecutableUnloadDelay: time.Hour,
		EbpfHandler:           maps,
		StackDeltaProvider:    oneBlockDeltaProvider{},
	})
	require.NoError(t, err)
	t.Cleanup(pm.Close)

	probe := &execTestProbe{links: make(map[libpf.PID][]string)}
	pm.RegisterProbeAttacher(probe)

	const pid libpf.PID = 123
	for idx := range 2 {
		pm.SynchronizeProcess(&exitingProcess{
			testProcess: testProcess{
				pid:      pid,
				exe:      libpf.Intern("/bin/app"),
				auxvHash: uint64(idx + 1),
				mappings: []process.RawMapping{{
					Vaddr:  0x1000,
					Length: 0x1000,
					Flags:  elf.PF_R | elf.PF_X,
					Device: 1,
					Inode:  uint64(idx + 1),
					Path:   "/bin/app",
				}},
			},
			elfPath: exe,
		})

		require.Equal(t, idx+1, maps.entries[pid], "the current image lost its Go proc data")
		require.Equal(t, []string{"/bin/app"}, probe.links[pid])
	}

	pm.processPIDExit(pid)
	pm.processedUntil(times.GetKTime())
	require.Empty(t, maps.entries)
	require.Zero(t, maps.missingDeletes)
	require.Empty(t, probe.links)
	require.NoError(t, pm.eim.CleanupUnused(0))
	require.Zero(t, maps.loadedStackDeltas)
}

func TestSynchronizeProcessRenameWithSameAuxvIsNotExec(t *testing.T) {
	pm, maps, probe, exe := newExecTestManager(t, nil)

	const pid libpf.PID = 123
	pm.SynchronizeProcess(execTestProcess(pid, "/bin/app", 1, exe))
	require.Equal(t, 1, maps.writes)
	require.Equal(t, 1, maps.entries[pid])
	require.Equal(t, []string{"/bin/app"}, probe.links[pid])

	renamed := execTestProcess(pid, "/bin/app-renamed", 1, exe)
	renamed.auxvHash = 1
	renamed.mappings[0].Path = "/bin/app-renamed"
	pm.SynchronizeProcess(renamed)

	require.Equal(t, 1, maps.writes, "rename with unchanged auxv triggered exec replacement")
	require.Equal(t, 1, maps.entries[pid])
	require.Zero(t, maps.missingDeletes)
	require.Equal(t, []string{"/bin/app"}, probe.links[pid])

	pm.mu.RLock()
	require.Equal(t, libpf.Intern("/bin/app-renamed"), pm.pidToProcessInfo[pid].meta.Executable)
	pm.mu.RUnlock()

	pm.processPIDExit(pid)
	pm.processedUntil(times.GetKTime())
	require.Empty(t, maps.entries)
	require.Zero(t, maps.missingDeletes)
	require.Empty(t, probe.links)
	require.NoError(t, pm.eim.CleanupUnused(0))
	require.Zero(t, maps.loadedStackDeltas)
}

// TestSynchronizeProcessRestartsWhenExecRacesMappingRead covers an exec between
// the previous auxv read (or GetExe at pass start) and reading the mappings: the
// pass sees the old path or state at entry, then the new image's mappings and
// auxv. The old image must still be detached before the new image's proc data is
// written, and only once.
func TestSynchronizeProcessRestartsWhenExecRacesMappingRead(t *testing.T) {
	pm, maps, probe, exe := newExecTestManager(t, nil)

	const pid libpf.PID = 123
	pm.SynchronizeProcess(execTestProcess(pid, "/bin/first", 1, exe))
	require.Equal(t, []string{"/bin/first"}, probe.links[pid])
	firstWrite := maps.entries[pid]

	// GetExe returns the old path once, then the new one; auxv already flipped.
	second := execTestProcess(pid, "/bin/second", 2, exe)
	pm.SynchronizeProcess(&racingExecProcess{
		exitingProcess: second,
		staleExe:       libpf.Intern("/bin/first"),
		staleReads:     1,
	})

	require.Greater(t, maps.entries[pid], firstWrite, "the new image lost its Go proc data")
	require.Equal(t, []string{"/bin/second"}, probe.links[pid])
	require.Zero(t, maps.missingDeletes)

	pm.mu.RLock()
	require.Equal(t, libpf.Intern("/bin/second"), pm.pidToProcessInfo[pid].meta.Executable)
	require.Equal(t, uint64(2), pm.pidToProcessInfo[pid].auxvHash)
	pm.mu.RUnlock()

	pm.processPIDExit(pid)
	pm.processedUntil(times.GetKTime())
	require.Empty(t, maps.entries)
	require.Zero(t, maps.missingDeletes)
	require.Empty(t, probe.links)
	require.NoError(t, pm.eim.CleanupUnused(0))
	require.Zero(t, maps.loadedStackDeltas)
}

// TestSynchronizeProcessPostReadExecDetection verifies that an exec occurring
// after the primary check (during or after IterateMappings) is caught by the
// post-read auxv check, releases newly acquired executable references, detaches
// any newly attached interpreters, and restarts cleanly.
func TestSynchronizeProcessPostReadExecDetection(t *testing.T) {
	t.Run("new mappings added", func(t *testing.T) {
		pm, maps, probe, exe := newExecTestManager(t, nil)

		const pid libpf.PID = 123
		first := execTestProcess(pid, "/bin/first", 1, exe)
		second := execTestProcess(pid, "/bin/second", 2, exe)

		pm.SynchronizeProcess(&midReadExecProcess{
			current: first,
			next:    second,
		})

		require.Equal(t, 2, maps.writes)
		require.Equal(t, 2, maps.entries[pid])
		require.Zero(t, maps.missingDeletes)
		require.Equal(t, []string{"/bin/second"}, probe.links[pid])

		pm.mu.RLock()
		require.Equal(t, libpf.Intern("/bin/second"), pm.pidToProcessInfo[pid].meta.Executable)
		require.Equal(t, uint64(2), pm.pidToProcessInfo[pid].auxvHash)
		pm.mu.RUnlock()

		pm.processPIDExit(pid)
		pm.processedUntil(times.GetKTime())
		require.Empty(t, maps.entries)
		require.Zero(t, maps.missingDeletes)
		require.Empty(t, probe.links)
		require.NoError(t, pm.eim.CleanupUnused(0))
		require.Zero(t, maps.loadedStackDeltas)
	})

	t.Run("mapping removed without new mappings", func(t *testing.T) {
		pm, maps, probe, exe := newExecTestManager(t, nil)
		libElf := writeMinimalELF(t)

		const pid libpf.PID = 123
		initial := &perMappingProcess{
			exitingProcess: execTestProcess(pid, "/bin/first", 1, exe),
			paths:          map[uint64]string{0x2000: libElf},
		}
		initial.mappings = append(initial.mappings, process.RawMapping{
			Vaddr:  0x2000,
			Length: 0x1000,
			Flags:  elf.PF_R | elf.PF_X,
			Device: 1,
			Inode:  10,
			Path:   "/lib/extra.so",
		})
		pm.SynchronizeProcess(initial)
		require.Equal(t, 1, maps.entries[pid])

		shrunk := execTestProcess(pid, "/bin/first", 1, exe)
		second := execTestProcess(pid, "/bin/second", 2, exe)
		pm.SynchronizeProcess(&midReadExecProcess{
			current: shrunk,
			next:    second,
		})

		require.Equal(t, 2, maps.writes)
		require.Equal(t, 2, maps.entries[pid])
		require.Zero(t, maps.missingDeletes)
		require.Equal(t, []string{"/bin/second"}, probe.links[pid])

		pm.mu.RLock()
		require.Equal(t, libpf.Intern("/bin/second"), pm.pidToProcessInfo[pid].meta.Executable)
		require.Equal(t, uint64(2), pm.pidToProcessInfo[pid].auxvHash)
		pm.mu.RUnlock()

		pm.processPIDExit(pid)
		pm.processedUntil(times.GetKTime())
		require.Empty(t, maps.entries)
		require.Zero(t, maps.missingDeletes)
		require.Empty(t, probe.links)
		require.NoError(t, pm.eim.CleanupUnused(0))
		require.Zero(t, maps.loadedStackDeltas)
	})
}

// TestSynchronizeProcessKeepsProcessInfoDuringExec checks that the PID keeps a
// processInfo while the new image's metadata is collected.
func TestSynchronizeProcessKeepsProcessInfoDuringExec(t *testing.T) {
	const pid libpf.PID = 123
	var pm *ProcessManager
	missing := 0
	enricher := process.MetaEnricherFunc(func(string, *process.Meta) {
		if pm == nil {
			return
		}
		pm.mu.RLock()
		if _, ok := pm.pidToProcessInfo[pid]; !ok {
			missing++
		}
		pm.mu.RUnlock()
	})
	var exe string
	pm, _, _, exe = newExecTestManager(t, []process.MetaEnricher{enricher})

	pm.SynchronizeProcess(execTestProcess(pid, "/bin/first", 1, exe))
	missing = 0
	pm.SynchronizeProcess(execTestProcess(pid, "/bin/second", 2, exe))
	require.Zero(t, missing, "metadata was collected while the PID had no processInfo")
}

func TestSynchronizeProcessUsesExecInfoAndFallsBack(t *testing.T) {
	pm, maps, probe, exe := newExecTestManager(t, nil)

	const pid libpf.PID = 123
	const firstExecID = uint64(10)
	maps.execInfos = map[libpf.PID]pmebpf.ExecInfo{
		pid: {ExecID: firstExecID},
	}
	pm.SynchronizeProcess(execTestProcess(pid, "/bin/app", 1, exe))

	pm.mu.RLock()
	firstGen := pm.pidToProcessInfo[pid].generation
	require.Equal(t, firstExecID, pm.pidToProcessInfo[pid].execID)
	require.Zero(t, pm.pidToProcessInfo[pid].execTime)
	pm.mu.RUnlock()

	const execTime = times.KTime(500)
	const secondExecID = uint64(11)
	maps.execInfos = map[libpf.PID]pmebpf.ExecInfo{
		pid: {KTime: execTime, ExecID: secondExecID},
	}
	pm.SynchronizeProcess(execTestProcess(pid, "/bin/app", 2, exe))

	require.Equal(t, 2, maps.entries[pid])
	require.Zero(t, maps.missingDeletes)
	pm.mu.RLock()
	info := pm.pidToProcessInfo[pid]
	require.NotNil(t, info.prev)
	require.Equal(t, execTime, info.execTime)
	require.Equal(t, secondExecID, info.execID)
	require.Equal(t, firstGen, info.prev.generation)
	require.Equal(t, firstExecID, info.prev.execID)
	require.NotEqual(t, firstGen, info.generation)
	secondGen := info.generation
	pm.mu.RUnlock()

	// Without a recorded exec event entry, execTime falls back to GetKTime and execID stays 0.
	before := times.GetKTime()
	pm.SynchronizeProcess(execTestProcess(pid, "/bin/app", 3, exe))
	after := times.GetKTime()

	pm.mu.RLock()
	info = pm.pidToProcessInfo[pid]
	require.NotNil(t, info.prev)
	require.Equal(t, secondGen, info.prev.generation)
	require.Zero(t, info.execID)
	require.GreaterOrEqual(t, info.execTime, before)
	require.LessOrEqual(t, info.execTime, after)
	pm.mu.RUnlock()

	pm.processPIDExit(pid)
	pm.processedUntil(times.GetKTime())
	require.Empty(t, maps.entries)
	require.Zero(t, maps.missingDeletes)
	require.Empty(t, probe.links)
	require.NoError(t, pm.eim.CleanupUnused(0))
	require.Zero(t, maps.loadedStackDeltas)
}

func TestTraceLookupSelectsImageByExecID(t *testing.T) {
	pm, hooks, capture, originID, pid, addr1, addr2, fid1, fid2, hostFID1, hostFID2, execTime :=
		setupTwoImageTraceFixture(t, 10, 11)

	// Trace with old execID resolves against the first image even when ktime >= execTime.
	require.NoError(t, pm.HandleTraceSync(
		execTestTraceRecord(originID, pid, 10, execTime+500, hostFID1, addr1, []byte{0, 2, 'v', '1'})))
	require.Len(t, capture.traces, 1)
	wantFirstAttrs := attribute.NewSet(attribute.String("service.name", "svc-first"))
	require.Equal(t, wantFirstAttrs.Equivalent(), hooks.got.ResourceAttrs.Equivalent())
	require.Equal(t, map[libpf.String]libpf.String{libpf.Intern("IMAGE"): libpf.Intern("first")}, hooks.got.EnvVars)
	require.Equal(t, map[libpf.String]libpf.String{libpf.Intern("first.key"): libpf.Intern("v1")},
		capture.traces[0].CustomLabels)
	require.True(t, capture.traces[0].Frames[0].Value().Mapping.Valid())
	require.Equal(t, fid1, capture.traces[0].Frames[0].Value().Mapping.Value().File.Value().FileID)
	require.Equal(t, libpf.Intern("sym-first"), capture.traces[0].Frames[0].Value().FunctionName)

	// Trace with old execID referencing the second image mapping must not resolve against it.
	require.NoError(t, pm.HandleTraceSync(
		execTestTraceRecord(originID, pid, 10, execTime+500, hostFID2, addr2+0x20, nil)))
	require.False(t, capture.traces[1].Frames[0].Value().Mapping.Valid())

	// Trace with new execID resolves against the second image even when ktime < execTime.
	require.NoError(t, pm.HandleTraceSync(
		execTestTraceRecord(originID, pid, 11, execTime-500, hostFID2, addr2, []byte{0, 2, 'v', '2'})))
	wantSecondAttrs := attribute.NewSet(attribute.String("service.name", "svc-second"))
	require.Equal(t, wantSecondAttrs.Equivalent(), hooks.got.ResourceAttrs.Equivalent())
	require.Equal(t, map[libpf.String]libpf.String{libpf.Intern("IMAGE"): libpf.Intern("second")}, hooks.got.EnvVars)
	require.Equal(t, map[libpf.String]libpf.String{libpf.Intern("second.key"): libpf.Intern("v2")},
		capture.traces[2].CustomLabels)
	require.True(t, capture.traces[2].Frames[0].Value().Mapping.Valid())
	require.Equal(t, fid2, capture.traces[2].Frames[0].Value().Mapping.Value().File.Value().FileID)
	require.Equal(t, libpf.Intern("sym-second"), capture.traces[2].Frames[0].Value().FunctionName)

	// Trace with new execID referencing the first image mapping must not resolve against it.
	require.NoError(t, pm.HandleTraceSync(
		execTestTraceRecord(originID, pid, 11, execTime-500, hostFID1, addr1+0x20, nil)))
	require.False(t, capture.traces[3].Frames[0].Value().Mapping.Valid())

	// Trace with an unknown execID does not accidentally fall back onto another known image.
	require.NoError(t, pm.HandleTraceSync(
		execTestTraceRecord(originID, pid, 99, execTime+500, hostFID2, addr2+0x40, nil)))
	require.False(t, capture.traces[4].Frames[0].Value().Mapping.Valid())
}

func TestTraceLookupFallsBackToKTimeWhenExecIDZero(t *testing.T) {
	t.Run("trace execID zero", func(t *testing.T) {
		pm, hooks, capture, originID, pid, addr1, addr2, fid1, fid2, hostFID1, hostFID2, execTime :=
			setupTwoImageTraceFixture(t, 10, 11)

		require.NoError(t, pm.HandleTraceSync(
			execTestTraceRecord(originID, pid, 0, execTime-1, hostFID1, addr1, []byte{0, 2, 'v', '1'})))
		wantFirstAttrs := attribute.NewSet(attribute.String("service.name", "svc-first"))
		require.Equal(t, wantFirstAttrs.Equivalent(), hooks.got.ResourceAttrs.Equivalent())
		require.Equal(t, map[libpf.String]libpf.String{libpf.Intern("IMAGE"): libpf.Intern("first")}, hooks.got.EnvVars)
		require.Equal(t, map[libpf.String]libpf.String{libpf.Intern("first.key"): libpf.Intern("v1")},
			capture.traces[0].CustomLabels)
		require.Equal(t, fid1, capture.traces[0].Frames[0].Value().Mapping.Value().File.Value().FileID)

		require.NoError(t, pm.HandleTraceSync(
			execTestTraceRecord(originID, pid, 0, execTime, hostFID2, addr2, []byte{0, 2, 'v', '2'})))
		wantSecondAttrs := attribute.NewSet(attribute.String("service.name", "svc-second"))
		require.Equal(t, wantSecondAttrs.Equivalent(), hooks.got.ResourceAttrs.Equivalent())
		require.Equal(t, map[libpf.String]libpf.String{libpf.Intern("IMAGE"): libpf.Intern("second")}, hooks.got.EnvVars)
		require.Equal(t, map[libpf.String]libpf.String{libpf.Intern("second.key"): libpf.Intern("v2")},
			capture.traces[1].CustomLabels)
		require.Equal(t, fid2, capture.traces[1].Frames[0].Value().Mapping.Value().File.Value().FileID)
	})

	t.Run("image execID zero", func(t *testing.T) {
		pm, hooks, capture, originID, pid, addr1, addr2, fid1, fid2, hostFID1, hostFID2, execTime :=
			setupTwoImageTraceFixture(t, 10, 0)

		// Old trace still matches image 1 by exact execID.
		require.NoError(t, pm.HandleTraceSync(
			execTestTraceRecord(originID, pid, 10, execTime+100, hostFID1, addr1, []byte{0, 2, 'v', '1'})))
		require.Equal(t, fid1, capture.traces[0].Frames[0].Value().Mapping.Value().File.Value().FileID)
		require.Equal(t, libpf.Intern("sym-first"), capture.traces[0].Frames[0].Value().FunctionName)

		// New trace with execID=11 falls back to ktime against image 2 whose execID is 0.
		require.NoError(t, pm.HandleTraceSync(
			execTestTraceRecord(originID, pid, 11, execTime, hostFID2, addr2, []byte{0, 2, 'v', '2'})))
		wantSecondAttrs := attribute.NewSet(attribute.String("service.name", "svc-second"))
		require.Equal(t, wantSecondAttrs.Equivalent(), hooks.got.ResourceAttrs.Equivalent())
		require.Equal(t, fid2, capture.traces[1].Frames[0].Value().Mapping.Value().File.Value().FileID)
		require.Equal(t, libpf.Intern("sym-second"), capture.traces[1].Frames[0].Value().FunctionName)
	})
}

func setupTwoImageTraceFixture(t *testing.T, firstExecID, secondExecID uint64) (
	pm *ProcessManager,
	hooks *resourceHooks,
	capture *traceCapture,
	originID uint16,
	pid libpf.PID,
	addr1, addr2 uint64,
	fid1, fid2 libpf.FileID,
	hostFID1, hostFID2 host.FileID,
	execTime times.KTime,
) {
	t.Helper()
	exe, err := os.Executable()
	require.NoError(t, err)
	firstElf := copyTestElf(t, exe, "first-image-bytes")
	secondElf := copyTestElf(t, exe, "second-image-bytes")

	fid1, err = libpf.FileIDFromExecutableFile(firstElf)
	require.NoError(t, err)
	fid2, err = libpf.FileIDFromExecutableFile(secondElf)
	require.NoError(t, err)
	require.NotEqual(t, fid1, fid2)

	hostFID1 = host.FileIDFromLibpf(fid1)
	hostFID2 = host.FileIDFromLibpf(fid2)

	imageName := "first"
	enricher := process.MetaEnricherFunc(func(_ string, meta *process.Meta) {
		meta.EnvVariables = map[libpf.String]libpf.String{
			libpf.Intern("IMAGE"): libpf.Intern(imageName),
		}
	})

	capture = &traceCapture{}
	hooks = &resourceHooks{}
	maps := &execTestMaps{entries: make(map[libpf.PID]int)}
	pm, err = New(Config{
		InterpretersConfig:    interpreterconfig.NoInterpreters(),
		MonitorInterval:       time.Hour,
		ExecutableUnloadDelay: time.Hour,
		EbpfHandler:           maps,
		StackDeltaProvider:    oneBlockDeltaProvider{},
		IncludeEnvVars:        libpf.Set[string]{},
		ProcessMetaEnrichers:  []process.MetaEnricher{enricher},
		TraceReporter:         capture,
	})
	require.NoError(t, err)
	t.Cleanup(pm.Close)

	originID, err = pm.origins.Register(&OriginEntry{
		Meta: &samples.TypeMetadata{
			SampleTypes:  []samples.SampleType{{Type: "samples", Unit: "count"}},
			AppendValues: samples.AppendFirstContextValue,
		},
		Hooks: hooks,
	})
	require.NoError(t, err)

	pid = libpf.PID(123)
	maps.execInfos = map[libpf.PID]pmebpf.ExecInfo{
		pid: {ExecID: firstExecID},
	}
	pm.SynchronizeProcess(newContextExecProcess(t, pid, "/bin/app", 1, firstElf, "svc-first", "first.key"))

	odfi := util.OnDiskFileIdentifier{DeviceID: 1, InodeNum: 1}
	pm.mu.Lock()
	firstInfo := pm.pidToProcessInfo[pid]
	firstInfo.setAttachedInterpreters([]attachedInterpreter{{
		odfi:     odfi,
		instance: &symbolizingTestInstance{symbol: "sym-first"},
	}})
	addr1 = uint64(firstInfo.mappings[0].FrameMapping.Value().Start) + 0x10
	pm.mu.Unlock()

	execTime = times.KTime(2000)
	imageName = "second"
	maps.execInfos = map[libpf.PID]pmebpf.ExecInfo{
		pid: {KTime: execTime, ExecID: secondExecID},
	}
	pm.SynchronizeProcess(newContextExecProcess(t, pid, "/bin/app", 2, secondElf, "svc-second", "second.key"))

	pm.mu.Lock()
	secondInfo := pm.pidToProcessInfo[pid]
	secondInfo.setAttachedInterpreters([]attachedInterpreter{{
		odfi:     odfi,
		instance: &symbolizingTestInstance{symbol: "sym-second"},
	}})
	addr2 = uint64(secondInfo.mappings[0].FrameMapping.Value().Start) + 0x10
	pm.mu.Unlock()

	return pm, hooks, capture, originID, pid, addr1, addr2, fid1, fid2, hostFID1, hostFID2, execTime
}

func TestPrevDroppedAfterProcessedUntil(t *testing.T) {
	exe, err := os.Executable()
	require.NoError(t, err)
	firstElf := copyTestElf(t, exe, "first-elf")
	secondElf := copyTestElf(t, exe, "second-elf")
	thirdElf := copyTestElf(t, exe, "third-elf")

	capture := &traceCapture{}
	maps := &execTestMaps{entries: make(map[libpf.PID]int)}
	pm, err := New(Config{
		InterpretersConfig:    interpreterconfig.NoInterpreters(),
		MonitorInterval:       time.Hour,
		ExecutableUnloadDelay: time.Hour,
		EbpfHandler:           maps,
		StackDeltaProvider:    oneBlockDeltaProvider{},
		IncludeEnvVars:        libpf.Set[string]{},
		TraceReporter:         capture,
	})
	require.NoError(t, err)
	t.Cleanup(pm.Close)

	originID, err := pm.origins.Register(&OriginEntry{
		Meta: &samples.TypeMetadata{
			SampleTypes:  []samples.SampleType{{Type: "samples", Unit: "count"}},
			AppendValues: samples.AppendFirstContextValue,
		},
	})
	require.NoError(t, err)

	const pid libpf.PID = 123
	maps.execInfos = map[libpf.PID]pmebpf.ExecInfo{pid: {ExecID: 10}}
	pm.SynchronizeProcess(execTestProcess(pid, "/bin/first", 1, firstElf))

	const exec1 = times.KTime(1000)
	maps.execInfos = map[libpf.PID]pmebpf.ExecInfo{pid: {KTime: exec1, ExecID: 11}}
	pm.SynchronizeProcess(execTestProcess(pid, "/bin/second", 2, secondElf))

	const exec2 = times.KTime(2000)
	maps.execInfos = map[libpf.PID]pmebpf.ExecInfo{pid: {KTime: exec2, ExecID: 12}}
	pm.SynchronizeProcess(execTestProcess(pid, "/bin/third", 3, thirdElf))

	// Before exec1: all three images must be retained.
	pm.processedUntil(exec1 - 1)
	pm.mu.RLock()
	info := pm.pidToProcessInfo[pid]
	require.NotNil(t, info.prev)
	require.NotNil(t, info.prev.prev)
	_, tracked := pm.pidsWithPrev[pid]
	require.True(t, tracked)
	pm.mu.RUnlock()

	require.NoError(t, pm.HandleTraceSync(execTestTraceRecord(originID, pid, 10, exec1-1, 0, 0, nil)))
	require.Equal(t, libpf.Intern("/bin/first"), capture.keys[0].ExecutablePath)

	// At exec1: first image is dropped, second image stays.
	pm.processedUntil(exec1)
	pm.mu.RLock()
	require.NotNil(t, info.prev)
	require.Nil(t, info.prev.prev)
	_, tracked = pm.pidsWithPrev[pid]
	require.True(t, tracked)
	pm.mu.RUnlock()

	require.NoError(t, pm.HandleTraceSync(execTestTraceRecord(originID, pid, 11, exec2-1, 0, 0, nil)))
	require.Equal(t, libpf.Intern("/bin/second"), capture.keys[1].ExecutablePath)

	// At exec2: second image is dropped and PID leaves pidsWithPrev.
	pm.processedUntil(exec2)
	pm.mu.RLock()
	require.Nil(t, info.prev)
	_, tracked = pm.pidsWithPrev[pid]
	require.False(t, tracked)
	pm.mu.RUnlock()

	require.NoError(t, pm.HandleTraceSync(execTestTraceRecord(originID, pid, 12, exec2+1, 0, 0, nil)))
	require.Equal(t, libpf.Intern("/bin/third"), capture.keys[2].ExecutablePath)

	// CleanupUnused must drop all stack deltas cleanly without double release.
	pm.processPIDExit(pid)
	pm.processedUntil(times.GetKTime())
	require.NoError(t, pm.eim.CleanupUnused(0))
	require.Zero(t, maps.loadedStackDeltas)
	require.Zero(t, maps.missingDeletes)
}

func TestFrameCacheIsolatesPIDSpecificFramesAcrossExecAndPIDReuse(t *testing.T) {
	capture := &traceCapture{}
	maps := &execTestMaps{entries: make(map[libpf.PID]int)}
	pm, err := New(Config{
		InterpretersConfig:    interpreterconfig.NoInterpreters(),
		MonitorInterval:       time.Hour,
		ExecutableUnloadDelay: time.Hour,
		EbpfHandler:           maps,
		StackDeltaProvider:    oneBlockDeltaProvider{},
		IncludeEnvVars:        libpf.Set[string]{},
		TraceReporter:         capture,
	})
	require.NoError(t, err)
	t.Cleanup(pm.Close)

	exe, err := os.Executable()
	require.NoError(t, err)

	const pid libpf.PID = 123
	odfi := util.OnDiskFileIdentifier{DeviceID: 1, InodeNum: 1}
	pidFrame := libpf.NewEbpfFrame(libpf.PythonFrame, support.FrameFlagPidSpecific, 2, 0x1050)
	pidFrame[1] = 0xabcdef

	// Image 1: symbolizer produces sym-v1.
	maps.execInfos = map[libpf.PID]pmebpf.ExecInfo{pid: {ExecID: 10}}
	pm.SynchronizeProcess(execTestProcess(pid, "/bin/app", 1, exe))
	pm.mu.Lock()
	pm.pidToProcessInfo[pid].setAttachedInterpreters([]attachedInterpreter{{
		odfi:     odfi,
		instance: &symbolizingTestInstance{symbol: "sym-v1"},
	}})
	pm.mu.Unlock()

	pm.handleDecodedTrace(&traceEvent{
		PID:       pid,
		TID:       pid,
		KTime:     100,
		ExecID:    10,
		NumFrames: 1,
		FrameData: pidFrame,
	}, nil)
	pm.handleDecodedTrace(&traceEvent{
		PID:       pid,
		TID:       pid,
		KTime:     101,
		ExecID:    10,
		NumFrames: 1,
		FrameData: pidFrame,
	}, nil)
	require.Len(t, capture.traces, 2)
	require.Equal(t, libpf.Intern("sym-v1"), capture.traces[0].Frames[0].Value().FunctionName)
	require.Equal(t, libpf.Intern("sym-v1"), capture.traces[1].Frames[0].Value().FunctionName)
	require.Equal(t, uint64(1), pm.frameCacheMiss.Load())
	require.Equal(t, uint64(1), pm.frameCacheHit.Load())

	// Exec to image 2 at the same path: cached sym-v1 must not be returned.
	maps.execInfos = map[libpf.PID]pmebpf.ExecInfo{pid: {KTime: 200, ExecID: 11}}
	pm.SynchronizeProcess(execTestProcess(pid, "/bin/app", 2, exe))
	pm.mu.Lock()
	pm.pidToProcessInfo[pid].setAttachedInterpreters([]attachedInterpreter{{
		odfi:     odfi,
		instance: &symbolizingTestInstance{symbol: "sym-v2"},
	}})
	pm.mu.Unlock()

	pm.handleDecodedTrace(&traceEvent{
		PID:       pid,
		TID:       pid,
		KTime:     250,
		ExecID:    11,
		NumFrames: 1,
		FrameData: pidFrame,
	}, nil)
	require.Len(t, capture.traces, 3)
	require.Equal(t, libpf.Intern("sym-v2"), capture.traces[2].Frames[0].Value().FunctionName)

	// Exit and PID reuse for image 3: neither sym-v1 nor sym-v2 may be returned.
	pm.processPIDExit(pid)
	pm.processedUntil(times.GetKTime())
	maps.execInfos = map[libpf.PID]pmebpf.ExecInfo{pid: {ExecID: 12}}
	pm.SynchronizeProcess(execTestProcess(pid, "/bin/app", 3, exe))
	pm.mu.Lock()
	pm.pidToProcessInfo[pid].setAttachedInterpreters([]attachedInterpreter{{
		odfi:     odfi,
		instance: &symbolizingTestInstance{symbol: "sym-v3"},
	}})
	pm.mu.Unlock()

	pm.handleDecodedTrace(&traceEvent{
		PID:       pid,
		TID:       pid,
		KTime:     int64(times.GetKTime()),
		ExecID:    12,
		NumFrames: 1,
		FrameData: pidFrame,
	}, nil)
	require.Len(t, capture.traces, 4)
	require.Equal(t, libpf.Intern("sym-v3"), capture.traces[3].Frames[0].Value().FunctionName)
}

func newExecTestManager(t *testing.T, enrichers []process.MetaEnricher) (
	*ProcessManager, *execTestMaps, *execTestProbe, string,
) {
	t.Helper()
	exe, err := os.Executable()
	require.NoError(t, err)

	interpreters := interpreterconfig.NoInterpreters()
	interpreters.Go = golang.Config{}
	maps := &execTestMaps{entries: make(map[libpf.PID]int)}
	pm, err := New(Config{
		InterpretersConfig:    interpreters,
		MonitorInterval:       time.Hour,
		ExecutableUnloadDelay: time.Hour,
		EbpfHandler:           maps,
		StackDeltaProvider:    oneBlockDeltaProvider{},
		ProcessMetaEnrichers:  enrichers,
	})
	require.NoError(t, err)
	t.Cleanup(pm.Close)

	probe := &execTestProbe{links: make(map[libpf.PID][]string)}
	pm.RegisterProbeAttacher(probe)
	return pm, maps, probe, exe
}

func execTestProcess(pid libpf.PID, image string, inode uint64, elfPath string) *exitingProcess {
	return &exitingProcess{
		testProcess: testProcess{
			pid:      pid,
			exe:      libpf.Intern(image),
			auxvHash: inode,
			mappings: []process.RawMapping{{
				Vaddr:  0x1000,
				Length: 0x1000,
				Flags:  elf.PF_R | elf.PF_X,
				Device: 1,
				Inode:  inode,
				Path:   image,
			}},
		},
		elfPath: elfPath,
	}
}

// racingExecProcess returns staleExe from the first staleReads GetExe calls, as if
// the process executed its current image right after they returned.
type racingExecProcess struct {
	*exitingProcess
	staleExe   libpf.String
	staleReads int
}

func (p *racingExecProcess) GetExe() (libpf.String, error) {
	if p.staleReads > 0 {
		p.staleReads--
		return p.staleExe, nil
	}
	return p.exitingProcess.GetExe()
}

// midReadExecProcess switches from current to next once IterateMappings finishes,
// simulating an exec between the primary auxv check and the post-read check.
type midReadExecProcess struct {
	current  *exitingProcess
	next     *exitingProcess
	switched bool
}

func (p *midReadExecProcess) active() *exitingProcess {
	if p.switched {
		return p.next
	}
	return p.current
}

func (p *midReadExecProcess) PID() libpf.PID                      { return p.active().PID() }
func (p *midReadExecProcess) GetMachineData() process.MachineData { return p.active().GetMachineData() }
func (p *midReadExecProcess) GetExe() (libpf.String, error)       { return p.active().GetExe() }
func (p *midReadExecProcess) GetAuxvHash() (uint64, error)        { return p.active().GetAuxvHash() }
func (p *midReadExecProcess) GetThreads() ([]process.ThreadInfo, error) {
	return p.active().GetThreads()
}
func (p *midReadExecProcess) GetRemoteMemory() remotememory.RemoteMemory {
	return p.active().GetRemoteMemory()
}
func (p *midReadExecProcess) OpenMappingFile(m *process.RawMapping) (fs.File, error) {
	return p.active().OpenMappingFile(m)
}
func (p *midReadExecProcess) GetMappingFileLastModified(m *process.RawMapping) int64 {
	return p.active().GetMappingFileLastModified(m)
}
func (p *midReadExecProcess) CalculateMappingFileID(m *process.RawMapping) (libpf.FileID, error) {
	return p.active().CalculateMappingFileID(m)
}
func (p *midReadExecProcess) Close() error                      { return p.active().Close() }
func (p *midReadExecProcess) Open(name string) (fs.File, error) { return p.active().Open(name) }

func (p *midReadExecProcess) GetProcessMeta(enrichers []process.MetaEnricher) process.Meta {
	return p.active().GetProcessMeta(enrichers)
}

func (p *midReadExecProcess) IterateMappings(callback func(process.RawMapping) bool) (uint32, error) {
	n, err := p.active().IterateMappings(callback)
	p.switched = true
	return n, err
}

type perMappingProcess struct {
	*exitingProcess
	paths map[uint64]string
}

func (p *perMappingProcess) OpenMappingFile(m *process.RawMapping) (fs.File, error) {
	if path, ok := p.paths[m.Vaddr]; ok {
		return os.Open(path)
	}
	return p.exitingProcess.OpenMappingFile(m)
}

func (p *perMappingProcess) CalculateMappingFileID(m *process.RawMapping) (libpf.FileID, error) {
	if path, ok := p.paths[m.Vaddr]; ok {
		return libpf.FileIDFromExecutableFile(path)
	}
	return p.exitingProcess.CalculateMappingFileID(m)
}

func writeMinimalELF(t *testing.T) string {
	t.Helper()
	const hdrSize = 64
	const phdrSize = 56
	hdr := elf.Header64{
		Ident:     [elf.EI_NIDENT]byte{0x7f, 'E', 'L', 'F', byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT)},
		Type:      uint16(elf.ET_DYN),
		Machine:   uint16(pfelf.CurrentMachine),
		Version:   uint32(elf.EV_CURRENT),
		Phoff:     hdrSize,
		Ehsize:    hdrSize,
		Phentsize: phdrSize,
		Phnum:     1,
	}
	phdr := elf.Prog64{
		Type:   uint32(elf.PT_LOAD),
		Flags:  uint32(elf.PF_R | elf.PF_X),
		Off:    0,
		Vaddr:  0,
		Filesz: 0x1000,
		Memsz:  0x1000,
		Align:  0x1000,
	}
	var buf [0x1000]byte
	_, err := binary.Encode(buf[:hdrSize], binary.LittleEndian, hdr)
	require.NoError(t, err)
	_, err = binary.Encode(buf[hdrSize:hdrSize+phdrSize], binary.LittleEndian, phdr)
	require.NoError(t, err)
	path := t.TempDir() + "/minimal.so"
	require.NoError(t, os.WriteFile(path, buf[:], 0o600))
	return path
}

// An exec detected after the process exited must not undo the exit cleanup:
// processPIDExit already removed the image and processedUntil drops it.
func TestReplaceProcessImageSkipsExitingProcess(t *testing.T) {
	pm, maps, _, exe := newExecTestManager(t, nil)

	const pid libpf.PID = 123
	pm.SynchronizeProcess(execTestProcess(pid, "/bin/first", 1, exe))
	pm.mu.RLock()
	info := pm.pidToProcessInfo[pid]
	pm.mu.RUnlock()
	require.NotNil(t, info)

	pm.processPIDExit(pid)
	pm.replaceProcessImage(pid, info, process.Meta{}, 0, 0)

	pm.mu.RLock()
	require.Same(t, info, pm.pidToProcessInfo[pid], "the exiting image was replaced")
	pm.mu.RUnlock()

	pm.processedUntil(times.GetKTime())
	require.Empty(t, maps.entries)
	require.Zero(t, maps.missingDeletes)
}

func copyTestElf(t *testing.T, src, tag string) string {
	t.Helper()
	data, err := os.ReadFile(src)
	require.NoError(t, err)
	dst := filepath.Join(t.TempDir(), tag)
	// Append a distinct trailer so FileIDFromExecutableFile differs while keeping the ELF valid.
	data = append(data, make([]byte, 4096)...)
	data = append(data, tag...)
	require.NoError(t, os.WriteFile(dst, data, 0o600))
	return dst
}

type contextExecProcess struct {
	*exitingProcess
	rm remotememory.RemoteMemory
}

func (p *contextExecProcess) GetRemoteMemory() remotememory.RemoteMemory {
	return p.rm
}

func (p *contextExecProcess) CalculateMappingFileID(*process.RawMapping) (libpf.FileID, error) {
	return libpf.FileIDFromExecutableFile(p.elfPath)
}

type bytesReaderAt struct {
	regions []struct {
		addr uint64
		data []byte
	}
}

func (r *bytesReaderAt) ReadAt(p []byte, off int64) (int, error) {
	addr := uint64(off)
	for _, reg := range r.regions {
		if addr >= reg.addr && addr+uint64(len(p)) <= reg.addr+uint64(len(reg.data)) {
			copy(p, reg.data[addr-reg.addr:])
			return len(p), nil
		}
	}
	return 0, io.EOF
}

func newContextExecProcess(t *testing.T, pid libpf.PID, image string, inode uint64,
	elfPath, serviceName, labelKey string,
) *contextExecProcess {
	t.Helper()
	const (
		ctxAddr     = uint64(0x4000)
		payloadAddr = uint64(0x5000)
	)
	pb := &processcontextpb.ProcessContext{
		Resource: &resourcepb.Resource{
			Attributes: []*commonpb.KeyValue{
				{
					Key:   "service.name",
					Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: serviceName}},
				},
			},
		},
		Attributes: []*commonpb.KeyValue{
			{
				Key:   "threadlocal.schema_version",
				Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "tlsdesc_v1_dev"}},
			},
			{
				Key: "threadlocal.attribute_key_map",
				Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_ArrayValue{
					ArrayValue: &commonpb.ArrayValue{Values: []*commonpb.AnyValue{
						{Value: &commonpb.AnyValue_StringValue{StringValue: labelKey}},
					}},
				}},
			},
		},
	}
	payload, err := proto.Marshal(pb)
	require.NoError(t, err)

	hdr := make([]byte, 32)
	copy(hdr[:8], "OTEL_CTX")
	binary.LittleEndian.PutUint32(hdr[8:12], 2)
	binary.LittleEndian.PutUint32(hdr[12:16], uint32(len(payload)))
	binary.LittleEndian.PutUint64(hdr[16:24], 1)
	binary.LittleEndian.PutUint64(hdr[24:32], payloadAddr)

	base := execTestProcess(pid, image, inode, elfPath)
	base.mappings = append(base.mappings, process.RawMapping{
		Vaddr:  ctxAddr,
		Length: 0x1000,
		Path:   "[anon:OTEL_CTX]",
	})
	return &contextExecProcess{
		exitingProcess: base,
		rm: remotememory.RemoteMemory{ReaderAt: &bytesReaderAt{regions: []struct {
			addr uint64
			data []byte
		}{
			{addr: ctxAddr, data: hdr},
			{addr: payloadAddr, data: payload},
		}}},
	}
}

func execTestTraceRecord(originID uint16, pid libpf.PID, execID uint64, ktime times.KTime,
	fileID host.FileID, addr uint64, threadLabels []byte,
) []byte {
	frame := libpf.NewEbpfFrame(libpf.NativeFrame, 0, 2, addr)
	frame[1] = uint64(fileID)
	frameBytes := pfunsafe.FromSlice(frame)
	frameEnd := uint16(len(frameBytes))
	threadEnd := frameEnd + uint16(len(threadLabels))
	pad := (8 - int(threadEnd%8)) % 8
	varEnd := threadEnd + uint16(pad)

	header := support.Trace{
		Pid:               uint32(pid),
		Tid:               uint32(pid),
		Ktime:             uint64(ktime),
		Exec_id:           execID,
		Origin:            originID,
		Frame_data_end:    frameEnd,
		Thread_label_end:  threadEnd,
		Golang_label_end:  frameEnd,
		Variable_data_end: varEnd,
		Num_frames:        1,
	}
	var buf bytes.Buffer
	buf.Write(pfunsafe.FromPointer(&header))
	buf.Write(frameBytes)
	buf.Write(threadLabels)
	buf.Write(make([]byte, pad))
	return buf.Bytes()
}

type symbolizingTestInstance struct {
	interpreter.InstanceStubs
	symbol string
}

func (s *symbolizingTestInstance) Detach(_ interpreter.EbpfHandler, _ libpf.PID) error {
	return nil
}

func (s *symbolizingTestInstance) Symbolize(ef libpf.EbpfFrame, frames *libpf.Frames, mapping libpf.FrameMapping) error {
	frames.Append(&libpf.Frame{
		Type:         ef.Type(),
		FunctionName: libpf.Intern(s.symbol),
		Mapping:      mapping,
	})
	return nil
}

type execTestMaps struct {
	testEbpfHandler
	entries        map[libpf.PID]int
	writes         int
	missingDeletes int
}

func (m *execTestMaps) UpdateProcData(_ libpf.InterpreterType, pid libpf.PID, _ unsafe.Pointer) error {
	m.writes++
	m.entries[pid] = m.writes
	return nil
}

func (m *execTestMaps) DeleteProcData(_ libpf.InterpreterType, pid libpf.PID) error {
	if _, ok := m.entries[pid]; !ok {
		m.missingDeletes++
		return ebpf.ErrKeyNotExist
	}
	delete(m.entries, pid)
	return nil
}

type execTestProbe struct {
	links map[libpf.PID][]string
}

func (*execTestProbe) Match(process.Process, *process.RawMapping) bool {
	return true
}

func (p *execTestProbe) Attach(pr process.Process, mapping *process.RawMapping,
	_ libpf.FileID, _ *pfelf.Reference,
) error {
	p.links[pr.PID()] = append(p.links[pr.PID()], mapping.Path)
	return nil
}

func (p *execTestProbe) Detach(pid libpf.PID) {
	delete(p.links, pid)
}
