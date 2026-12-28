// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package processmanager // import "go.opentelemetry.io/ebpf-profiler/processmanager"

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"io"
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
	for idx, image := range []string{"/bin/first", "/bin/second"} {
		pm.SynchronizeProcess(&exitingProcess{
			testProcess: testProcess{
				pid: pid,
				exe: libpf.Intern(image),
				mappings: []process.RawMapping{{
					Vaddr:  0x1000,
					Length: 0x1000,
					Flags:  elf.PF_R | elf.PF_X,
					Device: 1,
					Inode:  uint64(idx + 1),
					Path:   image,
				}},
			},
			elfPath: exe,
		})

		require.Equal(t, idx+1, maps.entries[pid], "the current image lost its Go proc data")
		require.Equal(t, []string{image}, probe.links[pid])
	}

	pm.processPIDExit(pid)
	pm.processedUntil(times.GetKTime())
	require.Empty(t, maps.entries)
	require.Zero(t, maps.missingDeletes)
	require.Empty(t, probe.links)
	require.NoError(t, pm.eim.CleanupUnused(0))
	require.Zero(t, maps.loadedStackDeltas)
}

// TestSynchronizeProcessRestartsWhenExecRacesMappingRead covers an exec between
// reading the executable and reading the mappings: the read sees the old path but
// the new image's mappings. The old image must still be detached before the new
// image's proc data is written, and only once.
func TestSynchronizeProcessRestartsWhenExecRacesMappingRead(t *testing.T) {
	pm, maps, probe, exe := newExecTestManager(t, nil)

	const pid libpf.PID = 123
	pm.SynchronizeProcess(execTestProcess(pid, "/bin/first", 1, exe))
	require.Equal(t, []string{"/bin/first"}, probe.links[pid])
	firstWrite := maps.entries[pid]

	// GetExe returns the old path once, then the new one.
	second := execTestProcess(pid, "/bin/second", 2, exe)
	pm.SynchronizeProcess(&racingExecProcess{exitingProcess: second,
		staleExe: libpf.Intern("/bin/first"), staleReads: 1})

	require.Greater(t, maps.entries[pid], firstWrite, "the new image lost its Go proc data")
	require.Equal(t, []string{"/bin/second"}, probe.links[pid])
	require.Zero(t, maps.missingDeletes)

	pm.mu.RLock()
	require.Equal(t, libpf.Intern("/bin/second"), pm.pidToProcessInfo[pid].meta.Executable)
	pm.mu.RUnlock()

	pm.processPIDExit(pid)
	pm.processedUntil(times.GetKTime())
	require.Empty(t, maps.entries)
	require.Zero(t, maps.missingDeletes)
	require.Empty(t, probe.links)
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
			pid: pid,
			exe: libpf.Intern(image),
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

func TestSynchronizeProcessSamePathExecWithExecEvent(t *testing.T) {
	pm, maps, probe, exe := newExecTestManager(t, nil)
	pm.SetExecEventsEnabled(true)

	const pid libpf.PID = 123
	pm.SynchronizeProcess(execTestProcess(pid, "/bin/app", 1, exe))
	require.Equal(t, 1, maps.entries[pid])
	require.Equal(t, []string{"/bin/app"}, probe.links[pid])

	pm.mu.RLock()
	firstGen := pm.pidToProcessInfo[pid].generation
	pm.mu.RUnlock()

	const execTime = times.KTime(500)
	maps.execTimes = map[libpf.PID]times.KTime{pid: execTime}
	pm.SynchronizeProcess(execTestProcess(pid, "/bin/app", 2, exe))

	require.Equal(t, 2, maps.entries[pid], "same-path exec did not replace Go proc data")
	require.Equal(t, []string{"/bin/app"}, probe.links[pid])
	require.Zero(t, maps.missingDeletes)

	pm.mu.RLock()
	info := pm.pidToProcessInfo[pid]
	require.NotNil(t, info.prev)
	require.Equal(t, execTime, info.execTime)
	require.Equal(t, firstGen, info.prev.generation)
	require.NotEqual(t, firstGen, info.generation)
	secondGen := info.generation
	pm.mu.RUnlock()

	// With exec events enabled, a path change without an exec event must not trigger exec.
	pm.SynchronizeProcess(execTestProcess(pid, "/bin/app-renamed", 2, exe))
	require.Equal(t, 2, maps.entries[pid], "rename without exec event triggered exec replacement")
	require.Zero(t, maps.missingDeletes)

	pm.mu.RLock()
	info = pm.pidToProcessInfo[pid]
	require.Equal(t, secondGen, info.generation)
	require.Equal(t, execTime, info.execTime)
	require.NotNil(t, info.prev)
	require.Nil(t, info.prev.prev)
	pm.mu.RUnlock()

	pm.processPIDExit(pid)
	pm.processedUntil(times.GetKTime())
	require.Empty(t, maps.entries)
	require.Zero(t, maps.missingDeletes)
	require.Empty(t, probe.links)
	require.NoError(t, pm.eim.CleanupUnused(0))
	require.Zero(t, maps.loadedStackDeltas)
}

func TestSynchronizeProcessExecEventRaceDoesNotDoubleHandle(t *testing.T) {
	pm, maps, probe, exe := newExecTestManager(t, nil)
	pm.SetExecEventsEnabled(true)

	const pid libpf.PID = 123
	pm.SynchronizeProcess(execTestProcess(pid, "/bin/first", 1, exe))
	firstWrite := maps.entries[pid]

	// Simulate an exec occurring between the initial GetExe and IterateMappings:
	// TakeExecTime at start returns nothing, then the tracepoint records execTime
	// before the mid-read exeChanged check fires.
	const execTime = times.KTime(700)
	second := execTestProcess(pid, "/bin/second", 2, exe)
	pm.SynchronizeProcess(&execEventRacingProcess{
		racingExecProcess: racingExecProcess{
			exitingProcess: second,
			staleExe:       libpf.Intern("/bin/first"),
			staleReads:     1,
		},
		onSwitch: func() {
			maps.execTimes = map[libpf.PID]times.KTime{pid: execTime}
		},
	})

	require.Greater(t, maps.entries[pid], firstWrite)
	require.Equal(t, []string{"/bin/second"}, probe.links[pid])
	require.Zero(t, maps.missingDeletes)

	pm.mu.RLock()
	info := pm.pidToProcessInfo[pid]
	require.NotNil(t, info.prev)
	require.Nil(t, info.prev.prev, "exec was double-handled into two prev links")
	require.Equal(t, execTime, info.execTime)
	pm.mu.RUnlock()

	pm.processPIDExit(pid)
	pm.processedUntil(times.GetKTime())
	require.NoError(t, pm.eim.CleanupUnused(0))
	require.Zero(t, maps.loadedStackDeltas)
}

func TestTraceLookupSelectsImageByExecTime(t *testing.T) {
	exe, err := os.Executable()
	require.NoError(t, err)
	firstElf := copyTestElf(t, exe, "first-image-bytes")
	secondElf := copyTestElf(t, exe, "second-image-bytes")

	fid1, err := libpf.FileIDFromExecutableFile(firstElf)
	require.NoError(t, err)
	fid2, err := libpf.FileIDFromExecutableFile(secondElf)
	require.NoError(t, err)
	require.NotEqual(t, fid1, fid2)

	hostFID1 := host.FileIDFromLibpf(fid1)
	hostFID2 := host.FileIDFromLibpf(fid2)

	imageName := "first"
	enricher := process.MetaEnricherFunc(func(_ string, meta *process.Meta) {
		meta.EnvVariables = map[libpf.String]libpf.String{
			libpf.Intern("IMAGE"): libpf.Intern(imageName),
		}
	})

	capture := &traceCapture{}
	hooks := &resourceHooks{}
	maps := &execTestMaps{entries: make(map[libpf.PID]int)}
	pm, err := New(Config{
		InterpretersConfig:    interpreterconfig.NoInterpreters(),
		MonitorInterval:       time.Hour,
		ExecutableUnloadDelay: time.Hour,
		EbpfHandler:           maps,
		StackDeltaProvider:    oneBlockDeltaProvider{},
		IncludeEnvVars:        libpf.Set[string]{},
		ProcessMetaEnrichers:  []process.MetaEnricher{enricher},
		TraceReporter:         capture,
		ExecEventsEnabled:     true,
	})
	require.NoError(t, err)
	t.Cleanup(pm.Close)

	originID, err := pm.origins.Register(&OriginEntry{
		Meta: &samples.TypeMetadata{
			SampleTypes:  []samples.SampleType{{Type: "samples", Unit: "count"}},
			AppendValues: samples.AppendFirstContextValue,
		},
		Hooks: hooks,
	})
	require.NoError(t, err)

	const pid libpf.PID = 123
	pm.SynchronizeProcess(newContextExecProcess(t, pid, "/bin/app", 1, firstElf, "svc-first", "first.key"))

	pm.mu.RLock()
	firstMapping := pm.pidToProcessInfo[pid].mappings[0]
	addr1 := uint64(firstMapping.FrameMapping.Value().Start) + 0x10
	pm.mu.RUnlock()

	const execTime = times.KTime(2000)
	imageName = "second"
	maps.execTimes = map[libpf.PID]times.KTime{pid: execTime}
	pm.SynchronizeProcess(newContextExecProcess(t, pid, "/bin/app", 2, secondElf, "svc-second", "second.key"))

	pm.mu.RLock()
	secondMapping := pm.pidToProcessInfo[pid].mappings[0]
	addr2 := uint64(secondMapping.FrameMapping.Value().Start) + 0x10
	pm.mu.RUnlock()

	// Trace before execTime must resolve against the first image.
	require.NoError(t, pm.HandleTraceSync(
		execTestTraceRecord(originID, pid, execTime-1, hostFID1, addr1, []byte{0, 2, 'v', '1'})))
	require.Len(t, capture.traces, 1)
	wantFirstAttrs := attribute.NewSet(attribute.String("service.name", "svc-first"))
	require.Equal(t, wantFirstAttrs.Equivalent(), hooks.got.ResourceAttrs.Equivalent())
	require.Equal(t, map[libpf.String]libpf.String{libpf.Intern("IMAGE"): libpf.Intern("first")}, hooks.got.EnvVars)
	require.Equal(t, map[libpf.String]libpf.String{libpf.Intern("first.key"): libpf.Intern("v1")},
		capture.traces[0].CustomLabels)
	require.True(t, capture.traces[0].Frames[0].Value().Mapping.Valid())
	require.Equal(t, fid1, capture.traces[0].Frames[0].Value().Mapping.Value().File.Value().FileID)

	// A trace before execTime referencing the second image mapping must not resolve against it.
	require.NoError(t, pm.HandleTraceSync(
		execTestTraceRecord(originID, pid, execTime-1, hostFID2, addr2+0x20, nil)))
	require.False(t, capture.traces[1].Frames[0].Value().Mapping.Valid())

	// Trace at execTime must resolve against the second image.
	require.NoError(t, pm.HandleTraceSync(
		execTestTraceRecord(originID, pid, execTime, hostFID2, addr2, []byte{0, 2, 'v', '2'})))
	wantSecondAttrs := attribute.NewSet(attribute.String("service.name", "svc-second"))
	require.Equal(t, wantSecondAttrs.Equivalent(), hooks.got.ResourceAttrs.Equivalent())
	require.Equal(t, map[libpf.String]libpf.String{libpf.Intern("IMAGE"): libpf.Intern("second")}, hooks.got.EnvVars)
	require.Equal(t, map[libpf.String]libpf.String{libpf.Intern("second.key"): libpf.Intern("v2")},
		capture.traces[2].CustomLabels)
	require.True(t, capture.traces[2].Frames[0].Value().Mapping.Valid())
	require.Equal(t, fid2, capture.traces[2].Frames[0].Value().Mapping.Value().File.Value().FileID)

	// A trace at execTime referencing the first image mapping must not resolve against it.
	require.NoError(t, pm.HandleTraceSync(
		execTestTraceRecord(originID, pid, execTime, hostFID1, addr1+0x20, nil)))
	require.False(t, capture.traces[3].Frames[0].Value().Mapping.Valid())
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
		ExecEventsEnabled:     true,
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
	pm.SynchronizeProcess(execTestProcess(pid, "/bin/first", 1, firstElf))

	const exec1 = times.KTime(1000)
	maps.execTimes = map[libpf.PID]times.KTime{pid: exec1}
	pm.SynchronizeProcess(execTestProcess(pid, "/bin/second", 2, secondElf))

	const exec2 = times.KTime(2000)
	maps.execTimes = map[libpf.PID]times.KTime{pid: exec2}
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

	require.NoError(t, pm.HandleTraceSync(execTestTraceRecord(originID, pid, exec1-1, 0, 0, nil)))
	require.Equal(t, libpf.Intern("/bin/first"), capture.keys[0].ExecutablePath)

	// At exec1: first image is dropped, second image stays.
	pm.processedUntil(exec1)
	pm.mu.RLock()
	require.NotNil(t, info.prev)
	require.Nil(t, info.prev.prev)
	_, tracked = pm.pidsWithPrev[pid]
	require.True(t, tracked)
	pm.mu.RUnlock()

	require.NoError(t, pm.HandleTraceSync(execTestTraceRecord(originID, pid, exec2-1, 0, 0, nil)))
	require.Equal(t, libpf.Intern("/bin/second"), capture.keys[1].ExecutablePath)

	// At exec2: second image is dropped and PID leaves pidsWithPrev.
	pm.processedUntil(exec2)
	pm.mu.RLock()
	require.Nil(t, info.prev)
	_, tracked = pm.pidsWithPrev[pid]
	require.False(t, tracked)
	pm.mu.RUnlock()

	require.NoError(t, pm.HandleTraceSync(execTestTraceRecord(originID, pid, exec2+1, 0, 0, nil)))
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
		ExecEventsEnabled:     true,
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
		NumFrames: 1,
		FrameData: pidFrame,
	}, nil)
	pm.handleDecodedTrace(&traceEvent{
		PID:       pid,
		TID:       pid,
		KTime:     101,
		NumFrames: 1,
		FrameData: pidFrame,
	}, nil)
	require.Len(t, capture.traces, 2)
	require.Equal(t, libpf.Intern("sym-v1"), capture.traces[0].Frames[0].Value().FunctionName)
	require.Equal(t, libpf.Intern("sym-v1"), capture.traces[1].Frames[0].Value().FunctionName)
	require.Equal(t, uint64(1), pm.frameCacheMiss.Load())
	require.Equal(t, uint64(1), pm.frameCacheHit.Load())

	// Exec to image 2 at the same path: cached sym-v1 must not be returned.
	maps.execTimes = map[libpf.PID]times.KTime{pid: 200}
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
		NumFrames: 1,
		FrameData: pidFrame,
	}, nil)
	require.Len(t, capture.traces, 3)
	require.Equal(t, libpf.Intern("sym-v2"), capture.traces[2].Frames[0].Value().FunctionName)

	// Exit and PID reuse for image 3: neither sym-v1 nor sym-v2 may be returned.
	pm.processPIDExit(pid)
	pm.processedUntil(times.GetKTime())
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
		NumFrames: 1,
		FrameData: pidFrame,
	}, nil)
	require.Len(t, capture.traces, 4)
	require.Equal(t, libpf.Intern("sym-v3"), capture.traces[3].Frames[0].Value().FunctionName)
}

type execEventRacingProcess struct {
	racingExecProcess
	onSwitch func()
}

func (p *execEventRacingProcess) GetExe() (libpf.String, error) {
	wasStale := p.staleReads > 0
	exe, err := p.racingExecProcess.GetExe()
	if wasStale && p.staleReads == 0 && p.onSwitch != nil {
		p.onSwitch()
		p.onSwitch = nil
	}
	return exe, err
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

func execTestTraceRecord(originID uint16, pid libpf.PID, ktime times.KTime,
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

func (s *symbolizingTestInstance) Symbolize(ef libpf.EbpfFrame, frames *libpf.Frames, _ libpf.FrameMapping) error {
	frames.Append(&libpf.Frame{
		Type:         ef.Type(),
		FunctionName: libpf.Intern(s.symbol),
	})
	return nil
}
