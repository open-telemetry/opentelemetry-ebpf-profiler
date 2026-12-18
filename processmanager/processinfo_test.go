package processmanager // import "go.opentelemetry.io/ebpf-profiler/processmanager"

import (
	"debug/elf"
	"errors"
	"fmt"
	"io/fs"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/host"
	"go.opentelemetry.io/ebpf-profiler/interpreter"
	"go.opentelemetry.io/ebpf-profiler/libc"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/lpm"
	"go.opentelemetry.io/ebpf-profiler/metrics"
	sdtypes "go.opentelemetry.io/ebpf-profiler/nativeunwind/stackdeltatypes"
	"go.opentelemetry.io/ebpf-profiler/process"
	pmebpf "go.opentelemetry.io/ebpf-profiler/processmanager/ebpfapi"
	"go.opentelemetry.io/ebpf-profiler/remotememory"
	"go.opentelemetry.io/ebpf-profiler/reporter"
	"go.opentelemetry.io/ebpf-profiler/times"
	"go.opentelemetry.io/ebpf-profiler/util"
)

type TestInstance struct {
	interpreter.InstanceStubs
	info                  libc.LibcInfo
	syncMappings          []process.RawMapping
	usesAnonymousMappings bool
}

func (ti *TestInstance) UpdateLibcInfo(_ interpreter.EbpfHandler, _ libpf.PID, info libc.LibcInfo) error {
	ti.info = info
	return nil
}

func (ti *TestInstance) Detach(_ interpreter.EbpfHandler, _ libpf.PID) error {
	return nil
}

func (ti *TestInstance) UsesAnonymousMappings() bool {
	return ti.usesAnonymousMappings
}

func (ti *TestInstance) SynchronizeMappings(_ interpreter.EbpfHandler,
	_ reporter.ExecutableReporter, _ process.Process, mappings []process.RawMapping,
) error {
	ti.syncMappings = append([]process.RawMapping(nil), mappings...)
	return nil
}

type testInterpreterData struct {
	attach func(interpreter.EbpfHandler, libpf.PID, libpf.Address, remotememory.RemoteMemory) (
		interpreter.Instance, error)
}

func (td *testInterpreterData) Attach(ebpf interpreter.EbpfHandler, pid libpf.PID,
	bias libpf.Address, rm remotememory.RemoteMemory,
) (interpreter.Instance, error) {
	return td.attach(ebpf, pid, bias, rm)
}

func (td *testInterpreterData) Unload(interpreter.EbpfHandler) {}

type testEbpfHandler struct {
	// loadedStackDeltas counts the executables whose stack deltas are in the eBPF maps.
	loadedStackDeltas int

	pidPageMappingInfoUpdates []struct {
		pid    libpf.PID
		prefix lpm.Prefix
		fileID uint64
		bias   uint64
	}
}

func (h *testEbpfHandler) UpdateInterpreterOffsets(uint16, host.FileID, []util.Range) error {
	return nil
}

func (h *testEbpfHandler) DeleteInterpreterOffsets(host.FileID) error {
	return nil
}

func (h *testEbpfHandler) UpdateProcData(libpf.InterpreterType, libpf.PID, unsafe.Pointer) error {
	return nil
}

func (h *testEbpfHandler) DeleteProcData(libpf.InterpreterType, libpf.PID) error {
	return nil
}

func (h *testEbpfHandler) UpdatePidInterpreterMapping(
	libpf.PID, lpm.Prefix, uint8, host.FileID, uint64,
) error {
	return nil
}

func (h *testEbpfHandler) DeletePidInterpreterMapping(libpf.PID, lpm.Prefix) error {
	return nil
}

func (h *testEbpfHandler) RemoveReportedPID(libpf.PID) {}

func (h *testEbpfHandler) UpdateUnwindInfo(uint16, sdtypes.UnwindInfo) error {
	return nil
}

func (h *testEbpfHandler) UpdateExeIDToStackDeltas(
	host.FileID, []pmebpf.StackDelta, []pmebpf.StackDeltaPageDesc, uint64,
) (uint32, error) {
	h.loadedStackDeltas++
	// Zero entries means no stack deltas were loaded, so the manager would never unload them.
	return 1, nil
}

func (h *testEbpfHandler) DeleteExeIDToStackDeltas(host.FileID) error {
	h.loadedStackDeltas--
	return nil
}

func (h *testEbpfHandler) UpdatePidPageMappingInfo(pid libpf.PID, prefix lpm.Prefix,
	fileID, bias uint64,
) error {
	h.pidPageMappingInfoUpdates = append(h.pidPageMappingInfoUpdates, struct {
		pid    libpf.PID
		prefix lpm.Prefix
		fileID uint64
		bias   uint64
	}{pid: pid, prefix: prefix, fileID: fileID, bias: bias})
	return nil
}

func (h *testEbpfHandler) DeletePidPageMappingInfo(libpf.PID, []lpm.Prefix) (uint64, error) {
	return 0, nil
}

func (h *testEbpfHandler) CollectMetrics() []metrics.Metric {
	return nil
}

func (h *testEbpfHandler) SupportsLPMTrieBatchOperations() bool {
	return false
}

type testProcess struct {
	pid      libpf.PID
	exe      libpf.String
	mappings []process.RawMapping
}

func (tp *testProcess) PID() libpf.PID {
	return tp.pid
}

func (tp *testProcess) GetMachineData() process.MachineData {
	return process.MachineData{}
}

func (tp *testProcess) GetProcessMeta(enrichers []process.MetaEnricher) process.Meta {
	meta := process.Meta{Executable: tp.exe}
	for _, e := range enrichers {
		e.EnrichMeta(fmt.Sprintf("/proc/%d", tp.pid), &meta)
	}
	return meta
}

func (tp *testProcess) GetExe() (libpf.String, error) {
	return tp.exe, nil
}

func (tp *testProcess) IterateMappings(callback func(process.RawMapping) bool) (uint32, error) {
	for _, m := range tp.mappings {
		if !callback(m) {
			return 0, process.ErrCallbackStopped
		}
	}
	return 0, nil
}

func (tp *testProcess) GetThreads() ([]process.ThreadInfo, error) {
	return nil, nil
}

func (tp *testProcess) GetRemoteMemory() remotememory.RemoteMemory {
	return remotememory.RemoteMemory{}
}

func (tp *testProcess) OpenMappingFile(*process.RawMapping) (fs.File, error) {
	return nil, errors.New("not implemented")
}

func (tp *testProcess) GetMappingFileLastModified(*process.RawMapping) int64 {
	return 0
}

func (tp *testProcess) CalculateMappingFileID(*process.RawMapping) (libpf.FileID, error) {
	return libpf.FileID{}, errors.New("not implemented")
}

func (tp *testProcess) Close() error {
	return nil
}

func (tp *testProcess) Open(string) (fs.File, error) {
	return nil, errors.New("not implemented")
}

func TestAssignLibcInfoMergesLibcInfo(t *testing.T) {
	assert := assert.New(t)

	pid := libpf.PID(1)
	odid := util.OnDiskFileIdentifier{
		DeviceID: 1,
		InodeNum: 1,
	}

	interp := TestInstance{}

	pm := ProcessManager{
		interpreters: map[libpf.PID]map[util.OnDiskFileIdentifier]interpreter.Instance{
			pid: {
				odid: &interp,
			},
		},
		pidToProcessInfo: map[libpf.PID]*processInfo{
			pid: {},
		},
	}

	libcInfoWithTSD := libc.LibcInfo{
		TSDInfo: libc.TSDInfo{
			Offset:     8,
			Multiplier: 8,
			Indirect:   0,
		},
		DTVInfo: libc.DTVInfo{},
	}
	pm.assignLibcInfo(pid, &libcInfoWithTSD)

	assert.Equal(libcInfoWithTSD, interp.info)

	libcInfoWithDTV := libc.LibcInfo{
		TSDInfo: libc.TSDInfo{},
		DTVInfo: libc.DTVInfo{
			Offset:     -8,
			Multiplier: 16,
		},
	}

	merged := libcInfoWithTSD
	merged.Merge(libcInfoWithDTV)

	pm.assignLibcInfo(pid, &libcInfoWithDTV)
	assert.Equal(merged, interp.info)
	assert.Equal(libcInfoWithTSD.TSDInfo, interp.info.TSDInfo)
	assert.Equal(libcInfoWithDTV.DTVInfo, interp.info.DTVInfo)

	pm.assignLibcInfo(pid, &merged)
	assert.Equal(merged, interp.info)
	assert.Equal(libcInfoWithTSD.TSDInfo, interp.info.TSDInfo)
	assert.Equal(libcInfoWithDTV.DTVInfo, interp.info.DTVInfo)
}

func TestHandleNewInterpreterRecordsAnonymousMappingInterestLocally(t *testing.T) {
	require := require.New(t)
	pid := libpf.PID(123)
	oid := util.OnDiskFileIdentifier{DeviceID: 1, InodeNum: 2}
	pm := &ProcessManager{
		ebpf:             &testEbpfHandler{},
		interpreters:     make(map[libpf.PID]map[util.OnDiskFileIdentifier]interpreter.Instance),
		pidToProcessInfo: map[libpf.PID]*processInfo{pid: {}},
	}
	data := &testInterpreterData{
		attach: func(interpreter.EbpfHandler, libpf.PID, libpf.Address,
			remotememory.RemoteMemory,
		) (interpreter.Instance, error) {
			return &TestInstance{usesAnonymousMappings: true}, nil
		},
	}

	anonymousMappingsWanted, newInterpreterAttached, err := pm.handleNewInterpreter(
		process.New(pid, pid), 0, oid, data, false)
	require.NoError(err)
	require.Contains(pm.interpreters[pid], oid)
	require.True(anonymousMappingsWanted)
	require.True(newInterpreterAttached)
}

func TestHandleNewInterpreterDoesNotAssignOnAttachFailure(t *testing.T) {
	require := require.New(t)
	pid := libpf.PID(123)
	oid := util.OnDiskFileIdentifier{DeviceID: 1, InodeNum: 2}
	attachErr := errors.New("attach failed")
	pm := &ProcessManager{
		ebpf:             &testEbpfHandler{},
		interpreters:     make(map[libpf.PID]map[util.OnDiskFileIdentifier]interpreter.Instance),
		pidToProcessInfo: map[libpf.PID]*processInfo{pid: {}},
	}
	data := &testInterpreterData{
		attach: func(interpreter.EbpfHandler, libpf.PID, libpf.Address,
			remotememory.RemoteMemory,
		) (interpreter.Instance, error) {
			return nil, attachErr
		},
	}

	anonymousMappingsWanted, newInterpreterAttached, err := pm.handleNewInterpreter(
		process.New(pid, pid), 0, oid, data, false)
	require.ErrorIs(err, attachErr)
	require.False(anonymousMappingsWanted)
	require.False(newInterpreterAttached)
	require.NotContains(pm.interpreters, pid)
}

func TestHandleNewInterpreterKeepsExistingInterpreter(t *testing.T) {
	require := require.New(t)
	pid := libpf.PID(123)
	oldOID := util.OnDiskFileIdentifier{DeviceID: 1, InodeNum: 1}
	newOID := util.OnDiskFileIdentifier{DeviceID: 1, InodeNum: 2}
	pm := &ProcessManager{
		ebpf: &testEbpfHandler{},
		interpreters: map[libpf.PID]map[util.OnDiskFileIdentifier]interpreter.Instance{
			pid: {oldOID: &TestInstance{usesAnonymousMappings: true}},
		},
		pidToProcessInfo: map[libpf.PID]*processInfo{pid: {}},
	}
	data := &testInterpreterData{
		attach: func(interpreter.EbpfHandler, libpf.PID, libpf.Address,
			remotememory.RemoteMemory,
		) (interpreter.Instance, error) {
			return &TestInstance{usesAnonymousMappings: true}, nil
		},
	}

	anonymousMappingsWanted, newInterpreterAttached, err := pm.handleNewInterpreter(
		process.New(pid, pid), 0, newOID, data, true)
	require.NoError(err)
	require.Contains(pm.interpreters[pid], oldOID)
	require.Contains(pm.interpreters[pid], newOID)
	require.True(anonymousMappingsWanted)
	require.True(newInterpreterAttached)
}

func TestProcessRemovedInterpretersClearsAnonymousMappingInterest(t *testing.T) {
	require := require.New(t)
	pid := libpf.PID(123)
	oid := util.OnDiskFileIdentifier{DeviceID: 1, InodeNum: 2}
	ebpf := &testEbpfHandler{}
	pm := &ProcessManager{
		ebpf:                     ebpf,
		interpreterTracerEnabled: true,
		interpreters: map[libpf.PID]map[util.OnDiskFileIdentifier]interpreter.Instance{
			pid: {oid: &TestInstance{usesAnonymousMappings: true}},
		},
	}

	anonymousMappingsWanted := pm.processRemovedInterpreters(
		pid, libpf.Set[util.OnDiskFileIdentifier]{})

	require.NotContains(pm.interpreters, pid)
	require.False(anonymousMappingsWanted)
}

func TestProcessRemovedInterpretersKeepsAnonymousMappingInterestWhenInterpreterRemains(t *testing.T) {
	require := require.New(t)
	pid := libpf.PID(123)
	keptOID := util.OnDiskFileIdentifier{DeviceID: 1, InodeNum: 1}
	removedOID := util.OnDiskFileIdentifier{DeviceID: 1, InodeNum: 2}
	ebpf := &testEbpfHandler{}
	pm := &ProcessManager{
		ebpf:                     ebpf,
		interpreterTracerEnabled: true,
		interpreters: map[libpf.PID]map[util.OnDiskFileIdentifier]interpreter.Instance{
			pid: {
				keptOID:    &TestInstance{usesAnonymousMappings: true},
				removedOID: &TestInstance{usesAnonymousMappings: true},
			},
		},
	}

	anonymousMappingsWanted := pm.processRemovedInterpreters(pid,
		libpf.Set[util.OnDiskFileIdentifier]{keptOID: libpf.Void{}})

	require.Contains(pm.interpreters[pid], keptOID)
	require.NotContains(pm.interpreters[pid], removedOID)
	require.True(anonymousMappingsWanted)
}

func TestProcessPIDExitRemovesInterpreters(t *testing.T) {
	require := require.New(t)
	pid := libpf.PID(123)
	ebpf := &testEbpfHandler{}
	pm := &ProcessManager{
		ebpf:                     ebpf,
		interpreterTracerEnabled: true,
		interpreters: map[libpf.PID]map[util.OnDiskFileIdentifier]interpreter.Instance{
			pid: {
				{DeviceID: 1, InodeNum: 2}: &TestInstance{usesAnonymousMappings: true},
			},
		},
		pidToProcessInfo: map[libpf.PID]*processInfo{pid: {}},
		exitEvents:       make(map[libpf.PID]times.KTime),
	}

	pm.processPIDExit(pid)
	require.NotContains(pm.interpreters, pid)
}

func TestSynchronizeProcessUpdatesAnonymousMappingInterest(t *testing.T) {
	require := require.New(t)
	pid := libpf.PID(123)
	oid := util.OnDiskFileIdentifier{DeviceID: 1, InodeNum: 2}
	ebpf := &testEbpfHandler{}
	pm := &ProcessManager{
		ebpf:                     ebpf,
		interpreterTracerEnabled: true,
		interpreters: map[libpf.PID]map[util.OnDiskFileIdentifier]interpreter.Instance{
			pid: {oid: &TestInstance{usesAnonymousMappings: true}},
		},
		pidToProcessInfo: map[libpf.PID]*processInfo{pid: {}},
		exitEvents:       make(map[libpf.PID]times.KTime),
	}

	pm.SynchronizeProcess(&testProcess{pid: pid})

	require.Equal([]struct {
		pid    libpf.PID
		prefix lpm.Prefix
		fileID uint64
		bias   uint64
	}{{pid: pid, prefix: dummyPrefix}}, ebpf.pidPageMappingInfoUpdates)
}

func TestSynchronizeProcessSkipsDllMappingsWithoutAnonymousMappingInterest(t *testing.T) {
	require := require.New(t)
	pid := libpf.PID(123)
	oid := util.OnDiskFileIdentifier{DeviceID: 1, InodeNum: 2}
	instance := &TestInstance{}
	interpreterMapping := process.RawMapping{
		Vaddr:  0x1000,
		Length: 0x1000,
		Flags:  elf.PF_R | elf.PF_X,
		Device: oid.DeviceID,
		Inode:  oid.InodeNum,
		Path:   "/tmp/interpreter",
	}
	pm := &ProcessManager{
		ebpf:                     &testEbpfHandler{},
		interpreterTracerEnabled: true,
		interpreters: map[libpf.PID]map[util.OnDiskFileIdentifier]interpreter.Instance{
			pid: {oid: instance},
		},
		pidToProcessInfo: map[libpf.PID]*processInfo{
			pid: {
				mappings: []Mapping{
					{
						FrameMapping: libpf.NewFrameMapping(libpf.FrameMappingData{
							File: libpf.NewFrameMappingFile(libpf.FrameMappingFileData{
								FileID:   libpf.NewFileID(1, 0),
								FileName: libpf.Intern("interpreter"),
							}),
							Start: 0,
							End:   libpf.Address(interpreterMapping.Length),
						}),
						Vaddr:    libpf.Address(interpreterMapping.Vaddr),
						identity: mappingIdentity(&interpreterMapping),
					},
				},
			},
		},
		exitEvents: make(map[libpf.PID]times.KTime),
	}

	pm.SynchronizeProcess(&testProcess{
		pid: pid,
		mappings: []process.RawMapping{
			interpreterMapping,
			{
				Vaddr:  0x3000,
				Length: 0x1000,
				Flags:  elf.PF_R,
				Device: 3,
				Inode:  4,
				Path:   "/tmp/assembly.dll",
			},
		},
	})

	require.Empty(instance.syncMappings)
}

func TestIsInterpreterMapping(t *testing.T) {
	tests := []struct {
		name string
		m    process.RawMapping
		want bool
	}{
		{
			name: "anonymous executable",
			m:    process.RawMapping{Flags: elf.PF_R | elf.PF_X},
			want: true,
		},
		{
			name: "anonymous non-executable",
			m:    process.RawMapping{Flags: elf.PF_R},
		},
		{
			name: "prctl-named anonymous non-executable",
			m: process.RawMapping{
				Flags: elf.PF_R,
				Path:  "[anon:Ruby:rb_jit_reserve_addr_space]",
			},
			want: true,
		},
		{
			name: "dll",
			m:    process.RawMapping{Flags: elf.PF_R, Path: "/tmp/assembly.dll"},
			want: true,
		},
		{
			name: "file backed executable",
			m:    process.RawMapping{Flags: elf.PF_R | elf.PF_X, Path: "/tmp/interpreter"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			require.Equal(t, test.want, isInterpreterMapping(&test.m))
		})
	}
}

func TestInterpreterMappingCollectorFlushesFirstPassMappingsAfterEnable(t *testing.T) {
	collector := newInterpreterMappingCollector(8)
	pending := []process.RawMapping{
		{Vaddr: 0x1000, Flags: elf.PF_R | elf.PF_X},
		{Vaddr: 0x2000, Flags: elf.PF_R, Path: "[anon:Ruby:rb_jit_reserve_addr_space]"},
		{Vaddr: 0x2800, Flags: elf.PF_R},
		{Vaddr: 0x3000, Flags: elf.PF_R | elf.PF_X},
		{Vaddr: 0x4000, Flags: elf.PF_R | elf.PF_X, Path: "/tmp/interpreter"},
	}
	for _, m := range pending {
		collector.add(m, false)
	}
	require.Empty(t, collector.mappings())

	collector.enable()
	collector.add(process.RawMapping{
		Vaddr: 0x5000,
		Flags: elf.PF_R,
		Path:  "/tmp/assembly.dll",
	}, true)

	require.Equal(t, []process.RawMapping{
		{Vaddr: 0x1000, Flags: elf.PF_R | elf.PF_X},
		{Vaddr: 0x2000, Flags: elf.PF_R, Path: "[anon:Ruby:rb_jit_reserve_addr_space]"},
		{Vaddr: 0x3000, Flags: elf.PF_R | elf.PF_X},
		{Vaddr: 0x5000, Flags: elf.PF_R, Path: "/tmp/assembly.dll"},
	}, collector.mappings())
}

// TestSynchronizeProcessRunEnrichers verifies that meta enrichers run at process
// discovery and again when the executable changes, so that enricher-produced
// ExtraMeta is not lost when process metadata is refetched.
func TestSynchronizeProcessRunEnrichers(t *testing.T) {
	require := require.New(t)
	pid := libpf.PID(123)
	key := libpf.Intern("test.key")
	enricherCalls := 0
	enricher := process.MetaEnricherFunc(func(procBase string, meta *process.Meta) {
		enricherCalls++
		require.Equal(fmt.Sprintf("/proc/%d", pid), procBase)
		meta.ExtraMeta = map[libpf.String]string{key: meta.Executable.String()}
	})

	pm := &ProcessManager{
		ebpf:             &testEbpfHandler{},
		interpreters:     make(map[libpf.PID]map[util.OnDiskFileIdentifier]interpreter.Instance),
		pidToProcessInfo: make(map[libpf.PID]*processInfo),
		exitEvents:       make(map[libpf.PID]times.KTime),
		metaEnrichers:    []process.MetaEnricher{enricher},
	}

	// Process first seen: gather and enrich metadata.
	pm.SynchronizeProcess(&testProcess{pid: pid, exe: libpf.Intern("foobar")})
	require.Equal(1, enricherCalls)
	meta, _ := pm.metaForPID(pid)
	require.Equal("foobar", meta.ExtraMeta[key])

	// Unchanged executable: don't refetch metadata, don't enrich.
	pm.SynchronizeProcess(&testProcess{pid: pid, exe: libpf.Intern("foobar")})
	require.Equal(1, enricherCalls)

	// Executable changed: refetch metadata and enrich.
	pm.SynchronizeProcess(&testProcess{pid: pid, exe: libpf.Intern("foobarbaz")})
	require.Equal(2, enricherCalls)
	meta, _ = pm.metaForPID(pid)
	require.Equal("foobarbaz", meta.ExtraMeta[key])
}

// TestSynchronizeMappingIgnoresNonELFTargets verifies that mappings which cannot
// be a file-backed ELF probe/unwind target are ignored without touching eBPF
// state or creating process info.
func TestSynchronizeMappingIgnoresNonELFTargets(t *testing.T) {
	pid := libpf.PID(123)
	for _, tc := range []struct {
		name string
		m    process.RawMapping
	}{
		{"non-executable", process.RawMapping{
			Vaddr: 0x1000, Length: 0x1000, Flags: elf.PF_R,
			Device: 1, Inode: 2, Path: "/usr/lib/libc.so.6",
		}},
		{"anonymous executable", process.RawMapping{
			Vaddr: 0x1000, Length: 0x1000, Flags: elf.PF_R | elf.PF_X,
		}},
		{"memfd executable", process.RawMapping{
			Vaddr: 0x1000, Length: 0x1000, Flags: elf.PF_R | elf.PF_X,
			Device: 1, Inode: 2, Path: "/memfd:jit",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ebpf := &testEbpfHandler{}
			pm := &ProcessManager{
				ebpf:             ebpf,
				interpreters:     make(map[libpf.PID]map[util.OnDiskFileIdentifier]interpreter.Instance),
				pidToProcessInfo: make(map[libpf.PID]*processInfo),
				exitEvents:       make(map[libpf.PID]times.KTime),
			}
			pm.SynchronizeMapping(&testProcess{pid: pid}, &tc.m)
			require.Empty(t, ebpf.pidPageMappingInfoUpdates)
			require.NotContains(t, pm.pidToProcessInfo, pid)
		})
	}
}

// TestSynchronizeMappingIgnoresUntrackedProcess verifies that an mmap event for
// a not-yet-tracked process is a no-op: bootstrapping is left to the CPU
// profiler's reported_pids path (a full SynchronizeProcess on first sample).
func TestSynchronizeMappingIgnoresUntrackedProcess(t *testing.T) {
	require := require.New(t)
	pid := libpf.PID(123)
	ebpf := &testEbpfHandler{}
	pm := &ProcessManager{
		ebpf:             ebpf,
		interpreters:     make(map[libpf.PID]map[util.OnDiskFileIdentifier]interpreter.Instance),
		pidToProcessInfo: make(map[libpf.PID]*processInfo),
		exitEvents:       make(map[libpf.PID]times.KTime),
	}
	m := process.RawMapping{
		Vaddr: 0x1000, Length: 0x1000, Flags: elf.PF_R | elf.PF_X,
		Device: 1, Inode: 2, Path: "/usr/lib/libc.so.6",
	}

	pm.SynchronizeMapping(&testProcess{pid: pid}, &m)

	require.NotContains(pm.pidToProcessInfo, pid)
	require.Empty(ebpf.pidPageMappingInfoUpdates)
}

// TestSynchronizeMappingSkipsKnownMapping verifies that a repeated mmap event
// for a mapping already recorded is a no-op: no eBPF churn and no re-attach.
func TestSynchronizeMappingSkipsKnownMapping(t *testing.T) {
	require := require.New(t)
	pid := libpf.PID(123)
	ebpf := &testEbpfHandler{}
	attacher := &recordingProbeAttacher{}
	m := process.RawMapping{
		Vaddr: 0x1000, Length: 0x1000, Flags: elf.PF_R | elf.PF_X,
		Device: 1, Inode: 2, Path: "/usr/lib/libc.so.6",
	}
	pm := &ProcessManager{
		ebpf:           ebpf,
		probeAttachers: []ProbeAttacher{attacher},
		attachedProbes: make(map[libpf.PID]map[ProbeAttacher]libpf.Void),
		interpreters:   make(map[libpf.PID]map[util.OnDiskFileIdentifier]interpreter.Instance),
		exitEvents:     make(map[libpf.PID]times.KTime),
		pidToProcessInfo: map[libpf.PID]*processInfo{
			pid: {mappings: []Mapping{{
				Vaddr: libpf.Address(m.Vaddr), Length: m.Length,
				Device: m.Device, Inode: m.Inode,
			}}},
		},
	}

	pm.SynchronizeMapping(&testProcess{pid: pid}, &m)

	require.Empty(ebpf.pidPageMappingInfoUpdates)
	require.Nil(attacher.attachedMapping)
}

// TestSynchronizeMappingAbortsDuringCleanup verifies that a mapping for a tracked
// PID pending exit cleanup is dropped without mutating its mapping set.
func TestSynchronizeMappingAbortsDuringCleanup(t *testing.T) {
	pid := libpf.PID(123)
	ebpf := &testEbpfHandler{}
	info := &processInfo{}
	pm := &ProcessManager{
		ebpf:             ebpf,
		interpreters:     make(map[libpf.PID]map[util.OnDiskFileIdentifier]interpreter.Instance),
		pidToProcessInfo: map[libpf.PID]*processInfo{pid: info},
		exitEvents:       map[libpf.PID]times.KTime{pid: 1},
	}
	m := process.RawMapping{
		Vaddr: 0x1000, Length: 0x1000, Flags: elf.PF_R | elf.PF_X,
		Device: 1, Inode: 2, Path: "/usr/lib/libc.so.6",
	}

	pm.SynchronizeMapping(&testProcess{pid: pid}, &m)

	require.Empty(t, ebpf.pidPageMappingInfoUpdates)
	require.Empty(t, info.mappings)
}

// TestSynchronizeMappingResyncsOnVaddrConflict verifies that when a different
// mapping reuses an address already tracked (munmap/dlclose then a new mmap),
// SynchronizeMapping falls back to a full SynchronizeProcess to replace the
// stale entry rather than dropping the event. Proven here via the process-meta
// refresh that only a full sync performs; the removal/reconcile itself is
// covered by SynchronizeProcess's own tests.
func TestSynchronizeMappingResyncsOnVaddrConflict(t *testing.T) {
	require := require.New(t)
	pid := libpf.PID(123)
	const vaddr = 0x1000

	// Mapping A, already tracked, with a valid FrameMapping so the full sync's
	// diff can match and reuse it (no executable-info manager needed).
	rawA := process.RawMapping{
		Vaddr: vaddr, Length: 0x1000, Flags: elf.PF_R | elf.PF_X,
		Device: 1, Inode: 2, Path: "/lib/libA.so",
	}
	mappingA := Mapping{
		Vaddr: libpf.Address(vaddr), Length: rawA.Length,
		Device: rawA.Device, Inode: rawA.Inode,
		FrameMapping: libpf.NewFrameMapping(libpf.FrameMappingData{
			File: libpf.NewFrameMappingFile(libpf.FrameMappingFileData{
				FileID: libpf.NewFileID(1, 2), FileName: libpf.Intern("libA.so"),
			}),
			Start: 0, End: libpf.Address(rawA.Length),
		}),
	}
	info := &processInfo{
		mappings: []Mapping{mappingA},
		meta:     process.Meta{Executable: libpf.Intern("old")},
	}
	pm := &ProcessManager{
		ebpf:             &testEbpfHandler{},
		interpreters:     make(map[libpf.PID]map[util.OnDiskFileIdentifier]interpreter.Instance),
		pidToProcessInfo: map[libpf.PID]*processInfo{pid: info},
		exitEvents:       make(map[libpf.PID]times.KTime),
	}

	// Mapping B reuses A's address with a different device/inode/length.
	rawB := process.RawMapping{
		Vaddr: vaddr, Length: 0x2000, Flags: elf.PF_R | elf.PF_X,
		Device: 9, Inode: 9, Path: "/lib/libB.so",
	}

	// The process still maps A but now reports a new executable; the exe change
	// forces the process-meta refresh that only SynchronizeProcess performs.
	pm.SynchronizeMapping(&testProcess{
		pid:      pid,
		exe:      libpf.Intern("new"),
		mappings: []process.RawMapping{rawA},
	}, &rawB)

	require.Equal(libpf.Intern("new"), pm.pidToProcessInfo[pid].meta.Executable)
}
