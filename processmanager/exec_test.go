// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package processmanager // import "go.opentelemetry.io/ebpf-profiler/processmanager"

import (
	"debug/elf"
	"encoding/binary"
	"io/fs"
	"os"
	"testing"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/stretchr/testify/require"

	golang "go.opentelemetry.io/ebpf-profiler/interpreter/go"
	"go.opentelemetry.io/ebpf-profiler/interpreter/interpreterconfig"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	"go.opentelemetry.io/ebpf-profiler/process"
	"go.opentelemetry.io/ebpf-profiler/remotememory"
	"go.opentelemetry.io/ebpf-profiler/times"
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
	pm.replaceProcessImage(pid, info, process.Meta{})

	pm.mu.RLock()
	require.Same(t, info, pm.pidToProcessInfo[pid], "the exiting image was replaced")
	pm.mu.RUnlock()

	pm.processedUntil(times.GetKTime())
	require.Empty(t, maps.entries)
	require.Zero(t, maps.missingDeletes)
}
