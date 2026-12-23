// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package processmanager // import "go.opentelemetry.io/ebpf-profiler/processmanager"

import (
	"debug/elf"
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
