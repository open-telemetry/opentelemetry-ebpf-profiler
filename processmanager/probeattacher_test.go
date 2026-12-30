// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package processmanager

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	"go.opentelemetry.io/ebpf-profiler/process"
)

type recordingProbeAttacher struct {
	attachedMapping *process.RawMapping
	attachedFileID  libpf.FileID
	attachedELFRef  *pfelf.Reference
	attachResult    bool
	attachErr       error
	detachedPIDs    []libpf.PID
}

func (a *recordingProbeAttacher) Attach(_ process.Process, mapping *process.RawMapping,
	fileID libpf.FileID, elfRef *pfelf.Reference,
) (bool, error) {
	a.attachedMapping = mapping
	a.attachedFileID = fileID
	a.attachedELFRef = elfRef
	return a.attachResult, a.attachErr
}

func (a *recordingProbeAttacher) Detach(pid libpf.PID) {
	a.detachedPIDs = append(a.detachedPIDs, pid)
}

// TestAttachProbesForMappingForwardsMapping verifies that Attach receives
// the mapping, fileID, and elfRef. Per-mapping probes need this to resolve
// symbol offsets and attach against the same backing ELF.
func TestAttachProbesForMappingForwardsMapping(t *testing.T) {
	attacher := &recordingProbeAttacher{attachResult: true}
	pm := &ProcessManager{
		probeAttachers: []ProbeAttacher{attacher},
		attachedProbes: make(map[libpf.PID]map[ProbeAttacher]libpf.Void),
	}
	pr := &testProcess{pid: 123}
	mapping := &process.RawMapping{
		Vaddr:  0x1000,
		Length: 0x2000,
		Path:   "/usr/lib/libc.so.6",
	}

	fileID := libpf.NewFileID(1, 2)
	elfRef := pfelf.NewReference(mapping.Path, pr)
	pm.attachProbesForMapping(pr, mapping, fileID, elfRef)

	require.Same(t, mapping, attacher.attachedMapping)
	require.Equal(t, fileID, attacher.attachedFileID)
	require.Same(t, elfRef, attacher.attachedELFRef)
	require.Contains(t, pm.attachedProbes[pr.pid], attacher)
}

// TestAttachProbesForMappingRecordsAttached verifies that ProcessManager records
// a ProbeAttacher in attachedProbes whenever Attach returns attached=true (even
// alongside an error, so partial attachments are cleaned up on Detach), and skips
// recording when attached=false.
func TestAttachProbesForMappingRecordsAttached(t *testing.T) {
	noopAttacher := &recordingProbeAttacher{attachResult: false}
	errNoopAttacher := &recordingProbeAttacher{attachResult: false, attachErr: errors.New("boom")}
	errPartialAttacher := &recordingProbeAttacher{attachResult: true, attachErr: errors.New("partial")}
	attachedAttacher := &recordingProbeAttacher{attachResult: true}

	pm := &ProcessManager{
		probeAttachers: []ProbeAttacher{noopAttacher, errNoopAttacher, errPartialAttacher, attachedAttacher},
		attachedProbes: make(map[libpf.PID]map[ProbeAttacher]libpf.Void),
	}
	pr := &testProcess{pid: 456}
	mapping := &process.RawMapping{
		Vaddr:  0x1000,
		Length: 0x2000,
		Path:   "/usr/lib/libc.so.6",
	}
	fileID := libpf.NewFileID(1, 2)
	elfRef := pfelf.NewReference(mapping.Path, pr)

	pm.attachProbesForMapping(pr, mapping, fileID, elfRef)

	require.NotContains(t, pm.attachedProbes[pr.pid], noopAttacher)
	require.NotContains(t, pm.attachedProbes[pr.pid], errNoopAttacher)
	require.Contains(t, pm.attachedProbes[pr.pid], errPartialAttacher)
	require.Contains(t, pm.attachedProbes[pr.pid], attachedAttacher)
}
