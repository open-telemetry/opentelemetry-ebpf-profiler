// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package processmanager // import "go.opentelemetry.io/ebpf-profiler/processmanager"

import (
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	"go.opentelemetry.io/ebpf-profiler/process"
)

// ProbeAttacher is implemented by probes that need to attach to individual processes.
// ProcessManager calls Attach for each new executable mapping. Attach may therefore be
// called multiple times for the same PID if the process has more than one executable
// mapping. Detach is called once when the process exits, if any Attach for the PID
// returned true.
//
// Implementations must not call back into ProcessManager during Attach or Detach,
// as those methods are invoked while the ProcessManager's internal lock is held.
type ProbeAttacher interface {
	// Attach is called for each new executable mapping seen for a PID.
	// It returns true if the probe attached or updated per-PID resources that
	// require Detach when the process exits, or false if the mapping did not
	// match or nothing was attached. If Attach fails after a partial attachment,
	// it must return true together with the error.
	// The implementation should keep non-matching checks cheap and non-blocking.
	// The implementation is responsible for opening and managing per-PID
	// kernel resources (e.g. a uprobe link restricted to that PID).
	// The mapping and ELF reference are valid only for the duration of the call.
	// Implementations that retain the mapping must copy it and intern mapping.Path.
	Attach(pr process.Process, mapping *process.RawMapping, fileID libpf.FileID,
		elfRef *pfelf.Reference) (attached bool, err error)

	// Detach is called when a process with attached resources exits. The
	// implementation must close all per-process resources opened in Attach.
	Detach(pid libpf.PID)
}

// RegisterProbeAttacher registers a per-process probe attacher. SynchronizeProcess
// calls Attach for each new executable mapping. Detach is called on process exit if
// any Attach for the PID returned true.
func (pm *ProcessManager) RegisterProbeAttacher(a ProbeAttacher) {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	pm.probeAttachers = append(pm.probeAttachers, a)
}
