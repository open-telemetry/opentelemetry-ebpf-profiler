// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package threadcontext

import (
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/interpreter"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/xsync"
	"go.opentelemetry.io/ebpf-profiler/support"
)

// fakeEbpf holds the thread_context_procs entries of one tracer.
type fakeEbpf struct {
	interpreter.EbpfHandler
	procs map[libpf.PID]support.ThreadContextProcInfo
}

func newFakeEbpf() *fakeEbpf {
	return &fakeEbpf{procs: map[libpf.PID]support.ThreadContextProcInfo{}}
}

func (f *fakeEbpf) UpdateProcData(_ libpf.InterpreterType, pid libpf.PID,
	data unsafe.Pointer,
) error {
	f.procs[pid] = *(*support.ThreadContextProcInfo)(data)
	return nil
}

func (f *fakeEbpf) DeleteProcData(_ libpf.InterpreterType, pid libpf.PID) error {
	delete(f.procs, pid)
	return nil
}

func newAttached() *xsync.RWMutex[map[libpf.PID]*Instance] {
	attached := xsync.NewRWMutex(map[libpf.PID]*Instance{})
	return &attached
}

func attachExport(t *testing.T, attached *xsync.RWMutex[map[libpf.PID]*Instance],
	ebpf *fakeEbpf, pid libpf.PID, fileName string, export tlsExport,
) *Instance {
	t.Helper()
	d := &threadcontextData{attached: attached, fileName: fileName, export: export}
	i, err := d.attach(ebpf, pid, support.TLSVarInfo{}, nil)
	require.NoError(t, err)
	return i
}

func TestAttachOwnership(t *testing.T) {
	const pid = libpf.PID(1)
	attached := newAttached()
	ebpf := newFakeEbpf()
	conflicts := exportConflict.Load()

	exe := attachExport(t, attached, ebpf, pid, "exe", tlsExports[0])
	lib := attachExport(t, attached, ebpf, pid, "lib", tlsExports[1])
	assert.Equal(t, int64(1), exportConflict.Load()-conflicts)
	assert.Equal(t, tlsExports[1].schema, ebpf.procs[pid].Schema)

	// The replaced ELF does not delete the entry of the ELF that replaced it.
	require.NoError(t, exe.Detach(ebpf, pid))
	assert.Contains(t, ebpf.procs, pid)
	require.NoError(t, lib.Detach(ebpf, pid))
	assert.NotContains(t, ebpf.procs, pid)
}

func TestLoadersDoNotShareEntries(t *testing.T) {
	// Two tracers in one process have their own loaders and eBPF maps.
	const pid = libpf.PID(1)
	ebpfA, ebpfB := newFakeEbpf(), newFakeEbpf()
	conflicts := exportConflict.Load()

	a := attachExport(t, newAttached(), ebpfA, pid, "a", tlsExports[0])
	b := attachExport(t, newAttached(), ebpfB, pid, "b", tlsExports[0])
	assert.Equal(t, int64(0), exportConflict.Load()-conflicts)

	require.NoError(t, a.Detach(ebpfA, pid))
	assert.Empty(t, ebpfA.procs)
	assert.Contains(t, ebpfB.procs, pid)
	require.NoError(t, b.Detach(ebpfB, pid))
	assert.Empty(t, ebpfB.procs)
}
