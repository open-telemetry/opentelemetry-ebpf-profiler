// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package processmanager // import "go.opentelemetry.io/ebpf-profiler/processmanager"

import (
	"errors"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/interpreter"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/times"
	"go.opentelemetry.io/ebpf-profiler/util"
)

type procDataKey struct {
	typ libpf.InterpreterType
	pid libpf.PID
}

// procDataEbpfHandler keeps interpreter process data per interpreter type and
// PID, like the eBPF maps, and fails to delete an entry that is not there.
type procDataEbpfHandler struct {
	testEbpfHandler
	procData map[procDataKey]bool
}

func (h *procDataEbpfHandler) UpdateProcData(typ libpf.InterpreterType, pid libpf.PID,
	_ unsafe.Pointer) error {
	h.procData[procDataKey{typ, pid}] = true
	return nil
}

func (h *procDataEbpfHandler) DeleteProcData(typ libpf.InterpreterType, pid libpf.PID) error {
	key := procDataKey{typ, pid}
	if !h.procData[key] {
		return errors.New("delete: key does not exist")
	}
	delete(h.procData, key)
	return nil
}

// procDataInstance deletes its process data on Detach, like the interpreters that
// store per-process data in the eBPF maps, and records the error Detach returned.
type procDataInstance struct {
	interpreter.InstanceStubs
	detachErr error
}

func (i *procDataInstance) Detach(ebpf interpreter.EbpfHandler, pid libpf.PID) error {
	i.detachErr = ebpf.DeleteProcData(libpf.Go, pid)
	return i.detachErr
}

func TestProcessRemovedInterpretersKeepsProcDataOfRemainingInstance(t *testing.T) {
	require := require.New(t)
	pid := libpf.PID(123)
	oldOID := util.OnDiskFileIdentifier{DeviceID: 1, InodeNum: 1}
	newOID := util.OnDiskFileIdentifier{DeviceID: 1, InodeNum: 2}
	// The process executed another binary of the same interpreter: the new
	// instance attached and wrote the shared entry before the old one detaches.
	ebpf := &procDataEbpfHandler{procData: map[procDataKey]bool{{libpf.Go, pid}: true}}
	oldInstance, newInstance := &procDataInstance{}, &procDataInstance{}
	pm := &ProcessManager{
		ebpf:                     ebpf,
		interpreterTracerEnabled: true,
		interpreters: map[libpf.PID]map[util.OnDiskFileIdentifier]interpreter.Instance{
			pid: {oldOID: oldInstance, newOID: newInstance},
		},
	}

	pm.processRemovedInterpreters(pid, libpf.Set[util.OnDiskFileIdentifier]{newOID: libpf.Void{}})

	require.NoError(oldInstance.detachErr)
	require.True(ebpf.procData[procDataKey{libpf.Go, pid}],
		"the remaining instance lost its process data")

	pm.processRemovedInterpreters(pid, libpf.Set[util.OnDiskFileIdentifier]{})

	require.NoError(newInstance.detachErr)
	require.Empty(ebpf.procData)
}

func TestProcessPIDExitDetachesInstancesSharingProcData(t *testing.T) {
	require := require.New(t)
	pid := libpf.PID(123)
	ebpf := &procDataEbpfHandler{procData: map[procDataKey]bool{{libpf.Go, pid}: true}}
	first, second := &procDataInstance{}, &procDataInstance{}
	pm := &ProcessManager{
		ebpf:                     ebpf,
		interpreterTracerEnabled: true,
		interpreters: map[libpf.PID]map[util.OnDiskFileIdentifier]interpreter.Instance{
			pid: {
				{DeviceID: 1, InodeNum: 1}: first,
				{DeviceID: 1, InodeNum: 2}: second,
			},
		},
		pidToProcessInfo: map[libpf.PID]*processInfo{pid: {}},
		exitEvents:       make(map[libpf.PID]times.KTime),
	}

	pm.processPIDExit(pid)

	require.NoError(first.detachErr)
	require.NoError(second.detachErr)
	require.Empty(ebpf.procData)
}
