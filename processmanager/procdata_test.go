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

// typedInstance writes the process data of one interpreter type on attach and
// deletes it on Detach, like the interpreters that store per-process data in the
// eBPF maps.
type typedInstance struct {
	interpreter.InstanceStubs
	typ libpf.InterpreterType
}

func (i *typedInstance) Detach(ebpf interpreter.EbpfHandler, pid libpf.PID) error {
	return ebpf.DeleteProcData(i.typ, pid)
}

// newInstance returns an instance for one mapped file that writes the process
// data of the given types: a plain instance for one type, and a MultiInstance,
// as for a file several loaders matched, for more.
func newInstance(types ...libpf.InterpreterType) interpreter.Instance {
	if len(types) == 1 {
		return &typedInstance{typ: types[0]}
	}
	instances := make([]interpreter.Instance, 0, len(types))
	for _, typ := range types {
		instances = append(instances, &typedInstance{typ: typ})
	}
	return interpreter.NewMultiInstance(instances)
}

func newProcDataTestManager(ebpf *detachErrors) *ProcessManager {
	return &ProcessManager{
		ebpf:                     ebpf,
		interpreterTracerEnabled: true,
		interpreters:             make(map[libpf.PID]map[util.OnDiskFileIdentifier]interpreter.Instance),
		pidToProcessInfo:         make(map[libpf.PID]*processInfo),
		exitEvents:               make(map[libpf.PID]times.KTime),
	}
}

// attach registers instance for file oid of pid and writes its process data
// through the handler the process manager gives to that instance, as Attach does.
func attach(t *testing.T, pm *ProcessManager, pid libpf.PID, oid util.OnDiskFileIdentifier,
	instance interpreter.Instance, types ...libpf.InterpreterType) {
	t.Helper()
	ebpf := pm.procData.handler(pm.ebpf, oid)
	for _, typ := range types {
		require.NoError(t, ebpf.UpdateProcData(typ, pid, nil))
	}
	pm.assignInterpreter(pid, oid, instance)
}

// removeAllBut detaches every instance of pid except those for the files in keep.
func removeAllBut(pm *ProcessManager, pid libpf.PID, keep ...util.OnDiskFileIdentifier) {
	valid := libpf.Set[util.OnDiskFileIdentifier]{}
	for _, oid := range keep {
		valid[oid] = libpf.Void{}
	}
	pm.processRemovedInterpreters(pid, valid)
}

var (
	testPID = libpf.PID(123)
	fileA   = util.OnDiskFileIdentifier{DeviceID: 1, InodeNum: 1}
	fileB   = util.OnDiskFileIdentifier{DeviceID: 1, InodeNum: 2}
)

// detachErrors collects the errors that instances return from Detach.
type detachErrors struct {
	*procDataEbpfHandler
	errs []error
}

func (d *detachErrors) DeleteProcData(typ libpf.InterpreterType, pid libpf.PID) error {
	err := d.procDataEbpfHandler.DeleteProcData(typ, pid)
	if err != nil {
		d.errs = append(d.errs, err)
	}
	return err
}

func TestProcDataExecOfSameInterpreterKeepsNewData(t *testing.T) {
	require := require.New(t)
	maps := &procDataEbpfHandler{procData: map[procDataKey]bool{}}
	ebpf := &detachErrors{procDataEbpfHandler: maps}
	pm := newProcDataTestManager(ebpf)

	// The process executed another binary of the same interpreter: the new
	// instance attached and wrote the shared entry before the old one detaches.
	attach(t, pm, testPID, fileA, newInstance(libpf.Go), libpf.Go)
	attach(t, pm, testPID, fileB, newInstance(libpf.Go), libpf.Go)

	removeAllBut(pm, testPID, fileB)
	require.True(maps.procData[procDataKey{libpf.Go, testPID}],
		"the remaining instance lost its process data")

	removeAllBut(pm, testPID)
	require.Empty(maps.procData)
	require.Empty(ebpf.errs)
}

func TestProcDataMultiInstanceAndPlainInstanceShareEntry(t *testing.T) {
	require := require.New(t)
	maps := &procDataEbpfHandler{procData: map[procDataKey]bool{}}
	ebpf := &detachErrors{procDataEbpfHandler: maps}
	pm := newProcDataTestManager(ebpf)

	// A file with Go and ThreadContext and a plain Go file write the same Go entry.
	attach(t, pm, testPID, fileA, newInstance(libpf.Go, libpf.ThreadContext),
		libpf.Go, libpf.ThreadContext)
	attach(t, pm, testPID, fileB, newInstance(libpf.Go), libpf.Go)

	removeAllBut(pm, testPID, fileB)
	require.True(maps.procData[procDataKey{libpf.Go, testPID}],
		"the plain Go instance lost its process data")
	require.False(maps.procData[procDataKey{libpf.ThreadContext, testPID}],
		"ThreadContext data outlived the only instance that wrote it")

	removeAllBut(pm, testPID)
	require.Empty(maps.procData)
	require.Empty(ebpf.errs)
}

func TestProcDataMultiInstancesWithDifferentTypes(t *testing.T) {
	require := require.New(t)
	maps := &procDataEbpfHandler{procData: map[procDataKey]bool{}}
	ebpf := &detachErrors{procDataEbpfHandler: maps}
	pm := newProcDataTestManager(ebpf)

	// Two files that several loaders matched, sharing only ThreadContext.
	attach(t, pm, testPID, fileA, newInstance(libpf.Go, libpf.ThreadContext),
		libpf.Go, libpf.ThreadContext)
	attach(t, pm, testPID, fileB, newInstance(libpf.ThreadContext, libpf.Perl),
		libpf.ThreadContext, libpf.Perl)

	removeAllBut(pm, testPID, fileB)
	require.False(maps.procData[procDataKey{libpf.Go, testPID}],
		"Go data outlived the only instance that wrote it")
	require.True(maps.procData[procDataKey{libpf.ThreadContext, testPID}],
		"the remaining instance lost its ThreadContext data")
	require.True(maps.procData[procDataKey{libpf.Perl, testPID}])

	removeAllBut(pm, testPID)
	require.Empty(maps.procData)
	require.Empty(ebpf.errs)
}

func TestProcDataRepeatedWritesByOneInstanceCountOnce(t *testing.T) {
	require := require.New(t)
	maps := &procDataEbpfHandler{procData: map[procDataKey]bool{}}
	ebpf := &detachErrors{procDataEbpfHandler: maps}
	pm := newProcDataTestManager(ebpf)

	// Some interpreters write their entry again after attaching, for example when
	// mappings or libc information change.
	attach(t, pm, testPID, fileA, newInstance(libpf.Ruby), libpf.Ruby, libpf.Ruby)
	require.NoError(pm.procData.handler(pm.ebpf, fileA).UpdateProcData(libpf.Ruby, testPID, nil))

	removeAllBut(pm, testPID)
	require.Empty(maps.procData, "repeated writes by one instance kept the entry")
	require.Empty(ebpf.errs)
}

func TestProcDataProcessExitDetachesInstancesSharingEntry(t *testing.T) {
	require := require.New(t)
	maps := &procDataEbpfHandler{procData: map[procDataKey]bool{}}
	ebpf := &detachErrors{procDataEbpfHandler: maps}
	pm := newProcDataTestManager(ebpf)
	pm.pidToProcessInfo[testPID] = &processInfo{}

	attach(t, pm, testPID, fileA, newInstance(libpf.Go, libpf.ThreadContext),
		libpf.Go, libpf.ThreadContext)
	attach(t, pm, testPID, fileB, newInstance(libpf.Go), libpf.Go)

	pm.processPIDExit(testPID)

	require.Empty(maps.procData)
	require.Empty(ebpf.errs)
	require.Empty(pm.procData.owners, "process data records outlived the process")
}
