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

// procDataKey identifies one entry of interpreter process data in the fake maps.
type procDataKey struct {
	typ libpf.InterpreterType
	pid libpf.PID
}

// procDataEbpfHandler keeps interpreter process data per interpreter type and
// PID, like the eBPF maps, storing the 8-byte value each write carries, and fails
// to delete an entry that is not there.
type procDataEbpfHandler struct {
	testEbpfHandler
	procData map[procDataKey]uint64
}

func (h *procDataEbpfHandler) UpdateProcData(typ libpf.InterpreterType, pid libpf.PID,
	data unsafe.Pointer) error {
	h.procData[procDataKey{typ, pid}] = *(*uint64)(data)
	return nil
}

func (h *procDataEbpfHandler) DeleteProcData(typ libpf.InterpreterType, pid libpf.PID) error {
	key := procDataKey{typ, pid}
	if _, ok := h.procData[key]; !ok {
		return errors.New("delete: key does not exist")
	}
	delete(h.procData, key)
	return nil
}

// typedInstance deletes the process data of one interpreter type on Detach, like
// the interpreters that store per-process data in the eBPF maps.
type typedInstance struct {
	interpreter.InstanceStubs
	typ libpf.InterpreterType
}

func (i *typedInstance) Detach(ebpf interpreter.EbpfHandler, pid libpf.PID) error {
	return ebpf.DeleteProcData(i.typ, pid)
}

// newInstance returns an instance for one mapped file that holds the process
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

// detachErrors collects the errors deletes return, which Detach would log.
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

func newProcDataTest() (*ProcessManager, *detachErrors) {
	ebpf := &detachErrors{procDataEbpfHandler: &procDataEbpfHandler{
		procData: map[procDataKey]uint64{},
	}}
	pm := &ProcessManager{
		ebpf:                     ebpf,
		interpreterTracerEnabled: true,
		interpreters:             make(map[libpf.PID]map[util.OnDiskFileIdentifier]interpreter.Instance),
		pidToProcessInfo:         make(map[libpf.PID]*processInfo),
		exitEvents:               make(map[libpf.PID]times.KTime),
	}
	return pm, ebpf
}

var (
	testPID = libpf.PID(123)
	fileA   = util.OnDiskFileIdentifier{DeviceID: 1, InodeNum: 1}
	fileB   = util.OnDiskFileIdentifier{DeviceID: 1, InodeNum: 2}
)

// valueOf is the data the instance for file oid writes to entries of type typ,
// so that every instance writes its own data, as with load addresses.
func valueOf(oid util.OnDiskFileIdentifier, typ libpf.InterpreterType) uint64 {
	return oid.InodeNum*1000 + uint64(typ)
}

// write stores the data of the instance for file oid in the entries of the given
// types, through the handler the process manager gives that instance.
func write(t *testing.T, pm *ProcessManager, oid util.OnDiskFileIdentifier,
	types ...libpf.InterpreterType) {
	t.Helper()
	ebpf := pm.procData.handler(pm.ebpf, testPID, oid)
	for _, typ := range types {
		value := valueOf(oid, typ)
		require.NoError(t, ebpf.UpdateProcData(typ, testPID, unsafe.Pointer(&value)))
	}
}

// attach registers the instance for file oid and writes its data, as Attach does.
func attach(t *testing.T, pm *ProcessManager, oid util.OnDiskFileIdentifier,
	types ...libpf.InterpreterType) {
	t.Helper()
	write(t, pm, oid, types...)
	pm.assignInterpreter(testPID, oid, newInstance(types...))
}

// keepOnly detaches every instance except those for the files in keep.
func keepOnly(pm *ProcessManager, keep ...util.OnDiskFileIdentifier) {
	valid := libpf.Set[util.OnDiskFileIdentifier]{}
	for _, oid := range keep {
		valid[oid] = libpf.Void{}
	}
	pm.processRemovedInterpreters(testPID, valid)
}

// entry returns the data in the entry of type typ and whether it exists.
func entry(ebpf *detachErrors, typ libpf.InterpreterType) (uint64, bool) {
	value, ok := ebpf.procData[procDataKey{typ, testPID}]
	return value, ok
}

func requireEntry(t *testing.T, ebpf *detachErrors, typ libpf.InterpreterType,
	oid util.OnDiskFileIdentifier) {
	t.Helper()
	value, ok := entry(ebpf, typ)
	require.True(t, ok, "entry %v is missing", typ)
	require.Equal(t, valueOf(oid, typ), value, "entry %v holds the data of another instance", typ)
}

func TestProcDataExecOfSameInterpreterKeepsNewData(t *testing.T) {
	pm, ebpf := newProcDataTest()

	// The process executed another binary of the same interpreter: the new
	// instance attached and wrote the shared entry before the old one detaches.
	attach(t, pm, fileA, libpf.Go)
	attach(t, pm, fileB, libpf.Go)

	keepOnly(pm, fileB)
	requireEntry(t, ebpf, libpf.Go, fileB)

	keepOnly(pm)
	require.Empty(t, ebpf.procData)
	require.Empty(t, ebpf.errs)
}

func TestProcDataLastWriterDetachesWhileOwnerStays(t *testing.T) {
	pm, ebpf := newProcDataTest()

	// Two files with the thread context TLS variable each write their own TLS
	// location; the map holds the one written last.
	attach(t, pm, fileA, libpf.ThreadContext)
	attach(t, pm, fileB, libpf.ThreadContext)
	requireEntry(t, ebpf, libpf.ThreadContext, fileB)

	keepOnly(pm, fileA)
	requireEntry(t, ebpf, libpf.ThreadContext, fileA)

	keepOnly(pm)
	require.Empty(t, ebpf.procData)
	require.Empty(t, ebpf.errs)
}

func TestProcDataMultiInstanceAndPlainInstanceShareEntry(t *testing.T) {
	pm, ebpf := newProcDataTest()

	// A file with Go and ThreadContext and a plain Go file write the same Go entry.
	attach(t, pm, fileA, libpf.Go, libpf.ThreadContext)
	attach(t, pm, fileB, libpf.Go)

	keepOnly(pm, fileB)
	requireEntry(t, ebpf, libpf.Go, fileB)
	_, ok := entry(ebpf, libpf.ThreadContext)
	require.False(t, ok, "ThreadContext data outlived the only instance that wrote it")

	keepOnly(pm)
	require.Empty(t, ebpf.procData)
	require.Empty(t, ebpf.errs)
}

func TestProcDataMultiInstanceWritesLastAndDetachesFirst(t *testing.T) {
	pm, ebpf := newProcDataTest()

	attach(t, pm, fileB, libpf.Go)
	attach(t, pm, fileA, libpf.Go, libpf.ThreadContext)
	requireEntry(t, ebpf, libpf.Go, fileA)

	keepOnly(pm, fileB)
	requireEntry(t, ebpf, libpf.Go, fileB)
	_, ok := entry(ebpf, libpf.ThreadContext)
	require.False(t, ok)
	require.Empty(t, ebpf.errs)
}

func TestProcDataMultiInstancesWithDifferentTypes(t *testing.T) {
	pm, ebpf := newProcDataTest()

	// Two files that several loaders matched, sharing only ThreadContext.
	attach(t, pm, fileA, libpf.Go, libpf.ThreadContext)
	attach(t, pm, fileB, libpf.ThreadContext, libpf.Perl)

	keepOnly(pm, fileB)
	_, ok := entry(ebpf, libpf.Go)
	require.False(t, ok, "Go data outlived the only instance that wrote it")
	requireEntry(t, ebpf, libpf.ThreadContext, fileB)
	requireEntry(t, ebpf, libpf.Perl, fileB)

	keepOnly(pm)
	require.Empty(t, ebpf.procData)
	require.Empty(t, ebpf.errs)
}

func TestProcDataRepeatedWritesByOneInstanceCountOnce(t *testing.T) {
	pm, ebpf := newProcDataTest()

	// Some interpreters write their entry again after attaching, for example when
	// mappings or libc information change.
	attach(t, pm, fileA, libpf.Ruby)
	write(t, pm, fileA, libpf.Ruby)

	keepOnly(pm)
	require.Empty(t, ebpf.procData, "repeated writes by one instance kept the entry")
	require.Empty(t, ebpf.errs)
}

func TestProcDataHandlerIsBuiltOncePerInstance(t *testing.T) {
	pm, _ := newProcDataTest()

	first := pm.procData.handler(pm.ebpf, testPID, fileA)
	require.Same(t, first, pm.procData.handler(pm.ebpf, testPID, fileA))
	require.NotSame(t, first, pm.procData.handler(pm.ebpf, testPID, fileB))
}

func TestProcDataProcessExitDetachesInstancesSharingEntry(t *testing.T) {
	pm, ebpf := newProcDataTest()
	pm.pidToProcessInfo[testPID] = &processInfo{}

	attach(t, pm, fileA, libpf.Go, libpf.ThreadContext)
	attach(t, pm, fileB, libpf.Go)

	pm.processPIDExit(testPID)

	require.Empty(t, ebpf.procData)
	require.Empty(t, ebpf.errs)
	pids := pm.procData.pids.RLock()
	defer pm.procData.pids.RUnlock(&pids)
	require.Empty(t, *pids, "process data records outlived the process")
}
