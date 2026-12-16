// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package processmanager // import "go.opentelemetry.io/ebpf-profiler/processmanager"

import (
	"sync"
	"unsafe"

	"go.opentelemetry.io/ebpf-profiler/interpreter"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/util"
)

// procDataKey identifies one entry of interpreter process data in the eBPF maps.
type procDataKey struct {
	typ libpf.InterpreterType
	pid libpf.PID
}

// procDataOwners records which interpreter instances wrote each entry of
// interpreter process data.
//
// The eBPF maps keep interpreter process data per interpreter type and PID, but
// the process manager keeps one instance per mapped file, and one instance can
// write entries of several interpreter types (a MultiInstance). Several instances
// of one process can therefore write the same entry, for example after the
// process executes another binary of the same kind. An entry is deleted only
// when the last instance that wrote it deletes it, so an instance that detaches
// does not remove data another instance still uses.
//
// Instances are identified by the file they were attached for, which is unique
// per process. The zero value is ready to use.
type procDataOwners struct {
	mu     sync.Mutex
	owners map[procDataKey]libpf.Set[util.OnDiskFileIdentifier]
}

// handler returns the eBPF handler to pass to the instance attached for file
// owner in any call that may write or delete its process data.
func (o *procDataOwners) handler(ebpf interpreter.EbpfHandler,
	owner util.OnDiskFileIdentifier) interpreter.EbpfHandler {
	return &ownedProcData{EbpfHandler: ebpf, owners: o, owner: owner}
}

// forgetPID drops the records of a process whose instances are all detached.
func (o *procDataOwners) forgetPID(pid libpf.PID) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for key := range o.owners {
		if key.pid == pid {
			delete(o.owners, key)
		}
	}
}

// add records that owner wrote the entry key.
func (o *procDataOwners) add(key procDataKey, owner util.OnDiskFileIdentifier) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.owners == nil {
		o.owners = make(map[procDataKey]libpf.Set[util.OnDiskFileIdentifier])
	}
	set, ok := o.owners[key]
	if !ok {
		set = make(libpf.Set[util.OnDiskFileIdentifier])
		o.owners[key] = set
	}
	set[owner] = libpf.Void{}
}

// release records that owner no longer uses the entry key, and reports whether
// the entry must still be deleted from the eBPF maps: it must not while another
// instance still uses it.
func (o *procDataOwners) release(key procDataKey, owner util.OnDiskFileIdentifier) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	set, ok := o.owners[key]
	if !ok {
		// Nothing recorded for this entry: keep the previous behavior.
		return true
	}
	delete(set, owner)
	if len(set) > 0 {
		return false
	}
	delete(o.owners, key)
	return true
}

// ownedProcData is the eBPF handler of one instance. It records the process data
// entries the instance writes and keeps an entry in place while another
// instance still uses it.
type ownedProcData struct {
	interpreter.EbpfHandler
	owners *procDataOwners
	owner  util.OnDiskFileIdentifier
}

func (h *ownedProcData) UpdateProcData(typ libpf.InterpreterType, pid libpf.PID,
	data unsafe.Pointer) error {
	if err := h.EbpfHandler.UpdateProcData(typ, pid, data); err != nil {
		return err
	}
	h.owners.add(procDataKey{typ, pid}, h.owner)
	return nil
}

func (h *ownedProcData) DeleteProcData(typ libpf.InterpreterType, pid libpf.PID) error {
	if !h.owners.release(procDataKey{typ, pid}, h.owner) {
		return nil
	}
	return h.EbpfHandler.DeleteProcData(typ, pid)
}
