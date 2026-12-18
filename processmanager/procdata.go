// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package processmanager // import "go.opentelemetry.io/ebpf-profiler/processmanager"

import (
	"errors"
	"unsafe"

	"go.opentelemetry.io/ebpf-profiler/interpreter"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/xsync"
	pmebpf "go.opentelemetry.io/ebpf-profiler/processmanager/ebpfapi"
	"go.opentelemetry.io/ebpf-profiler/util"
)

// procDataOwners records which interpreter instances wrote each entry of
// interpreter process data, and what each of them wrote.
//
// The eBPF maps keep interpreter process data per interpreter type and PID, but
// the process manager keeps one instance per mapped file, and one instance can
// write entries of several interpreter types (a MultiInstance). Several instances
// of one process can therefore write the same entry, for example after the
// process executes another binary of the same kind, and each writes its own
// data, such as addresses in its own file. An entry is deleted only when the
// last instance that wrote it deletes it, and when the instance whose data the
// map holds deletes it while others remain, the data of the remaining instance
// that wrote last is written back.
//
// Instances are identified by the file they were attached for, which is unique
// per process. The zero value is ready to use.
type procDataOwners struct {
	pids xsync.RWMutex[map[libpf.PID]*pidProcData]
}

// pidProcData holds the records of one process.
type pidProcData struct {
	// handlers holds the eBPF handler of each instance, built once before Attach.
	handlers map[util.OnDiskFileIdentifier]*ownedProcData
	entries  map[libpf.InterpreterType]*procDataEntry
}

// procDataEntry records the instances that wrote one entry and what they wrote.
type procDataEntry struct {
	payloads map[util.OnDiskFileIdentifier]ownerPayload
	// current is the instance whose payload the eBPF map holds.
	current util.OnDiskFileIdentifier
	seq     uint64
}

// ownerPayload is the last data one instance wrote to an entry.
type ownerPayload struct {
	data []byte
	seq  uint64
}

// handler returns the eBPF handler of the instance attached for file owner in
// process pid. It is built on the first call, before Attach, and reused for every
// later call that may write or delete the process data of that instance.
func (o *procDataOwners) handler(ebpf pmebpf.EbpfHandler, pid libpf.PID,
	owner util.OnDiskFileIdentifier) interpreter.EbpfHandler {
	pids := o.pids.WLock()
	defer o.pids.WUnlock(&pids)
	if *pids == nil {
		*pids = make(map[libpf.PID]*pidProcData)
	}
	rec := (*pids)[pid]
	if rec == nil {
		rec = &pidProcData{
			handlers: make(map[util.OnDiskFileIdentifier]*ownedProcData),
			entries:  make(map[libpf.InterpreterType]*procDataEntry),
		}
		(*pids)[pid] = rec
	}
	h, ok := rec.handlers[owner]
	if !ok {
		h = &ownedProcData{EbpfHandler: ebpf, maps: ebpf, owners: o, owner: owner}
		rec.handlers[owner] = h
	}
	return h
}

// forget drops the handler and the records of the instance attached for file
// owner, once it is detached or failed to attach. Entries it wrote but did not
// delete stay in the eBPF maps; if one of them holds its data while another
// instance still uses the entry, that instance's data is written back.
func (o *procDataOwners) forget(ebpf pmebpf.EbpfHandler, pid libpf.PID,
	owner util.OnDiskFileIdentifier) error {
	pids := o.pids.WLock()
	defer o.pids.WUnlock(&pids)
	rec := (*pids)[pid]
	if rec == nil {
		return nil
	}
	delete(rec.handlers, owner)
	var err error
	for typ, entry := range rec.entries {
		if _, ok := entry.payloads[owner]; !ok {
			continue
		}
		delete(entry.payloads, owner)
		switch {
		case len(entry.payloads) == 0:
			delete(rec.entries, typ)
		case entry.current == owner:
			err = errors.Join(err, entry.restore(ebpf, typ, pid))
		}
	}
	if len(rec.handlers) == 0 && len(rec.entries) == 0 {
		delete(*pids, pid)
	}
	return err
}

// forgetPID drops the records of a process whose instances are all detached.
func (o *procDataOwners) forgetPID(pid libpf.PID) {
	pids := o.pids.WLock()
	defer o.pids.WUnlock(&pids)
	delete(*pids, pid)
}

// restore writes back the payload of the remaining instance that wrote last.
func (e *procDataEntry) restore(ebpf pmebpf.EbpfHandler, typ libpf.InterpreterType,
	pid libpf.PID) error {
	var latest util.OnDiskFileIdentifier
	var payload ownerPayload
	for owner, p := range e.payloads {
		if payload.data == nil || p.seq > payload.seq {
			latest, payload = owner, p
		}
	}
	if err := ebpf.UpdateProcData(typ, pid, unsafe.Pointer(&payload.data[0])); err != nil {
		return err
	}
	e.current = latest
	return nil
}

// ownedProcData is the eBPF handler of one instance. It records the process data
// the instance writes and keeps an entry while another instance still uses it.
type ownedProcData struct {
	interpreter.EbpfHandler
	maps   pmebpf.EbpfHandler
	owners *procDataOwners
	owner  util.OnDiskFileIdentifier
}

func (h *ownedProcData) UpdateProcData(typ libpf.InterpreterType, pid libpf.PID,
	data unsafe.Pointer) error {
	size, err := h.maps.ProcDataSize(typ)
	if err != nil {
		return err
	}
	payload := make([]byte, size)
	copy(payload, unsafe.Slice((*byte)(data), size))

	pids := h.owners.pids.WLock()
	defer h.owners.pids.WUnlock(&pids)
	if err := h.maps.UpdateProcData(typ, pid, data); err != nil {
		return err
	}
	rec := (*pids)[pid]
	if rec == nil {
		// The records of this process were dropped; keep the previous behavior.
		return nil
	}
	entry := rec.entries[typ]
	if entry == nil {
		entry = &procDataEntry{payloads: make(map[util.OnDiskFileIdentifier]ownerPayload)}
		rec.entries[typ] = entry
	}
	entry.seq++
	entry.payloads[h.owner] = ownerPayload{data: payload, seq: entry.seq}
	entry.current = h.owner
	return nil
}

func (h *ownedProcData) DeleteProcData(typ libpf.InterpreterType, pid libpf.PID) error {
	pids := h.owners.pids.WLock()
	defer h.owners.pids.WUnlock(&pids)
	var entry *procDataEntry
	if rec := (*pids)[pid]; rec != nil {
		entry = rec.entries[typ]
	}
	if entry == nil {
		// Nothing recorded for this entry: keep the previous behavior.
		return h.maps.DeleteProcData(typ, pid)
	}
	if _, ok := entry.payloads[h.owner]; !ok {
		// Another instance's data: leave it in place.
		return nil
	}
	delete(entry.payloads, h.owner)
	if len(entry.payloads) == 0 {
		delete((*pids)[pid].entries, typ)
		return h.maps.DeleteProcData(typ, pid)
	}
	if entry.current != h.owner {
		return nil
	}
	return entry.restore(h.maps, typ, pid)
}
