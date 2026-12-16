// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package processmanager // import "go.opentelemetry.io/ebpf-profiler/processmanager"

import (
	"reflect"

	"go.opentelemetry.io/ebpf-profiler/interpreter"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/util"
)

// procDataUsers counts, per interpreter implementation, the instances attached
// to one process that have not been detached yet.
//
// The eBPF maps keep interpreter process data per interpreter type and PID, but
// the process manager keeps one instance per mapped file. Two instances of the
// same interpreter in one process, such as two files handled by the same
// interpreter or a process that executes another binary of the same kind,
// therefore share one map entry. Only the last of them to detach may delete it:
// an earlier delete removes the data the other instance still uses, and the
// later delete then fails because the entry is gone.
type procDataUsers map[reflect.Type]int

func newProcDataUsers(instances map[util.OnDiskFileIdentifier]interpreter.Instance) procDataUsers {
	users := make(procDataUsers, len(instances))
	for _, instance := range instances {
		users[reflect.TypeOf(instance)]++
	}
	return users
}

// handlerFor returns the eBPF handler to pass to the Detach of instance, which
// the caller must then detach. It records that instance no longer uses its
// process data, and returns a handler that keeps that data in place while
// another instance of the same interpreter still uses it.
func (u procDataUsers) handlerFor(ebpf interpreter.EbpfHandler,
	instance interpreter.Instance) interpreter.EbpfHandler {
	typ := reflect.TypeOf(instance)
	u[typ]--
	if u[typ] > 0 {
		return keepProcData{ebpf}
	}
	return ebpf
}

// keepProcData is an eBPF handler that leaves interpreter process data in place.
type keepProcData struct {
	interpreter.EbpfHandler
}

func (keepProcData) DeleteProcData(libpf.InterpreterType, libpf.PID) error {
	return nil
}
