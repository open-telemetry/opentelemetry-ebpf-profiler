// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package tracer

import (
	"encoding/binary"
	"testing"

	"go.opentelemetry.io/ebpf-profiler/support"
)

func FuzzTriggerReportEvent(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{1})
	f.Add(binary.LittleEndian.AppendUint32(nil, uint32(support.EventTypeGenericPID)))
	f.Add(binary.LittleEndian.AppendUint32(nil, 0xffffffff))

	f.Fuzz(func(_ *testing.T, data []byte) {
		tr := &Tracer{triggerPIDProcessing: make(chan bool, 1)}
		tr.triggerReportEvent(append([]byte(nil), data...))
	})
}
