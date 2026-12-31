// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package tracer

import (
	"encoding/binary"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/support"
)

// T3: Verify direct decoding of UncoveredFileEvent in triggerReportEvent,
// including struct layout alignment and graceful handling of truncated payloads.
func TestTriggerReportEventUncoveredFileDirectDispatch(t *testing.T) {
	tr := &Tracer{}

	// Layout invariant: must match C struct UncoveredFileEvent (16 bytes).
	require.Equal(t, uintptr(16), unsafe.Sizeof(support.UncoveredFileEvent{}))

	// Truncated payload must not panic.
	var shortBuf [4]byte
	binary.NativeEndian.PutUint32(shortBuf[:], support.EventTypeUncoveredFile)
	require.NotPanics(t, func() {
		tr.triggerReportEvent(shortBuf[:])
	})

	// Empty payload must not panic.
	require.NotPanics(t, func() {
		tr.triggerReportEvent(nil)
	})

	// Valid 16-byte UncoveredFileEvent with nil processManager must decode cleanly without panic.
	var evBuf [16]byte
	binary.NativeEndian.PutUint32(evBuf[0:4], support.EventTypeUncoveredFile)
	binary.NativeEndian.PutUint32(evBuf[4:8], 0)
	binary.NativeEndian.PutUint64(evBuf[8:16], 0xdeadbeefcafebabe)
	require.NotPanics(t, func() {
		tr.triggerReportEvent(evBuf[:])
	})
}
