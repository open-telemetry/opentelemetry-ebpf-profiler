// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package execinfomanager

import (
	"testing"

	"go.opentelemetry.io/ebpf-profiler/support"
)

func TestStackDeltaInnerMapBytes(t *testing.T) {
	entry := uint64(support.Sizeof_StackDelta)
	tests := []struct {
		mapID uint16
		want  uint64
	}{
		{support.StackDeltaBucketSmallest, entry << 8},
		{10, entry << 10},
		{support.StackDeltaBucketLargest, entry << 23},
	}
	for _, tc := range tests {
		if got := stackDeltaInnerMapBytes(tc.mapID); got != tc.want {
			t.Errorf("stackDeltaInnerMapBytes(%d) = %d, want %d", tc.mapID, got, tc.want)
		}
	}
}

func TestStackDeltaInnerMapBytesDoublesPerBucket(t *testing.T) {
	for id := uint16(support.StackDeltaBucketSmallest); id < support.StackDeltaBucketLargest; id++ {
		if stackDeltaInnerMapBytes(id+1) != 2*stackDeltaInnerMapBytes(id) {
			t.Errorf("bucket %d is not twice bucket %d", id+1, id)
		}
	}
}

func TestStackDeltaInnerBytesAccounting(t *testing.T) {
	state := &executableInfoManagerState{}

	state.addStackDeltaInnerBytes(8)
	state.addStackDeltaInnerBytes(10)
	want := stackDeltaInnerMapBytes(8) + stackDeltaInnerMapBytes(10)
	if state.stackDeltaInnerBytes != want {
		t.Fatalf("after two adds: got %d, want %d", state.stackDeltaInnerBytes, want)
	}

	state.subStackDeltaInnerBytes(8)
	if state.stackDeltaInnerBytes != stackDeltaInnerMapBytes(10) {
		t.Fatalf("after remove of bucket 8: got %d, want %d",
			state.stackDeltaInnerBytes, stackDeltaInnerMapBytes(10))
	}

	state.subStackDeltaInnerBytes(10)
	if state.stackDeltaInnerBytes != 0 {
		t.Fatalf("after removing all: got %d, want 0", state.stackDeltaInnerBytes)
	}
}

func TestStackDeltaInnerBytesUnderflowClamps(t *testing.T) {
	state := &executableInfoManagerState{}
	state.addStackDeltaInnerBytes(8)
	state.subStackDeltaInnerBytes(12) // larger than what was added

	if state.stackDeltaInnerBytes != 0 {
		t.Fatalf("expected clamp to 0, got %d", state.stackDeltaInnerBytes)
	}
}
