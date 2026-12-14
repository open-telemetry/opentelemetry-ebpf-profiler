//go:build integration && linux

// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpf

import (
	"context"
	"errors"
	"testing"
	"time"
	"unsafe"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/features"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/host"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/lpm"
	"go.opentelemetry.io/ebpf-profiler/metrics"
	"go.opentelemetry.io/ebpf-profiler/processmanager/ebpfapi"
	"go.opentelemetry.io/ebpf-profiler/rlimit"
	"go.opentelemetry.io/ebpf-profiler/support"
)

func loadTracers(t *testing.T) *ebpfMapsImpl {
	t.Helper()

	coll, err := support.LoadCollectionSpec()
	require.NoError(t, err)

	restoreRlimit, err := rlimit.MaximizeMemlock()
	require.NoError(t, err)
	defer restoreRlimit()

	pidPageToMappingInfo, err := cebpf.NewMap(coll.Maps["pid_page_to_mapping_info"])
	require.NoError(t, err)

	return &ebpfMapsImpl{
		PidPageToMappingInfo: pidPageToMappingInfo,
		errCounter:           make(map[metrics.MetricID]int64),
	}
}

func TestLPM(t *testing.T) {
	tests := map[string]struct {
		pid      libpf.PID
		page     uint64
		pageBits uint32
		rip      uint64
		fileID   uint64
		bias     uint64
	}{
		"direct": {pid: 1000, page: 0xAA55AA, pageBits: 64, rip: 0xAA55AA, fileID: 123, bias: 456},
		"random": {pid: 123, page: 0x500000, pageBits: 44, rip: 0x5a63b5, fileID: 456, bias: 789},
	}

	impl := loadTracers(t)

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			prefix := lpm.Prefix{
				Key:    test.page,
				Length: test.pageBits,
			}
			err := impl.UpdatePidPageMappingInfo(test.pid, prefix, test.fileID, test.bias)
			require.NoError(t, err)

			fileID, bias, err := impl.LookupPidPageInformation(test.pid, test.rip)
			if assert.NoError(t, err) {
				assert.Equal(t, test.fileID, uint64(fileID))
				assert.Equal(t, test.bias, bias)
			}

			_, err = impl.DeletePidPageMappingInfo(test.pid, []lpm.Prefix{prefix})
			require.NoError(t, err)
		})
	}
}

func TestBatchOperations(t *testing.T) {
	for _, mapType := range []cebpf.MapType{cebpf.Hash, cebpf.Array, cebpf.LPMTrie} {
		t.Run(mapType.String(), func(t *testing.T) {
			if err := probeBatchOperations(mapType); err != nil {
				require.ErrorIs(t, err, cebpf.ErrNotSupported)
			}
		})
	}
}

// TestUpdateExeIDToStackDeltas verifies that the combined stack delta update
// writes the stack delta map layout of support/ebpf/types.h, and that
// deletion removes the outer map reference.
func TestUpdateExeIDToStackDeltas(t *testing.T) {
	restoreRlimit, err := rlimit.MaximizeMemlock()
	require.NoError(t, err)
	defer restoreRlimit()

	innerTemplate := &cebpf.MapSpec{
		Type:       cebpf.Array,
		KeySize:    4,
		ValueSize:  uint32(unsafe.Sizeof(support.StackDeltaPair{})),
		MaxEntries: 1,
		Flags:      features.BPF_F_INNER_MAP,
	}
	outerMap, err := cebpf.NewMap(&cebpf.MapSpec{
		Type:       cebpf.HashOfMaps,
		KeySize:    8,
		ValueSize:  4,
		MaxEntries: 16,
		InnerMap:   innerTemplate,
	})
	require.NoError(t, err)
	defer outerMap.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	impl := &ebpfMapsImpl{
		ExeIDToStackDeltas:         outerMap,
		stackdeltaInnerMapTemplate: innerTemplate,
		errCounter:                 make(map[metrics.MetricID]int64),
		updateWorkers:              newAsyncMapUpdaterPool(ctx, 1, 8),
	}

	// Five deltas on pages 1-5 (each slice padded to a pair boundary with a
	// duplicate of its delta, except the last one), with a delta-free page 6
	// whose search slice resolves to the covering delta of page 5. The final
	// delta is left unpaired, exercising the single-element tail update.
	const firstPage = 1
	deltas := []ebpfapi.StackDelta{
		{AddrLow: 0x0000, UnwindInfo: 10},
		{AddrLow: 0x0000, UnwindInfo: 10},
		{AddrLow: 0x0000, UnwindInfo: 11},
		{AddrLow: 0x0000, UnwindInfo: 11},
		{AddrLow: 0x0010, UnwindInfo: 12},
		{AddrLow: 0x0010, UnwindInfo: 12},
		{AddrLow: 0x0000, UnwindInfo: 13},
		{AddrLow: 0x0000, UnwindInfo: 13},
		{AddrLow: 0x0000, UnwindInfo: 14},
	}
	// The unwind info values of the deltas are not interpreted here: only
	// the layout of the rules in the inner map is verified.
	rules := []ebpfapi.StackDeltaRule{
		{Param: 16, AuxParam: -16},
		{Param: 0x1000, AuxParam: -48, Merge: 1},
	}
	pageDescs := []ebpfapi.StackDeltaPageDesc{
		// FirstPair is the absolute pair index in the inner map. FallbackInfo covers
		// the addresses below the page's first own delta; for the first
		// page it is STACK_DELTA_INVALID, as there is no delta covering
		// them.
		{FirstPair: 9, NumPairs: 1, FallbackInfo: support.DeltaCommandFlag},
		{FirstPair: 10, NumPairs: 1, FallbackInfo: 10},
		{FirstPair: 11, NumPairs: 1, FallbackInfo: 11},
		{FirstPair: 12, NumPairs: 1, FallbackInfo: 12},
		{FirstPair: 13, NumPairs: 1, FallbackInfo: 13},
		{FirstPair: 14, NumPairs: 0, FallbackInfo: 14},
	}

	fileID := host.FileID(0x1234)
	numEntries, err := impl.UpdateExeIDToStackDeltas(fileID, deltas, pageDescs,
		rules, firstPage)
	require.NoError(t, err)
	require.NotZero(t, numEntries)

	// The outer map entry is created asynchronously by the updater pool.
	outerKey := uint64(fileID)
	var innerMap *cebpf.Map
	require.Eventually(t, func() bool {
		var innerID cebpf.MapID
		if err := outerMap.Lookup(unsafe.Pointer(&outerKey), &innerID); err != nil {
			return false
		}
		var err error
		innerMap, err = cebpf.NewMapFromID(innerID)
		return err == nil
	}, 5*time.Second, 10*time.Millisecond)
	defer func() {
		if innerMap != nil {
			innerMap.Close()
		}
	}()
	assert.Equal(t, numEntries, innerMap.MaxEntries())

	var meta support.StackDeltaMeta
	metaKey := uint32(0)
	require.NoError(t, innerMap.Lookup(unsafe.Pointer(&metaKey), unsafe.Pointer(&meta)))
	assert.Equal(t, uint32(firstPage), meta.FirstPage)
	assert.Equal(t, uint32(len(pageDescs)), meta.NumPages)

	for index := 0; index < len(deltas); index += 2 {
		var got support.StackDeltaPair
		key := uint32(1 + len(pageDescs) + len(rules) + index/2)
		require.NoErrorf(t, innerMap.Lookup(unsafe.Pointer(&key), unsafe.Pointer(&got)),
			"stack delta pair %d", index/2)
		assert.Equal(t, deltas[index].AddrLow, got.First.AddrLow, "stack delta %d", index)
		assert.Equal(t, deltas[index].UnwindInfo, got.First.UnwindInfo, "stack delta %d", index)
		if index+1 < len(deltas) {
			assert.Equal(t, deltas[index+1].AddrLow, got.Second.AddrLow, "stack delta %d", index+1)
			assert.Equal(t, deltas[index+1].UnwindInfo, got.Second.UnwindInfo, "stack delta %d", index+1)
		}
	}
	for index, want := range pageDescs {
		var got ebpfapi.StackDeltaPageDesc
		key := uint32(1 + index)
		require.NoErrorf(t, innerMap.Lookup(unsafe.Pointer(&key), unsafe.Pointer(&got)),
			"page descriptor %d", index)
		assert.Equal(t, want, got, "page descriptor %d", index)
	}

	for index, want := range rules {
		var got ebpfapi.StackDeltaRule
		key := uint32(1 + len(pageDescs) + index)
		require.NoErrorf(t, innerMap.Lookup(unsafe.Pointer(&key), unsafe.Pointer(&got)),
			"rule %d", index)
		assert.Equal(t, want, got, "rule %d", index)
	}

	require.NoError(t, impl.DeleteExeIDToStackDeltas(fileID))

	// The outer map entry is removed asynchronously.
	assert.Eventually(t, func() bool {
		var id cebpf.MapID
		return errors.Is(outerMap.Lookup(unsafe.Pointer(&outerKey), &id), cebpf.ErrKeyNotExist)
	}, 5*time.Second, 10*time.Millisecond)
}

// TestUpdateExeIDToStackDeltasFull verifies the accounting of outer map entries.
func TestUpdateExeIDToStackDeltasFull(t *testing.T) {
	restoreRlimit, err := rlimit.MaximizeMemlock()
	require.NoError(t, err)
	defer restoreRlimit()

	innerTemplate := &cebpf.MapSpec{
		Type:       cebpf.Array,
		KeySize:    4,
		ValueSize:  uint32(unsafe.Sizeof(support.StackDeltaPair{})),
		MaxEntries: 1,
		Flags:      features.BPF_F_INNER_MAP,
	}
	outerMap, err := cebpf.NewMap(&cebpf.MapSpec{
		Type:       cebpf.HashOfMaps,
		KeySize:    8,
		ValueSize:  4,
		MaxEntries: 2,
		InnerMap:   innerTemplate,
	})
	require.NoError(t, err)
	defer outerMap.Close()

	impl := &ebpfMapsImpl{
		ExeIDToStackDeltas:         outerMap,
		stackdeltaInnerMapTemplate: innerTemplate,
		errCounter:                 make(map[metrics.MetricID]int64),
		updateWorkers:              newAsyncMapUpdaterPool(t.Context(), 1, 8),
	}
	insert := func(fileID host.FileID) error {
		_, err := impl.UpdateExeIDToStackDeltas(fileID,
			[]ebpfapi.StackDelta{{AddrLow: 0x10, UnwindInfo: 10}},
			[]ebpfapi.StackDeltaPageDesc{{FirstPair: 2, NumPairs: 1}}, nil, 1)
		return err
	}
	updateErrors := func() int64 {
		impl.errCounterLock.Lock()
		defer impl.errCounterLock.Unlock()
		return impl.errCounter[metrics.IDExeIDToStackDeltasUpdate]
	}

	// A failed asynchronous insert is counted, and released by the paired delete.
	require.NoError(t, insert(1))
	require.NoError(t, insert(1))
	require.NoError(t, impl.DeleteExeIDToStackDeltas(1))
	require.NoError(t, impl.DeleteExeIDToStackDeltas(1))
	require.Eventually(t, func() bool {
		return updateErrors() == 1 && impl.numStackDeltaMaps.Load() == 0
	}, 5*time.Second, 10*time.Millisecond)

	// The insert to a full map fails synchronously.
	require.NoError(t, insert(1))
	require.NoError(t, insert(2))
	require.Error(t, insert(3))
	assert.Equal(t, int64(2), updateErrors())

	// Deleting an entry makes room for a new one.
	require.NoError(t, impl.DeleteExeIDToStackDeltas(1))
	require.Eventually(t, func() bool {
		return impl.numStackDeltaMaps.Load() == 1
	}, 5*time.Second, 10*time.Millisecond)
	require.NoError(t, insert(3))
	require.Eventually(t, func() bool {
		var innerID cebpf.MapID
		key := uint64(3)
		return outerMap.Lookup(unsafe.Pointer(&key), &innerID) == nil
	}, 5*time.Second, 10*time.Millisecond)
	assert.Equal(t, int64(2), updateErrors())
}
