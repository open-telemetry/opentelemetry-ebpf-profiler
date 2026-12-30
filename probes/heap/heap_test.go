// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package heap

import (
	"debug/elf"
	"math"
	"slices"
	"sync"
	"testing"
	"time"

	cebpf "github.com/cilium/ebpf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/process"
	pm "go.opentelemetry.io/ebpf-profiler/processmanager"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
	"go.opentelemetry.io/ebpf-profiler/support"
	"go.opentelemetry.io/ebpf-profiler/usdt"
)

func newTestProbe(t *testing.T) *Probe {
	t.Helper()
	probe, err := New(Config{})
	if err != nil {
		t.Fatalf("New() returned %v", err)
	}
	return probe
}

func TestConfig(t *testing.T) {
	cfg := NewFactory().CreateDefaultConfig().(*Config)
	if cfg.MapScaleFactor != defaultMapScaleFactor {
		t.Fatalf("default map scale factor = %d, want %d",
			cfg.MapScaleFactor, defaultMapScaleFactor)
	}
	if _, err := New(Config{MapScaleFactor: maxMapScaleFactor + 1}); err == nil {
		t.Fatal("New() accepted an excessive map scale factor")
	}
}

func TestAttachmentKeyUsesOnDiskIdentity(t *testing.T) {
	mapping := &process.RawMapping{Device: 1, Inode: 2}
	key := attachmentKeyFor(mapping, "alloc", 42)

	if got := attachmentKeyFor(&process.RawMapping{Device: 1, Inode: 2}, "alloc", 42); got != key {
		t.Fatalf("same inode produced different keys: got %+v, want %+v", got, key)
	}
	if got := attachmentKeyFor(&process.RawMapping{Device: 1, Inode: 3}, "alloc", 42); got == key {
		t.Fatalf("different inodes produced the same key: %+v", got)
	}
}

func TestUnloadIsIdempotent(t *testing.T) {
	probe := newTestProbe(t)
	if err := probe.Unload(); err != nil {
		t.Fatalf("first Unload() returned %v", err)
	}
	if !probe.unloaded {
		t.Fatal("Unload() did not mark the probe unloaded")
	}
	if err := probe.Unload(); err != nil {
		t.Fatalf("second Unload() returned %v", err)
	}
	probe.Detach(1)
}

type blockingAttachmentLink struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (l *blockingAttachmentLink) Close() error {
	l.once.Do(func() {
		close(l.started)
		<-l.release
	})
	return nil
}

func TestDetachDoesNotBlockUnloadWhileClosingLink(t *testing.T) {
	probe := newTestProbe(t)
	pid := libpf.PID(123)
	key := attachmentKey{name: "alloc", offset: 42}
	lnk := &blockingAttachmentLink{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	probe.attachments[pid] = map[attachmentKey]*attachment{
		key: {
			lnk: lnk,
			specKeys: map[support.USDTSpecKey]libpf.Void{
				{Pid: uint32(pid), Address: 42}: {},
			},
		},
	}

	detachDone := make(chan struct{})
	go func() {
		probe.Detach(pid)
		close(detachDone)
	}()

	select {
	case <-lnk.started:
	case <-time.After(time.Second):
		close(lnk.release)
		<-detachDone
		t.Fatal("Detach did not start closing the link")
	}

	unloadDone := make(chan error, 1)
	go func() { unloadDone <- probe.Unload() }()
	select {
	case err := <-unloadDone:
		if err != nil {
			t.Fatalf("Unload() returned %v", err)
		}
	case <-time.After(time.Second):
		close(lnk.release)
		<-detachDone
		t.Fatal("Unload blocked while Detach was closing a link")
	}

	close(lnk.release)
	select {
	case <-detachDone:
	case <-time.After(time.Second):
		t.Fatal("Detach did not finish after link closure was released")
	}
}

func TestPendingAttachmentCleanup(t *testing.T) {
	tests := map[string]func(*Probe, libpf.PID) error{
		"detach": func(probe *Probe, pid libpf.PID) error {
			probe.Detach(pid)
			return nil
		},
		"unload": func(probe *Probe, _ libpf.PID) error {
			return probe.Unload()
		},
	}

	for name, cleanup := range tests {
		t.Run(name, func(t *testing.T) {
			probe := newTestProbe(t)
			pid := libpf.PID(123)
			key := attachmentKey{name: "alloc", offset: 42}
			probe.attachments[pid] = map[attachmentKey]*attachment{
				key: {specKeys: map[support.USDTSpecKey]libpf.Void{
					{Pid: uint32(pid), Address: 42}: {},
					{Pid: uint32(pid), Address: 84}: {},
				}},
			}

			if err := cleanup(probe, pid); err != nil {
				t.Fatalf("cleanup returned %v", err)
			}
			if _, ok := probe.attachments[pid]; ok {
				t.Fatal("pending attachment was not removed")
			}
		})
	}
}

func TestProbeVirtualAddress(t *testing.T) {
	mapping := &process.RawMapping{Vaddr: 0x7000, FileOffset: 0x1000, Length: 0x1000}
	tests := []struct {
		name       string
		fileOffset uint64
		want       uint64
		contained  bool
	}{
		{name: "before mapping", fileOffset: 0xfff},
		{name: "mapping start", fileOffset: 0x1000, want: 0x7000, contained: true},
		{name: "inside mapping", fileOffset: 0x1123, want: 0x7123, contained: true},
		{name: "last mapping byte", fileOffset: 0x1fff, want: 0x7fff, contained: true},
		{name: "mapping end", fileOffset: 0x2000},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, contained := probeVirtualAddress(mapping, tc.fileOffset)
			if got != tc.want || contained != tc.contained {
				t.Fatalf("probeVirtualAddress() = (%#x, %v), want (%#x, %v)",
					got, contained, tc.want, tc.contained)
			}
		})
	}

	overflow := &process.RawMapping{
		Vaddr: math.MaxUint64 - 1, FileOffset: 0x1000, Length: 0x1000,
	}
	if _, contained := probeVirtualAddress(overflow, 0x1002); contained {
		t.Fatal("probeVirtualAddress() reported an overflowing address as contained")
	}
}

func TestDeriveAllocValues(t *testing.T) {
	meta := &samples.TraceEventMeta{
		ContextValues: []uint64{1000, 0xdeadbeef, 100},
	}
	got := appendAllocValues([]int64{7}, meta)
	want := []int64{7, 1000, 10}
	if !slices.Equal(got, want) {
		t.Fatalf("appendAllocValues() = %v, want %v", got, want)
	}
}

func TestAllocObjectsValue(t *testing.T) {
	tests := map[string]struct {
		weightedBytes int64
		size          uint64
		want          int64
	}{
		"exact multiple":      {weightedBytes: 1000, size: 100, want: 10},
		"single object":       {weightedBytes: 64, size: 64, want: 1},
		"unknown size":        {weightedBytes: 500, size: 0, want: 1},
		"weight below size":   {weightedBytes: 32, size: 64, want: 1},
		"rounds down":         {weightedBytes: 250, size: 100, want: 2},
		"size exceeds maxint": {weightedBytes: 1000, size: math.MaxUint64, want: 1},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			if got := allocObjectsValue(tc.weightedBytes, tc.size); got != tc.want {
				t.Errorf("allocObjectsValue(%d, %d) = %d, want %d",
					tc.weightedBytes, tc.size, got, tc.want)
			}
		})
	}
}

func TestTraceHooksUseContextValues(t *testing.T) {
	const pid libpf.PID = 42
	hp := &Probe{
		originAlloc: 1,
		originFree:  2,
		tracker:     NewTracker(),
	}
	hp.tracker.SetPIDLiveHeapSupport(pid, true)

	alloc := &pm.TraceContext{
		Origin:        hp.originAlloc,
		PID:           pid,
		ContextValues: []uint64{1000, 0xdeadbeef, 100},
	}
	assert.True(t, hp.PreHandleTrace(alloc))
	hp.PostHandleTrace(alloc, &libpf.Trace{})
	assert.Equal(t, 1, hp.tracker.LiveCount())
	snap := hp.ProduceSnapshots()
	require.Len(t, snap, 1)
	assert.Equal(t, []uint64{1000, 10}, snap[0].Samples[0].ContextValues)

	free := &pm.TraceContext{
		Origin:        hp.originFree,
		PID:           pid,
		ContextValues: []uint64{1000, 0xdeadbeef},
	}
	assert.False(t, hp.PreHandleTrace(free))
	assert.Equal(t, 0, hp.tracker.LiveCount())
}

func TestDeriveInuseValues(t *testing.T) {
	meta := &samples.TraceEventMeta{ContextValues: []uint64{4096, 7}}
	assert.Equal(t, []int64{3, 4096, 7}, appendInuseValues([]int64{3}, meta))
	assert.Equal(t, []int64{0, 0}, appendInuseValues(nil, &samples.TraceEventMeta{}))
}

// TestProduceSnapshotsCarriesSpaceAndObjects pins the raw-value contract between
// the tracker snapshot and inuseProfileType.
func TestProduceSnapshotsCarriesSpaceAndObjects(t *testing.T) {
	const pid = 42
	hp := &Probe{tracker: NewTracker()}
	hp.tracker.SetPIDLiveHeapSupport(pid, true)

	hash := libpf.NewTraceHash(1, 2)
	res := Resource{Key: samples.ResourceKey{PID: pid}}
	hp.tracker.HandleAlloc(pid, 0x1000, hash, 1024, 256, nil, res)
	hp.tracker.HandleAlloc(pid, 0x2000, hash, 3072, 1024, nil, res)

	profiles := hp.ProduceSnapshots()
	require.Len(t, profiles, 1)
	assert.Same(t, inuseProfileType, profiles[0].ProfileType)
	require.Len(t, profiles[0].Samples, 1)

	row := profiles[0].Samples[0]
	assert.Equal(t, res.Key, row.ResourceKey)
	assert.Equal(t, []uint64{4096, 7}, row.ContextValues)

	meta := &samples.TraceEventMeta{ContextValues: row.ContextValues}
	assert.Equal(t, []int64{4096, 7}, inuseProfileType.AppendValues(nil, meta))
}

func TestTraceHooksDisabledNoOp(t *testing.T) {
	hp := &Probe{
		originAlloc: 1,
		originFree:  2,
	}

	alloc := &pm.TraceContext{
		Origin:        hp.originAlloc,
		PID:           42,
		ContextValues: []uint64{1000, 0xdeadbeef, 100},
	}
	assert.True(t, hp.PreHandleTrace(alloc))
	hp.PostHandleTrace(alloc, &libpf.Trace{})
	assert.Empty(t, hp.ProduceSnapshots())

	free := &pm.TraceContext{
		Origin:        hp.originFree,
		PID:           42,
		ContextValues: []uint64{1000, 0xdeadbeef},
	}
	assert.False(t, hp.PreHandleTrace(free))
}

func TestDetachClearsTracker(t *testing.T) {
	const pid libpf.PID = 42
	hp := newTestProbe(t)
	hp.tracker = NewTracker()
	hp.tracker.SetPIDLiveHeapSupport(pid, true)
	hp.tracker.HandleAlloc(pid, 0x1000, libpf.NewTraceHash(1, 2), 1024, 1024, nil, Resource{})
	require.Equal(t, 1, hp.tracker.LiveCount())

	hp.Detach(pid)
	assert.Equal(t, 0, hp.tracker.LiveCount())
	assert.Empty(t, hp.ProduceSnapshots())
}

func TestRequeueOrphanPIDs(t *testing.T) {
	hp := newTestProbe(t)
	hp.attachments[2] = map[attachmentKey]*attachment{{}: {}}
	hp.orphanPIDs = map[libpf.PID]uint8{4: maxOrphanSweepRetries}

	hp.requeueOrphanPIDs(map[libpf.PID]uint8{
		1: 3, // decremented and requeued
		2: 3, // skipped: PID reused and re-attached
		3: 1, // skipped: retries exhausted
		4: 2, // skipped: newer exit already queued fresh budget
	})

	assert.Equal(t, map[libpf.PID]uint8{
		1: 2,
		4: maxOrphanSweepRetries,
	}, hp.orphanPIDs)

	hp.unloaded = true
	hp.orphanPIDs = nil
	hp.requeueOrphanPIDs(map[libpf.PID]uint8{5: 3})
	assert.Empty(t, hp.orphanPIDs)
}

func TestCollectAttachCandidatesPartitionsFreeAndTracksParseFailures(t *testing.T) {
	const pid libpf.PID = 42
	hp := newTestProbe(t)
	hp.programs = map[string]*cebpf.Program{
		"alloc": nil,
		"free":  nil,
	}
	mapping := &process.RawMapping{
		Device:     1,
		Inode:      2,
		Vaddr:      0x10000,
		FileOffset: 0x1000,
		Length:     0x1000,
	}

	points := []usdt.AttachmentPoint{
		{
			Provider:  heapProbeProvider,
			Name:      "alloc",
			Location:  0x1100,
			Arguments: "8@%rdi 8@%rsi 8@%rdx",
			Machine:   elf.EM_X86_64,
		},
		{
			Provider:  heapProbeProvider,
			Name:      "free",
			Location:  0x1200,
			Arguments: "8@%rdi",
			Machine:   elf.EM_X86_64,
		},
		{
			Provider:  heapProbeProvider,
			Name:      "alloc",
			Location:  0x1300,
			Arguments: "bad", // invalid alloc does not poison freeFailed
			Machine:   elf.EM_X86_64,
		},
	}

	freeCandidates, allocCandidates, freeFailed := hp.collectAttachCandidates(pid, mapping, points)
	require.Len(t, freeCandidates, 1)
	require.Len(t, allocCandidates, 1)
	assert.Equal(t, uint64(0x1200), freeCandidates[0].point.Location)
	assert.Equal(t, uint64(0x1100), allocCandidates[0].point.Location)
	assert.False(t, freeFailed)

	// Invalid free spec flags freeFailed so live tracking is not enabled with a
	// missing free site.
	points = append(points, usdt.AttachmentPoint{
		Provider:  heapProbeProvider,
		Name:      "free",
		Location:  0x1400,
		Arguments: "8@%rdi 8@%rsi", // wrong arg count for free
		Machine:   elf.EM_X86_64,
	})
	freeCandidates, allocCandidates, freeFailed = hp.collectAttachCandidates(pid, mapping, points)
	require.Len(t, freeCandidates, 1)
	require.Len(t, allocCandidates, 1)
	assert.True(t, freeFailed)
}

func TestAttachCandidatesOrderAndLiveTrackingGating(t *testing.T) {
	const pid libpf.PID = 42
	free1 := attachCandidate{point: usdt.AttachmentPoint{Name: "free", Location: 0x10}}
	free2 := attachCandidate{point: usdt.AttachmentPoint{Name: "free", Location: 0x20}}
	alloc1 := attachCandidate{point: usdt.AttachmentPoint{Name: "alloc", Location: 0x30}}

	t.Run("attaches all free before alloc and enables live tracking", func(t *testing.T) {
		hp := newTestProbe(t)
		hp.cfg.LiveHeapProfiling = true
		hp.tracker = NewTracker()

		var order []uint64
		hp.attachCandidates(pid, []attachCandidate{free1, free2}, []attachCandidate{alloc1}, false,
			func(c attachCandidate) attachResult {
				order = append(order, c.point.Location)
				return attachOK
			})

		assert.Equal(t, []uint64{0x10, 0x20, 0x30}, order)
		hp.tracker.HandleAlloc(pid, 0x1000, libpf.NewTraceHash(1, 2), 64, 64, nil, Resource{})
		assert.Equal(t, 1, hp.tracker.LiveCount())
	})

	t.Run("does not enable live tracking when one free site fails", func(t *testing.T) {
		hp := newTestProbe(t)
		hp.cfg.LiveHeapProfiling = true
		hp.tracker = NewTracker()

		hp.attachCandidates(pid, []attachCandidate{free1, free2}, []attachCandidate{alloc1}, false,
			func(c attachCandidate) attachResult {
				if c.point.Location == free2.point.Location {
					return attachFailed
				}
				return attachOK
			})

		hp.tracker.HandleAlloc(pid, 0x1000, libpf.NewTraceHash(1, 2), 64, 64, nil, Resource{})
		assert.Equal(t, 0, hp.tracker.LiveCount())
	})

	t.Run("does not enable live tracking when a free note failed to parse", func(t *testing.T) {
		hp := newTestProbe(t)
		hp.cfg.LiveHeapProfiling = true
		hp.tracker = NewTracker()

		hp.attachCandidates(pid, []attachCandidate{free1}, []attachCandidate{alloc1}, true,
			func(attachCandidate) attachResult {
				return attachOK
			})

		hp.tracker.HandleAlloc(pid, 0x1000, libpf.NewTraceHash(1, 2), 64, 64, nil, Resource{})
		assert.Equal(t, 0, hp.tracker.LiveCount())
	})

	t.Run("stops immediately on unload without enabling live tracking", func(t *testing.T) {
		hp := newTestProbe(t)
		hp.cfg.LiveHeapProfiling = true
		hp.tracker = NewTracker()

		var called int
		hp.attachCandidates(pid, []attachCandidate{free1, free2}, []attachCandidate{alloc1}, false,
			func(c attachCandidate) attachResult {
				called++
				if c.point.Location == free1.point.Location {
					return attachOK
				}
				return attachUnloaded
			})

		assert.Equal(t, 2, called)
		hp.tracker.HandleAlloc(pid, 0x1000, libpf.NewTraceHash(1, 2), 64, 64, nil, Resource{})
		assert.Equal(t, 0, hp.tracker.LiveCount())
	})
}
