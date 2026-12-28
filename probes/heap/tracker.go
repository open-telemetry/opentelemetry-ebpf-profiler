// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Live-heap correlation is split between eBPF and userspace:
//
//   - In eBPF, heap_alloc_live filters the hot free path down to sampled
//     pointers so unsampled frees do not emit events to userspace.
//   - In userspace, Tracker holds the live (pid, ptr) -> (traceHash, weight)
//     set because symbolized call stacks, TraceHashes, and process resource
//     metadata only exist after symbolization, and periodic inuse snapshots
//     are aggregated by (PID, trace hash) at export time.

package heap // import "go.opentelemetry.io/ebpf-profiler/probes/heap"

import (
	"maps"
	"sync"

	"go.opentelemetry.io/otel/attribute"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
)

// Resource is the process resource that live allocations are reported under.
type Resource struct {
	Key     samples.ResourceKey
	EnvVars map[libpf.String]libpf.String
	Attrs   attribute.Set
}

// allocEntry stores the metadata for one live allocation needed to
// produce inuse profiles and correlate with free events.
type allocEntry struct {
	TraceHash libpf.TraceHash
	Weight    int64
	Objects   int64
}

// InuseEntry is one row in the aggregated snapshot: a unique call stack
// and the total in-use bytes/objects attributed to it.
type InuseEntry struct {
	TraceHash libpf.TraceHash
	Frames    libpf.Frames
	PID       libpf.PID
	Resource  Resource
	Space     int64 // total weighted bytes of live allocations with this stack
	Objects   int64 // estimated live object count with this stack
}

// Tracker maintains the live allocation set for all tracked processes.
// It is safe for concurrent use.
//
// Relies on per-PID ring-buffer ordering across alloc and free origins.
// Known limitations:
//   - No exec callback on ProbeAttacher: pre-exec allocations persist until exit.
//   - Dropped free events (e.g. ringbuf full, BPFRingbufOutputErr) leave the
//     entry in live until the pointer is reused or the process exits.
type Tracker struct {
	mu     sync.Mutex
	live   map[libpf.PID]map[uint64]allocEntry
	frames map[libpf.TraceHash]libpf.Frames

	// PIDs with the free probe attached, mapped to their latest Resource
	// ("latest wins" per PID when Snapshot runs).
	liveHeapPIDs map[libpf.PID]Resource
}

// NewTracker creates a Tracker for live-heap correlation.
func NewTracker() *Tracker {
	return &Tracker{
		live:         make(map[libpf.PID]map[uint64]allocEntry),
		frames:       make(map[libpf.TraceHash]libpf.Frames, 1024),
		liveHeapPIDs: make(map[libpf.PID]Resource),
	}
}

// SetPIDLiveHeapSupport enables or disables live-heap tracking for pid.
func (t *Tracker) SetPIDLiveHeapSupport(pid libpf.PID, supported bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if supported {
		if _, ok := t.liveHeapPIDs[pid]; !ok {
			t.liveHeapPIDs[pid] = Resource{}
		}
	} else {
		delete(t.liveHeapPIDs, pid)
	}
}

// HandleAlloc records a live-tracked allocation. No-op when ptr == 0 (not
// tracked in eBPF) or pid does not support live heap.
func (t *Tracker) HandleAlloc(pid libpf.PID, ptr uint64, traceHash libpf.TraceHash,
	weight int64, rawSize uint64, frames libpf.Frames, res Resource) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if ptr == 0 {
		return
	}

	prev, ok := t.liveHeapPIDs[pid]
	if !ok {
		return
	}
	if prev.Key != res.Key || prev.Attrs.Equivalent() != res.Attrs.Equivalent() ||
		!maps.Equal(prev.EnvVars, res.EnvVars) {
		res.EnvVars = maps.Clone(res.EnvVars)
		t.liveHeapPIDs[pid] = res
	}

	pidLive := t.live[pid]
	if pidLive == nil {
		pidLive = make(map[uint64]allocEntry)
		t.live[pid] = pidLive
	}
	pidLive[ptr] = allocEntry{
		TraceHash: traceHash,
		Weight:    weight,
		Objects:   allocObjectsValue(weight, rawSize),
	}

	if _, ok := t.frames[traceHash]; !ok && len(frames) > 0 {
		t.frames[traceHash] = frames
	}
}

// HandleFree removes a sampled allocation from the live set.
func (t *Tracker) HandleFree(pid libpf.PID, ptr uint64) bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	pidLive := t.live[pid]
	_, ok := pidLive[ptr]
	if ok {
		delete(pidLive, ptr)
		if len(pidLive) == 0 {
			delete(t.live, pid)
		}
	}
	return ok
}

// HandleProcessExit purges all state for pid and returns its removed pointers
// for eBPF map cleanup, along with whether pid was tracked for live-heap profiling.
func (t *Tracker) HandleProcessExit(pid libpf.PID) ([]uint64, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()

	_, wasSupported := t.liveHeapPIDs[pid]
	delete(t.liveHeapPIDs, pid)

	pidLive := t.live[pid]
	if len(pidLive) == 0 {
		delete(t.live, pid)
		return nil, wasSupported
	}
	delete(t.live, pid)

	ptrs := make([]uint64, 0, len(pidLive))
	for ptr := range pidLive {
		ptrs = append(ptrs, ptr)
	}

	return ptrs, true
}

// pruneFrameCache drops cached frames no longer referenced by any live entry.
// Caller must hold t.mu.
func (t *Tracker) pruneFrameCache() {
	referenced := make(map[libpf.TraceHash]struct{}, len(t.frames))
	for _, pidLive := range t.live {
		for _, entry := range pidLive {
			referenced[entry.TraceHash] = struct{}{}
		}
	}
	for hash := range t.frames {
		if _, ok := referenced[hash]; !ok {
			delete(t.frames, hash)
		}
	}
}

type pidTraceKey struct {
	PID       libpf.PID
	TraceHash libpf.TraceHash
}

// Snapshot returns the current live set aggregated by (PID, trace hash)
// and prunes unreferenced entries from the frame cache.
func (t *Tracker) Snapshot() []InuseEntry {
	t.mu.Lock()
	defer t.mu.Unlock()

	agg := make(map[pidTraceKey]*InuseEntry, 256)
	for pid, pidLive := range t.live {
		res := t.liveHeapPIDs[pid]
		for _, entry := range pidLive {
			ak := pidTraceKey{PID: pid, TraceHash: entry.TraceHash}
			v, ok := agg[ak]
			if !ok {
				v = &InuseEntry{
					TraceHash: entry.TraceHash,
					Frames:    t.frames[entry.TraceHash],
					PID:       pid,
					Resource:  res,
				}
				agg[ak] = v
			}
			v.Space += entry.Weight
			v.Objects += entry.Objects
		}
	}

	result := make([]InuseEntry, 0, len(agg))
	for _, v := range agg {
		result = append(result, *v)
	}

	t.pruneFrameCache()
	return result
}

// LiveCount returns the current number of tracked live allocations.
func (t *Tracker) LiveCount() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for _, pidLive := range t.live {
		n += len(pidLive)
	}
	return n
}
