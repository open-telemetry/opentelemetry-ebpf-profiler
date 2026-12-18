// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package heap // import "go.opentelemetry.io/ebpf-profiler/probes/heap"

import (
	"fmt"
	"math"
)

const (
	defaultMapScaleFactor           = 2
	maxMapScaleFactor               = 8
	defaultLiveHeapMaxEntriesPerPID = 10_000
)

// Config configures the heap profiling probe.
type Config struct {
	// MapScaleFactor scales probe-owned eBPF map capacities by 2^MapScaleFactor.
	MapScaleFactor uint `mapstructure:"map_scale_factor"`

	// LiveHeapProfiling additionally loads the free probe so that
	// deallocations can be tracked for live/inuse heap reporting.
	LiveHeapProfiling bool `mapstructure:"live_heap_profiling"`

	// LiveHeapMaxEntriesPerPID is the soft cap on live allocations tracked
	// per process in the eBPF heap_alloc_live map. Concurrent allocations
	// across CPUs may overshoot the limit slightly (by up to the number of
	// CPUs). Allocations beyond this limit are not tracked for inuse
	// profiling. Zero disables the per-PID cap.
	LiveHeapMaxEntriesPerPID int `mapstructure:"live_heap_max_entries_per_pid"`
}

// Validate implements confmap.Validator.
func (c *Config) Validate() error {
	if c.MapScaleFactor > maxMapScaleFactor {
		return fmt.Errorf(
			"heap eBPF map scaling factor %d exceeds limit (max: %d)",
			c.MapScaleFactor, maxMapScaleFactor,
		)
	}
	if c.LiveHeapMaxEntriesPerPID < 0 {
		return fmt.Errorf("heap: live_heap_max_entries_per_pid must not be negative")
	}
	if uint64(c.LiveHeapMaxEntriesPerPID) > math.MaxUint32 {
		return fmt.Errorf(
			"heap: live_heap_max_entries_per_pid %d exceeds limit (max: %d)",
			c.LiveHeapMaxEntriesPerPID, uint32(math.MaxUint32),
		)
	}
	return nil
}
