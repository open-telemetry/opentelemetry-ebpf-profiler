// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package reporter

import (
	"testing"
	"time"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
)

const benchmarkWindowEvents = 32768

// BenchmarkReportTraceEventWindow measures bounded collection windows rather
// than growing one event buffer indefinitely. Metadata and a prehashed trace are
// prepared outside the timer to isolate reporter aggregation. Each operation
// collects benchmarkWindowEvents events and replaces the previous window.
func BenchmarkReportTraceEventWindow(b *testing.B) {
	for _, tc := range []struct {
		name        string
		profileType *samples.TypeMetadata
		keys        int
	}{
		{"CPURepeated", profileTypeSampling, 1},
		{"CPU256Keys", profileTypeSampling, 256},
		{"CPUUnique", profileTypeSampling, benchmarkWindowEvents},
		{"OffCPU256Keys", profileTypeOffCPU, 256},
		{"Derived256Keys", profileTypeDerived, 256},
	} {
		b.Run(tc.name, func(b *testing.B) {
			benchmarkReportTraceEventWindow(b, tc.profileType, tc.keys, false)
		})
	}
}

// BenchmarkReportTraceEventExportWindow includes pdata generation as well as
// event ingestion. It does not include sampling, symbolization or network I/O.
func BenchmarkReportTraceEventExportWindow(b *testing.B) {
	for _, tc := range []struct {
		name        string
		profileType *samples.TypeMetadata
	}{
		{"CPU256Keys", profileTypeSampling},
		{"OffCPU256Keys", profileTypeOffCPU},
	} {
		b.Run(tc.name, func(b *testing.B) {
			benchmarkReportTraceEventWindow(b, tc.profileType, 256, true)
		})
	}
}

func benchmarkReportTraceEventWindow(b *testing.B, profileType *samples.TypeMetadata,
	keys int, generate bool,
) {
	b.Helper()
	r, err := NewCollector(&Config{Name: "benchmark", Version: "test"}, nil)
	if err != nil {
		b.Fatal(err)
	}
	trace := singleNativeFrameTrace()
	_ = trace.Hash()
	start, end := time.Unix(1, 0), time.Unix(2, 0)
	metas := make([]samples.TraceEventMeta, benchmarkWindowEvents)
	for i := range metas {
		metas[i] = samples.TraceEventMeta{
			ProfileType:   profileType,
			PID:           1,
			TID:           libpf.PID(i%keys + 1),
			Comm:          libpf.NewCommFromString("benchmark"),
			Timestamp:     libpf.UnixTime64(start.UnixNano() + int64(i)),
			ContextValues: []uint64{4096, 0, 64},
		}
		if !profileType.ReportValues {
			metas[i].ContextValues = nil
		}
	}

	b.ReportAllocs()
	for b.Loop() {
		tree := r.traceEvents.WLock()
		*tree = make(samples.TraceEventsTree)
		r.traceEvents.WUnlock(&tree)
		for i := range metas {
			if err := r.ReportTraceEvent(trace, &metas[i]); err != nil {
				b.Fatal(err)
			}
		}
		if generate {
			tree := r.traceEvents.RLock()
			profiles, err := r.pdata.Generate(*tree, r.name, r.version, start, end)
			r.traceEvents.RUnlock(&tree)
			if err != nil {
				b.Fatal(err)
			}
			if got, want := profiles.SampleCount(), keys*len(profileType.SampleTypes); got != want {
				b.Fatalf("exported %d samples, want %d", got, want)
			}
		}
	}

	// These metrics count retained backing-array capacity, not total live heap.
	// The standard B/op and allocs/op metrics include all timed allocations.
	var timestampBytes, valueBytes int
	tree := r.traceEvents.RLock()
	for _, resource := range *tree {
		for _, events := range resource.Events {
			for _, event := range events {
				timestampBytes += 8 * cap(event.Timestamps)
				valueBytes += 8 * cap(event.Values)
			}
		}
	}
	r.traceEvents.RUnlock(&tree)
	b.ReportMetric(benchmarkWindowEvents, "events/window")
	b.ReportMetric(float64(timestampBytes+valueBytes)/benchmarkWindowEvents, "buffer-B/event")
	b.ReportMetric(float64(valueBytes)/benchmarkWindowEvents, "values-B/event")
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/(float64(b.N)*benchmarkWindowEvents), "ns/event")
}
