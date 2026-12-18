// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package reporter // import "go.opentelemetry.io/ebpf-profiler/reporter"

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"go.opentelemetry.io/ebpf-profiler/internal/log"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/xsync"
	"go.opentelemetry.io/ebpf-profiler/reporter/internal/pdata"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
)

// baseReporter encapsulates shared behavior between all the available reporters.
type baseReporter struct {
	cfg            *Config
	snapshotSource samples.SnapshotSource

	// name is the ScopeProfile's name.
	name string

	// version is the ScopeProfile's version.
	version string

	// runLoop handles the run loop
	runLoop *runLoop

	// pdata holds the generator for the data being exported.
	pdata *pdata.Pdata

	// traceEvents stores reported trace events (trace metadata with frames and counts)
	traceEvents xsync.RWMutex[samples.TraceEventsTree]

	// valueScratch validates transforms for event profiles that do not report
	// values, without retaining a value per event. Protected by traceEvents.
	valueScratch []int64

	// collectionStartTime tracks when the current collection window started.
	// Initialized when Start() is called. The duration of the first profile may be
	// slightly overestimated as it includes tracer setup time before samples arrive.
	collectionStartTime time.Time
}

var errUnknownProfileType = errors.New("unknown trace profile type")

func (b *baseReporter) Stop() {
	b.runLoop.Stop()
}

func (b *baseReporter) ReportTraceEvent(trace *libpf.Trace, meta *samples.TraceEventMeta) error {
	if meta.ProfileType == nil {
		return fmt.Errorf("skip reporting trace: %w", errUnknownProfileType)
	}

	var extraMeta any
	if b.cfg.ExtraSampleAttrProd != nil {
		extraMeta = b.cfg.ExtraSampleAttrProd.CollectExtraSampleMeta(trace, meta)
	}

	key := meta.ResourceKey()
	traceHash := trace.Hash()

	eventsTree := b.traceEvents.WLock()
	defer b.traceEvents.WUnlock(&eventsTree)

	if _, exists := (*eventsTree)[key]; !exists {
		(*eventsTree)[key] = samples.ResourceToProfiles{
			EnvVars: meta.EnvVars,
			Events:  make(map[*samples.TypeMetadata]samples.SampleToEvents),
		}
	}

	rtp := (*eventsTree)[key]
	// Compared by hash to skip the map write-back when nothing changed.
	if meta.ResourceAttrs.Equivalent() != rtp.ResourceAttrs.Equivalent() {
		rtp.ResourceAttrs = meta.ResourceAttrs
		(*eventsTree)[key] = rtp
	}
	if _, exists := rtp.Events[meta.ProfileType]; !exists {
		rtp.Events[meta.ProfileType] = make(samples.SampleToEvents)
	}

	sampleKey := samples.SampleKey{
		Hash:      traceHash,
		Comm:      meta.Comm,
		TID:       int64(meta.TID),
		CPU:       int64(meta.CPU),
		SpanID:    meta.SpanID,
		TraceID:   meta.TraceID,
		ExtraMeta: extraMeta,
	}
	if events, exists := rtp.Events[meta.ProfileType][sampleKey]; exists {
		values, err := b.appendReportedEventValues(events.Values, meta)
		if err != nil {
			return err
		}
		events.Timestamps = append(events.Timestamps, uint64(meta.Timestamp))
		events.Values = values
		return nil
	}

	values, err := b.appendReportedEventValues(nil, meta)
	if err != nil {
		return err
	}
	rtp.Events[meta.ProfileType][sampleKey] = &samples.TraceEvents{
		Frames:     trace.Frames,
		Timestamps: []uint64{uint64(meta.Timestamp)},
		Values:     values,
		Labels:     trace.CustomLabels,
	}
	return nil
}

// appendReportedEventValues keeps event values only when they will be exported.
// Even discarded values are transformed synchronously and checked for the
// expected width. The caller must hold the traceEvents write lock.
func (b *baseReporter) appendReportedEventValues(dst []int64, meta *samples.TraceEventMeta) ([]int64, error) {
	if meta.ProfileType.ReportValues {
		return appendEventValues(dst, meta)
	}

	values, err := appendEventValues(b.valueScratch[:0], meta)
	if err != nil {
		return nil, err
	}
	b.valueScratch = values
	return nil, nil
}

// appendEventValues applies the event type's transform and verifies its fixed
// output width before the values become index-aligned with a timestamp.
func appendEventValues(dst []int64, meta *samples.TraceEventMeta) ([]int64, error) {
	start := len(dst)
	values := meta.ProfileType.AppendValues(dst, meta)
	got := len(values) - start
	want := len(meta.ProfileType.SampleTypes)
	if got != want {
		return dst, fmt.Errorf("profile value transform appended %d values, expected %d", got, want)
	}
	return values, nil
}

// SetSnapshotSource configures the source of probe-produced snapshots.
func (b *baseReporter) SetSnapshotSource(source samples.SnapshotSource) {
	b.snapshotSource = source
}

// mergeSnapshots folds probe-produced snapshot samples into tree so they are
// transformed and exported by the same path as event-driven samples.
//
// Snapshot rows describe the state of a process at one instant rather than
// individual events, so they carry no thread, CPU or per-event timestamp. Their
// SampleKey holds the trace hash, the trace and span IDs and the sample
// attributes. Rows that differ in one of these do not merge. Rows with the same
// key add up because a sample without timestamps has one value per sample type.
func (b *baseReporter) mergeSnapshots(tree samples.TraceEventsTree) {
	if b.snapshotSource == nil {
		return
	}

	for _, sp := range b.snapshotSource.ProduceSnapshots() {
		if sp.ProfileType == nil {
			log.Warnf("Skipping snapshot profile with no profile type")
			continue
		}
		for _, row := range sp.Samples {
			events := b.snapshotEventsFor(tree, sp.ProfileType, row)
			sampleKey := samples.SampleKey{
				Hash:    row.TraceHash,
				TraceID: row.TraceID,
				SpanID:  row.SpanID,
			}
			// Equivalent() of an empty set is not zero. Rows without attributes
			// keep the zero key.
			if row.SampleAttrs.Len() > 0 {
				sampleKey.SampleAttrs = row.SampleAttrs.Equivalent()
			}
			values, err := snapshotValues(sp.ProfileType, row)
			if err != nil {
				log.Warnf("Skipping snapshot sample: %v", err)
				continue
			}
			if existing, ok := events[sampleKey]; ok {
				for i, v := range values {
					existing.Values[i] += v
				}
				continue
			}
			events[sampleKey] = &samples.TraceEvents{
				SampleAttrs: row.SampleAttrs,
				Frames:      row.Frames,
				Values:      values,
			}
		}
	}
}

// snapshotValues returns the values of row. Without ReportValues a row counts as
// one, as a timestamp does in an event profile.
func snapshotValues(profileType *samples.TypeMetadata,
	row samples.SnapshotSample,
) ([]int64, error) {
	if !profileType.ReportValues {
		return slices.Repeat([]int64{1}, len(profileType.SampleTypes)), nil
	}
	return appendEventValues(nil, &samples.TraceEventMeta{
		ProfileType:   profileType,
		ContextValues: row.ContextValues,
	})
}

// snapshotEventsFor returns the SampleToEvents map for row's resource and
// profile type, creating the entries if this is the first sample for them.
// Event-driven resource metadata collected earlier in the interval takes
// precedence; snapshot metadata initializes resources that have no events.
func (b *baseReporter) snapshotEventsFor(tree samples.TraceEventsTree,
	profileType *samples.TypeMetadata, row samples.SnapshotSample,
) samples.SampleToEvents {
	rtp, ok := tree[row.ResourceKey]
	if !ok {
		rtp = samples.ResourceToProfiles{
			EnvVars:       row.EnvVars,
			ResourceAttrs: row.ResourceAttrs,
		}
	}
	if rtp.Snapshots == nil {
		rtp.Snapshots = make(map[*samples.TypeMetadata]samples.SampleToEvents)
	}
	if _, ok := rtp.Snapshots[profileType]; !ok {
		rtp.Snapshots[profileType] = make(samples.SampleToEvents)
	}
	tree[row.ResourceKey] = rtp
	return rtp.Snapshots[profileType]
}
