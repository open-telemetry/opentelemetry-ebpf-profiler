// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package reporter

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/pdata/pprofile"
	"go.opentelemetry.io/otel/attribute"
	semconv "go.opentelemetry.io/otel/semconv/v1.37.0"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/xsync"
	"go.opentelemetry.io/ebpf-profiler/reporter/internal/pdata"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
)

var (
	profileTypeSampling = &samples.TypeMetadata{
		SampleTypes: []samples.SampleType{{
			Type: "samples",
			Unit: "count",
			Period: &samples.Period{
				Type:  "cpu",
				Unit:  "nanoseconds",
				Value: 1e9 / 100,
			},
		}},
		AppendValues: samples.AppendFirstContextValue,
	}
	profileTypeOffCPU = &samples.TypeMetadata{
		SampleTypes:  []samples.SampleType{{Type: "off_cpu", Unit: "nanoseconds"}},
		ReportValues: true,
		AppendValues: samples.AppendFirstContextValue,
	}
	profileTypeProbe = &samples.TypeMetadata{
		SampleTypes:  []samples.SampleType{{Type: "events", Unit: "count"}},
		AppendValues: samples.AppendFirstContextValue,
	}
	profileTypeDerived = &samples.TypeMetadata{
		SampleTypes: []samples.SampleType{
			{Type: "alloc_space", Unit: "bytes"},
			{Type: "alloc_objects", Unit: "count"},
		},
		ReportValues: true,
		AppendValues: func(dst []int64, meta *samples.TraceEventMeta) []int64 {
			value := int64(meta.ContextValues[0])
			size := int64(meta.ContextValues[2])
			objects := int64(1)
			if size > 0 {
				objects = max(value/size, 1)
			}
			return append(dst, value, objects)
		},
	}
)

// createTestBaseReporter creates a minimal baseReporter for testing purposes
func createTestBaseReporter(t *testing.T, cfg *Config) *baseReporter {
	t.Helper()

	if cfg == nil {
		cfg = &Config{
			Name:    "test-agent",
			Version: "v1.0.0",
		}
	}

	pdataInstance, err := pdata.New(cfg.ExtraSampleAttrProd)
	require.NoError(t, err)

	return &baseReporter{
		cfg:                 cfg,
		name:                cfg.Name,
		version:             cfg.Version,
		pdata:               pdataInstance,
		traceEvents:         xsync.NewRWMutex(make(samples.TraceEventsTree)),
		collectionStartTime: time.Now(),
	}
}

// TestBaseReporterGenerate tests the Generate method and validates the output
func TestBaseReporterGenerate(t *testing.T) {
	reporter := createTestBaseReporter(t, nil)

	trace1 := &libpf.Trace{
		Frames: func() libpf.Frames {
			frames := make(libpf.Frames, 0, 3)
			frames.Append(&libpf.Frame{
				Type:            libpf.KernelFrame,
				AddressOrLineno: 0x1000,
				FunctionName:    libpf.Intern("kernel_entry"),
			})
			frames.Append(&libpf.Frame{
				Type:            libpf.NativeFrame,
				AddressOrLineno: 0x2000,
				FunctionName:    libpf.Intern("native_handler"),
			})
			frames.Append(&libpf.Frame{
				Type:            libpf.NativeFrame,
				AddressOrLineno: 0x3000,
				FunctionName:    libpf.Intern("app_function"),
			})
			return frames
		}(),
	}

	trace2 := &libpf.Trace{
		Frames: func() libpf.Frames {
			frames := make(libpf.Frames, 0, 2)
			frames.Append(&libpf.Frame{
				Type:            libpf.NativeFrame,
				AddressOrLineno: 0x4000,
				FunctionName:    libpf.Intern("another_function"),
			})
			frames.Append(&libpf.Frame{
				Type:            libpf.NativeFrame,
				AddressOrLineno: 0x5000,
				FunctionName:    libpf.Intern("leaf_function"),
			})
			return frames
		}(),
	}

	now := time.Now()
	meta1 := &samples.TraceEventMeta{
		Timestamp:      libpf.UnixTime64(now.UnixNano()),
		Comm:           libpf.NewCommFromString("app1"),
		ExecutablePath: libpf.Intern("/usr/bin/app1"),
		ResourceAttrs:  attribute.NewSet(semconv.ServiceName("service1")),
		ContainerID:    libpf.Intern("container-1"),
		PID:            1000,
		TID:            1001,
		CPU:            0,
		ProfileType:    profileTypeSampling,
	}

	meta2 := &samples.TraceEventMeta{
		Timestamp:      libpf.UnixTime64(now.Add(time.Second).UnixNano()),
		Comm:           libpf.NewCommFromString("app2"),
		ExecutablePath: libpf.Intern("/usr/bin/app2"),
		ResourceAttrs:  attribute.NewSet(semconv.ServiceName("service2")),
		ContainerID:    libpf.Intern("container-2"),
		PID:            2000,
		TID:            2001,
		CPU:            1,
		ProfileType:    profileTypeOffCPU,
		ContextValues:  []uint64{5000000}, // 5ms
	}

	err := reporter.ReportTraceEvent(trace1, meta1)
	require.NoError(t, err)

	err = reporter.ReportTraceEvent(trace2, meta2)
	require.NoError(t, err)

	// Get the trace events tree for generation
	eventsTreePtr := reporter.traceEvents.RLock()
	eventsTree := *eventsTreePtr
	reporter.traceEvents.RUnlock(&eventsTreePtr)

	// Generate profiles
	collectionStart := reporter.collectionStartTime
	collectionEnd := time.Now()
	profiles, err := reporter.pdata.Generate(
		eventsTree,
		reporter.name,
		reporter.version,
		collectionStart,
		collectionEnd,
	)

	// Validate the generation succeeded
	require.NoError(t, err)
	require.NotNil(t, profiles)

	// Validate profile structure
	assert.Positive(t, profiles.SampleCount(),
		"Should have at least one sample")
	assert.Equal(t, 2, profiles.ResourceProfiles().Len(),
		"Should have exactly two resource profile")

	// Check that we have scope profiles
	resourceProfile := profiles.ResourceProfiles().At(0)
	assert.Equal(t, 1, resourceProfile.ScopeProfiles().Len(),
		"Should have exactly one scope profile")

	// Verify scope profile metadata
	scopeProfile := resourceProfile.ScopeProfiles().At(0)
	assert.Equal(t, reporter.name, scopeProfile.Scope().Name())
	assert.Equal(t, reporter.version, scopeProfile.Scope().Version())

	// Verify profiles exist
	assert.Positive(t, scopeProfile.Profiles().Len(),
		"Should have at least one profile")
}

// TestReportTraceEventDerivesValuesEagerly verifies that the reporter transforms
// each event's context values into a fixed-width group when the event is recorded.
func TestReportTraceEventDerivesValuesEagerly(t *testing.T) {
	reporter := createTestBaseReporter(t, nil)
	trace := singleNativeFrameTrace()

	// Same stack + meta so all three events aggregate into one TraceEvents.
	meta := func(ts, value int64, size uint64) *samples.TraceEventMeta {
		return &samples.TraceEventMeta{
			Timestamp:      libpf.UnixTime64(time.Unix(ts, 0).UnixNano()),
			Comm:           libpf.NewCommFromString("app"),
			ExecutablePath: libpf.Intern("/usr/bin/app"),
			PID:            1234,
			TID:            1235,
			ProfileType:    profileTypeDerived,
			ContextValues:  []uint64{uint64(value), 0, size},
		}
	}

	// Derive is value/size (min 1); a zero size falls back to 1.
	require.NoError(t, reporter.ReportTraceEvent(trace, meta(1010, 1000, 100)))
	require.NoError(t, reporter.ReportTraceEvent(trace, meta(1020, 64, 64)))
	require.NoError(t, reporter.ReportTraceEvent(trace, meta(1030, 500, 0)))

	treePtr := reporter.traceEvents.RLock()
	defer reporter.traceEvents.RUnlock(&treePtr)
	require.Len(t, *treePtr, 1)
	for _, rtp := range *treePtr {
		events := rtp.Events[profileTypeDerived]
		require.Len(t, events, 1)
		for _, traceEvents := range events {
			assert.Equal(t, []int64{1000, 10, 64, 1, 500, 1}, traceEvents.Values)
		}
	}
}

// A rejected event must leave the tree as it was. It must not add a resource,
// replace resource attributes or add an empty profile type.
func TestReportTraceEventRejectsWrongValueCount(t *testing.T) {
	width := 2
	profileType := &samples.TypeMetadata{
		SampleTypes: []samples.SampleType{
			{Type: "space", Unit: "bytes"},
			{Type: "objects", Unit: "count"},
		},
		ReportValues: true,
		AppendValues: func(dst []int64, _ *samples.TraceEventMeta) []int64 {
			for range width {
				dst = append(dst, 7)
			}
			return dst
		},
	}
	otherType := *profileType

	reporter := createTestBaseReporter(t, nil)
	trace := singleNativeFrameTrace()
	accepted := baseMetaWithResourceAttrs(serviceAttrs("svc"))
	accepted.ProfileType = profileType
	require.NoError(t, reporter.ReportTraceEvent(trace, accepted))

	width = 1
	newResource := *accepted
	newResource.PID++
	knownSample := *accepted
	knownSample.ResourceAttrs = serviceAttrs("other")
	newProfileType := knownSample
	newProfileType.ProfileType = &otherType
	for _, meta := range []*samples.TraceEventMeta{&newResource, &knownSample, &newProfileType} {
		err := reporter.ReportTraceEvent(trace, meta)
		require.ErrorContains(t, err, "appended 1 values, expected 2")
	}

	treePtr := reporter.traceEvents.RLock()
	defer reporter.traceEvents.RUnlock(&treePtr)
	assert.NotContains(t, *treePtr, newResource.ResourceKey())
	rtp := (*treePtr)[accepted.ResourceKey()]
	assert.Equal(t, accepted.ResourceAttrs.Equivalent(), rtp.ResourceAttrs.Equivalent())
	assert.Len(t, rtp.Events, 1)
	require.Len(t, rtp.Events[profileType], 1)
	for _, events := range rtp.Events[profileType] {
		assert.Len(t, events.Timestamps, 1)
		assert.Equal(t, []int64{7, 7}, events.Values)
	}
}

func TestReportTraceEventWithoutContextValues(t *testing.T) {
	reporter := createTestBaseReporter(t, nil)
	meta := &samples.TraceEventMeta{
		Timestamp:   libpf.UnixTime64(time.Now().UnixNano()),
		PID:         1000,
		TID:         1001,
		ProfileType: profileTypeSampling,
	}

	require.NoError(t, reporter.ReportTraceEvent(singleNativeFrameTrace(), meta))

	treePtr := reporter.traceEvents.RLock()
	defer reporter.traceEvents.RUnlock(&treePtr)
	for _, rtp := range *treePtr {
		for _, events := range rtp.Events {
			for _, traceEvents := range events {
				assert.Equal(t, []int64{0}, traceEvents.Values)
				assert.Len(t, traceEvents.Timestamps, 1)
			}
		}
	}
}

func serviceAttrs(name string) attribute.Set {
	return attribute.NewSet(semconv.ServiceName(name))
}

func singleNativeFrameTrace() *libpf.Trace {
	frames := make(libpf.Frames, 0, 1)
	frames.Append(&libpf.Frame{
		Type:            libpf.NativeFrame,
		AddressOrLineno: 0x100,
		FunctionName:    libpf.Intern("f"),
	})
	return &libpf.Trace{Frames: frames}
}

// baseMetaWithResourceAttrs builds meta for one synthetic PID, varying only the
// resource attributes so every event lands in the same bucket.
func baseMetaWithResourceAttrs(resourceAttrs attribute.Set) *samples.TraceEventMeta {
	return &samples.TraceEventMeta{
		Timestamp:      libpf.UnixTime64(time.Now().UnixNano()),
		Comm:           libpf.NewCommFromString("svc"),
		ExecutablePath: libpf.Intern("/usr/bin/svc"),
		ContainerID:    libpf.Intern("c1"),
		PID:            1234,
		TID:            1235,
		ProfileType:    profileTypeSampling,
		ResourceAttrs:  resourceAttrs,
	}
}

func serviceNameIn(t *testing.T, reporter *baseReporter) string {
	t.Helper()
	treePtr := reporter.traceEvents.RLock()
	defer reporter.traceEvents.RUnlock(&treePtr)
	require.Len(t, *treePtr, 1, "all samples for one PID belong to a single bucket")
	for _, rtp := range *treePtr {
		v, _ := rtp.ResourceAttrs.Value(semconv.ServiceNameKey)
		return v.AsString()
	}
	return ""
}

// The bucket's resource attributes track the most recent sample's, so a context
// detected or cleared mid-interval applies to the whole reporting period.
func TestReportTraceEventResourceAttrsTrackLatest(t *testing.T) {
	tests := map[string]struct {
		reported []attribute.Set
		want     string
	}{
		"late publish applies to earlier samples": {
			reported: []attribute.Set{{}, {}, serviceAttrs("svc")},
			want:     "svc",
		},
		"republish replaces previous": {
			reported: []attribute.Set{serviceAttrs("svc-v1"), serviceAttrs("svc-v2")},
			want:     "svc-v2",
		},
		// A mapping gone on teardown must drop attribution rather than leave
		// the last-seen resource attached.
		"cleared context clears attribution": {
			reported: []attribute.Set{serviceAttrs("svc"), {}},
			want:     "",
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			reporter := createTestBaseReporter(t, nil)
			trace := singleNativeFrameTrace()
			for _, attrs := range tt.reported {
				require.NoError(t, reporter.ReportTraceEvent(trace,
					baseMetaWithResourceAttrs(attrs)))
			}
			assert.Equal(t, tt.want, serviceNameIn(t, reporter))
		})
	}
}

// processNameAttrProducer is a test SampleAttrProducer that reads "process.name" from
// TraceEventMeta.ExtraMeta (populated by a ProcessMetaEnricher) and emits it as a
// sample attribute, exercising the full enricher → TraceEventMeta → attribute pipeline.
type processNameAttrProducer struct{}

func (p *processNameAttrProducer) CollectExtraSampleMeta(_ *libpf.Trace, meta *samples.TraceEventMeta) any {
	if meta.ExtraMeta == nil {
		return ""
	}
	return meta.ExtraMeta[libpf.Intern("process.name")]
}

func (p *processNameAttrProducer) ExtraSampleAttrs(attrMgr *samples.AttrTableManager, extraMeta any) []int32 {
	name, _ := extraMeta.(string)
	if name == "" {
		return nil
	}
	// Use a scratch sample to collect the attribute index from AttrTableManager.
	tmp := pprofile.NewSample()
	attrMgr.AppendOptionalString(tmp.AttributeIndices(), attribute.Key("process.name"), name)
	indices := make([]int32, tmp.AttributeIndices().Len())
	for i := range indices {
		indices[i] = tmp.AttributeIndices().At(i)
	}
	return indices
}

// TestProcessMetaEnricherPipeline verifies that values set by a ProcessMetaEnricher
// (stored in TraceEventMeta.ExtraMeta) flow through CollectExtraSampleMeta and
// ExtraSampleAttrs and end up as attributes in the generated profiles.
func TestProcessMetaEnricherPipeline(t *testing.T) {
	cfg := &Config{
		Name:                "test-agent",
		Version:             "v1.0.0",
		ExtraSampleAttrProd: &processNameAttrProducer{},
	}
	reporter := createTestBaseReporter(t, cfg)

	trace := singleNativeFrameTrace()

	now := time.Now()
	// Simulate what a ProcessMetaEnricher would have stored in ExtraMeta at
	// process discovery time, which then flows into TraceEventMeta.ExtraMeta.
	meta := &samples.TraceEventMeta{
		Timestamp:      libpf.UnixTime64(now.UnixNano()),
		Comm:           libpf.NewCommFromString("myapp"),
		ExecutablePath: libpf.Intern("/usr/bin/myapp"),
		ContainerID:    libpf.Intern("container-x"),
		PID:            3000,
		TID:            3001,
		CPU:            0,
		ExtraMeta:      map[libpf.String]string{libpf.Intern("process.name"): "myapp"},
		ProfileType:    profileTypeSampling,
	}

	err := reporter.ReportTraceEvent(trace, meta)
	require.NoError(t, err)

	eventsTreePtr := reporter.traceEvents.RLock()
	eventsTree := *eventsTreePtr
	reporter.traceEvents.RUnlock(&eventsTreePtr)

	profiles, err := reporter.pdata.Generate(
		eventsTree,
		reporter.name,
		reporter.version,
		reporter.collectionStartTime,
		time.Now(),
	)
	require.NoError(t, err)
	require.NotNil(t, profiles)

	// Verify "process.name" = "myapp" appears in the attribute table.
	dic := profiles.Dictionary()
	strTable := dic.StringTable()
	attrTable := dic.AttributeTable()

	found := false
	for i := 0; i < attrTable.Len(); i++ {
		attr := attrTable.At(i)
		keyIdx := int(attr.KeyStrindex())
		if keyIdx < strTable.Len() && strTable.At(keyIdx) == "process.name" {
			if attr.Value().Str() == "myapp" {
				found = true
				break
			}
		}
	}
	assert.True(t, found, "expected process.name=myapp in the attribute table")
}

func TestCustomLabelsArePartOfSampleIdentity(t *testing.T) {
	reporter := createTestBaseReporter(t, nil)
	frames := make(libpf.Frames, 0, 1)
	frames.Append(&libpf.Frame{
		Type:            libpf.GoFrame,
		AddressOrLineno: 42,
		FunctionName:    libpf.Intern("work"),
	})

	meta := &samples.TraceEventMeta{
		Timestamp:      libpf.UnixTime64(time.Now().UnixNano()),
		Comm:           libpf.NewCommFromString("app"),
		ExecutablePath: libpf.Intern("/usr/bin/app"),
		PID:            1000,
		TID:            1001,
		CPU:            0,
		ProfileType:    profileTypeSampling,
	}

	for _, value := range []string{"tenant-a", "tenant-b", "tenant-a"} {
		trace := &libpf.Trace{
			Frames: frames,
			CustomLabels: map[libpf.String]libpf.String{
				libpf.Intern("tenant"): libpf.Intern(value),
			},
		}
		require.NoError(t, reporter.ReportTraceEvent(trace, meta))
		meta.Timestamp++
	}

	eventsTreePtr := reporter.traceEvents.RLock()
	eventsTree := *eventsTreePtr
	reporter.traceEvents.RUnlock(&eventsTreePtr)
	profiles, err := reporter.pdata.Generate(eventsTree, reporter.name, reporter.version,
		reporter.collectionStartTime, time.Now())
	require.NoError(t, err)
	require.Equal(t, 2, profiles.SampleCount())

	dictionary := profiles.Dictionary()
	profileSamples := profiles.ResourceProfiles().At(0).ScopeProfiles().At(0).Profiles().At(0).Samples()
	labelValues := make(map[string]struct{}, profileSamples.Len())
	timestampsByLabel := make(map[string]int, profileSamples.Len())
	for i := 0; i < profileSamples.Len(); i++ {
		profileSample := profileSamples.At(i)
		attributeIndices := profileSample.AttributeIndices()
		for j := 0; j < attributeIndices.Len(); j++ {
			attr := dictionary.AttributeTable().At(int(attributeIndices.At(j)))
			if dictionary.StringTable().At(int(attr.KeyStrindex())) == "process.context.label.tenant" {
				value := attr.Value().Str()
				labelValues[value] = struct{}{}
				timestampsByLabel[value] = profileSample.TimestampsUnixNano().Len()
			}
		}
	}
	require.Equal(t, map[string]struct{}{
		"tenant-a": {},
		"tenant-b": {},
	}, labelValues)
	require.Equal(t, map[string]int{
		"tenant-a": 2,
		"tenant-b": 1,
	}, timestampsByLabel)
}

func TestInterpretedFramesArePartOfSampleIdentity(t *testing.T) {
	reporter := createTestBaseReporter(t, nil)
	meta := &samples.TraceEventMeta{
		Timestamp:      libpf.UnixTime64(time.Now().UnixNano()),
		Comm:           libpf.NewCommFromString("app"),
		ExecutablePath: libpf.Intern("/usr/bin/python3"),
		PID:            1000,
		TID:            1001,
		ProfileType:    profileTypeSampling,
	}

	for _, name := range []string{"main", "work", "main"} {
		trace := &libpf.Trace{}
		trace.Frames.Append(&libpf.Frame{
			Type:         libpf.PythonFrame,
			FunctionName: libpf.Intern(name),
			SourceFile:   libpf.Intern("app.py"),
		})
		require.NoError(t, reporter.ReportTraceEvent(trace, meta))
		meta.Timestamp++
	}

	eventsTreePtr := reporter.traceEvents.RLock()
	defer reporter.traceEvents.RUnlock(&eventsTreePtr)
	events := (*eventsTreePtr)[samples.ResourceKey{
		PID:            1000,
		ExecutablePath: meta.ExecutablePath,
	}].Events[profileTypeSampling]
	timestampsByName := make(map[string]int, len(events))
	for _, event := range events {
		require.Len(t, event.Frames, 1)
		timestampsByName[event.Frames[0].Value().FunctionName.String()] = len(event.Timestamps)
	}
	require.Equal(t, map[string]int{"main": 2, "work": 1}, timestampsByName)
}

type testSnapshotSource struct {
	profiles []samples.SnapshotProfile
}

func (p *testSnapshotSource) ProduceSnapshots() []samples.SnapshotProfile {
	return p.profiles
}

// TestMergeSnapshots makes sure that mergeSnapshots puts snapshot rows into the
// Snapshots of the tree with the correct keys, values and resource metadata.
func TestMergeSnapshots(t *testing.T) {
	resourceKey := samples.ResourceKey{
		PID:            42,
		ExecutablePath: libpf.Intern("/bin/app"),
		ContainerID:    libpf.Intern("container-1"),
	}
	hash := libpf.NewTraceHash(1, 2)
	frames := singleNativeFrameTrace().Frames
	traceID := libpf.TraceID{0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0x7, 0x8,
		0x9, 0xa, 0xb, 0xc, 0xd, 0xe, 0xf, 0x10}
	spanID := libpf.SpanID{0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18}
	gpu0 := attribute.NewSet(semconv.HwID("GPU-0"), semconv.HwTypeGpu)
	gpu1 := attribute.NewSet(semconv.HwID("GPU-1"), semconv.HwTypeGpu)
	snapshotEnvVars := map[libpf.String]libpf.String{
		libpf.Intern("SOURCE"): libpf.Intern("snapshot"),
	}
	eventEnvVars := map[libpf.String]libpf.String{
		libpf.Intern("SOURCE"): libpf.Intern("event"),
	}
	inuse := &samples.TypeMetadata{
		SampleTypes: []samples.SampleType{
			{Type: "inuse_space", Unit: "bytes"},
			{Type: "inuse_objects", Unit: "count"},
		},
		ReportValues:      true,
		OmitThreadContext: true,
		AppendValues: func(dst []int64, meta *samples.TraceEventMeta) []int64 {
			return append(dst, int64(meta.ContextValues[0]), int64(meta.ContextValues[1]))
		},
	}

	// row adds the test resource, stack and values to r.
	row := func(r samples.SnapshotSample, values ...uint64) samples.SnapshotSample {
		r.ResourceKey = resourceKey
		r.TraceHash = hash
		r.Frames = frames
		r.ContextValues = values
		return r
	}

	tests := map[string]struct {
		// tree is the tree before the merge. Nil is an empty tree.
		tree        samples.TraceEventsTree
		profileType *samples.TypeMetadata
		rows        []samples.SnapshotSample
		// want holds the values of each SampleKey after the merge.
		want              map[samples.SampleKey][]int64
		wantEnvVars       map[libpf.String]libpf.String
		wantResourceAttrs attribute.Set
	}{
		"new resource": {
			profileType: inuse,
			rows: []samples.SnapshotSample{
				row(samples.SnapshotSample{
					EnvVars:       snapshotEnvVars,
					ResourceAttrs: serviceAttrs("snapshot-service"),
				}, 4096, 7),
			},
			want:              map[samples.SampleKey][]int64{{Hash: hash}: {4096, 7}},
			wantEnvVars:       snapshotEnvVars,
			wantResourceAttrs: serviceAttrs("snapshot-service"),
		},
		// An event sample made the resource before the merge. The event
		// metadata is newer and stays.
		"event metadata stays": {
			tree: samples.TraceEventsTree{
				resourceKey: {
					EnvVars:       eventEnvVars,
					ResourceAttrs: serviceAttrs("event-service"),
					Events:        make(map[*samples.TypeMetadata]samples.SampleToEvents),
				},
			},
			profileType: profileTypeOffCPU,
			rows: []samples.SnapshotSample{
				row(samples.SnapshotSample{
					EnvVars:       snapshotEnvVars,
					ResourceAttrs: serviceAttrs("snapshot-service"),
				}, 1),
			},
			want:              map[samples.SampleKey][]int64{{Hash: hash}: {1}},
			wantEnvVars:       eventEnvVars,
			wantResourceAttrs: serviceAttrs("event-service"),
		},
		"same key adds up": {
			profileType: inuse,
			rows: []samples.SnapshotSample{
				row(samples.SnapshotSample{}, 4096, 7),
				row(samples.SnapshotSample{}, 1024, 3),
			},
			want: map[samples.SampleKey][]int64{{Hash: hash}: {5120, 10}},
		},
		"rows count without ReportValues": {
			profileType: profileTypeSampling,
			rows: []samples.SnapshotSample{
				row(samples.SnapshotSample{}, 7),
				row(samples.SnapshotSample{}, 9),
				row(samples.SnapshotSample{SampleAttrs: gpu0}, 3),
			},
			want: map[samples.SampleKey][]int64{
				{Hash: hash}: {2},
				{Hash: hash, SampleAttrs: gpu0.Equivalent()}: {1},
			},
		},
		"spans stay apart": {
			profileType: profileTypeOffCPU,
			rows: []samples.SnapshotSample{
				row(samples.SnapshotSample{TraceID: traceID, SpanID: spanID}, 10),
				row(samples.SnapshotSample{}, 20),
			},
			want: map[samples.SampleKey][]int64{
				{Hash: hash, TraceID: traceID, SpanID: spanID}: {10},
				{Hash: hash}: {20},
			},
		},
		"sample attributes stay apart": {
			profileType: profileTypeOffCPU,
			rows: []samples.SnapshotSample{
				row(samples.SnapshotSample{SampleAttrs: gpu0}, 10),
				row(samples.SnapshotSample{SampleAttrs: gpu1}, 20),
				row(samples.SnapshotSample{SampleAttrs: gpu0}, 5),
				row(samples.SnapshotSample{}, 1),
				row(samples.SnapshotSample{SampleAttrs: attribute.NewSet()}, 2),
			},
			want: map[samples.SampleKey][]int64{
				{Hash: hash, SampleAttrs: gpu0.Equivalent()}: {15},
				{Hash: hash, SampleAttrs: gpu1.Equivalent()}: {20},
				// An empty set and the zero set share the zero key.
				{Hash: hash}: {3},
			},
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			reporter := createTestBaseReporter(t, nil)
			reporter.SetSnapshotSource(&testSnapshotSource{
				profiles: []samples.SnapshotProfile{{
					ProfileType: tt.profileType,
					Samples:     tt.rows,
				}},
			})
			tree := tt.tree
			if tree == nil {
				tree = make(samples.TraceEventsTree)
			}
			reporter.mergeSnapshots(tree)

			rtp, ok := tree[resourceKey]
			require.True(t, ok, "no resource entry for the snapshot")
			assert.Equal(t, tt.wantEnvVars, rtp.EnvVars)
			assert.Equal(t, tt.wantResourceAttrs.Equivalent(), rtp.ResourceAttrs.Equivalent())
			assert.Empty(t, rtp.Events)

			events := rtp.Snapshots[tt.profileType]
			require.Len(t, events, len(tt.want))
			for key, values := range tt.want {
				ev := events[key]
				require.NotNil(t, ev, "no events for %+v", key)
				assert.Equal(t, values, ev.Values)
				assert.Empty(t, ev.Timestamps)
				if key.SampleAttrs.Valid() {
					assert.Equal(t, key.SampleAttrs, ev.SampleAttrs.Equivalent())
				} else {
					assert.Zero(t, ev.SampleAttrs.Len())
				}
			}
		})
	}
}
