package pdata

import (
	"maps"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/pprofile"
	"go.opentelemetry.io/collector/pdata/pprofile/pprofileotlp"
	v1profiles "go.opentelemetry.io/proto/slim/otlp/profiles/v1development"
	"google.golang.org/protobuf/proto"

	"github.com/open-telemetry/sig-profiling/profcheck"

	"go.opentelemetry.io/otel/attribute"
	semconv "go.opentelemetry.io/otel/semconv/v1.37.0"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/reporter/internal/orderedset"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
)

var (
	// Test collection window: 60 second duration
	testCollectionStart = time.Unix(1000, 0)
	testCollectionEnd   = time.Unix(1060, 0)
	// Expected profile metadata based on collection window
	testProfileTime     = pcommon.Timestamp(testCollectionStart.UnixNano())
	testProfileDuration = uint64(testCollectionEnd.Sub(testCollectionStart).Nanoseconds())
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
	}
	profileTypeOffCPU = &samples.TypeMetadata{
		SampleTypes:  []samples.SampleType{{Type: "off_cpu", Unit: "nanoseconds"}},
		ReportValues: true,
	}
	// profileTypeDerived exercises multiple profiles emitted from one flat,
	// fixed-width value group per event.
	profileTypeDerived = &samples.TypeMetadata{
		SampleTypes: []samples.SampleType{
			{Type: "primary_space", Unit: "bytes"},
			{Type: "derived_count", Unit: "count"},
		},
		ReportValues: true,
	}
	// profileTypeDerivedNoReport is profileTypeDerived with reporting disabled,
	// to verify neither emitted profile contains values.
	profileTypeDerivedNoReport = &samples.TypeMetadata{
		SampleTypes:  profileTypeDerived.SampleTypes,
		ReportValues: false,
	}
)

// testGenerate is a helper that calls Generate with the standard test collection window
func testGenerate(p *Pdata, tree samples.TraceEventsTree, name, version string) (pprofile.Profiles, error) {
	return p.Generate(tree, name, version, testCollectionStart, testCollectionEnd)
}

// checkConformance encodes profiles as OTLP and runs the profcheck conformance
// checks on the result. It returns the decoded message.
func checkConformance(t *testing.T, profiles pprofile.Profiles) *v1profiles.ProfilesData {
	t.Helper()
	// ConformanceChecker reads the proto message, not pdata.
	contents, err := pprofileotlp.NewExportRequestFromProfiles(profiles).MarshalProto()
	require.NoError(t, err)
	var data v1profiles.ProfilesData
	require.NoError(t, proto.Unmarshal(contents, &data))
	require.NoError(t, (profcheck.ConformanceChecker{
		CheckDictionaryDuplicates: true,
		CheckSampleTimestampShape: true,
		CheckDictionaryOrphans:    true,
	}).Check(&data))
	return &data
}

func TestGetDummyMappingIndex(t *testing.T) {
	fileID := libpf.NewFileID(12345678, 12345678)
	for _, tt := range []struct {
		name       string
		mappingSet orderedset.OrderedSet[libpf.FileID]
		stringSet  orderedset.OrderedSet[string]
		fileID     libpf.FileID

		wantIndex        int32
		wantMappingSet   orderedset.OrderedSet[libpf.FileID]
		wantMappingTable []int32
		wantStringSet    orderedset.OrderedSet[string]
	}{
		{
			name: "with an index already in the file id mapping",
			mappingSet: orderedset.OrderedSet[libpf.FileID]{
				fileID: 42,
			},
			fileID:    fileID,
			wantIndex: 42,
			wantMappingSet: orderedset.OrderedSet[libpf.FileID]{
				fileID: 42,
			},
		},
		{
			name:       "with an index not yet in the file id mapping",
			mappingSet: orderedset.OrderedSet[libpf.FileID]{},
			stringSet:  orderedset.OrderedSet[string]{},
			fileID:     fileID,

			wantIndex: 0,
			wantMappingSet: orderedset.OrderedSet[libpf.FileID]{
				fileID: 0,
			},
			wantMappingTable: []int32{0},
			wantStringSet:    orderedset.OrderedSet[string]{"": 0, "process.executable.build_id.htlhash": 1},
		},
		{
			name: "with an index not yet in the file id mapping and a filename in the string table",

			mappingSet: orderedset.OrderedSet[libpf.FileID]{},
			stringSet:  orderedset.OrderedSet[string]{"": 42},
			fileID:     fileID,

			wantIndex: 0,
			wantMappingSet: orderedset.OrderedSet[libpf.FileID]{
				fileID: 0,
			},
			wantMappingTable: []int32{42},
			wantStringSet:    orderedset.OrderedSet[string]{"": 42, "process.executable.build_id.htlhash": 1},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			mappingSet := tt.mappingSet
			stringSet := tt.stringSet
			dic := pprofile.NewProfilesDictionary()
			mgr := samples.NewAttrTableManager(stringSet, dic.AttributeTable())

			idx, exists := mappingSet.AddWithCheck(tt.fileID)
			if !exists {
				mapping := dic.MappingTable().AppendEmpty()
				mapping.SetFilenameStrindex(stringSet.Add(""))
				mgr.AppendOptionalString(mapping.AttributeIndices(),
					semconv.ProcessExecutableBuildIDHtlhashKey,
					tt.fileID.StringNoQuotes())
			}

			assert.Equal(t, tt.wantIndex, idx)
			assert.Equal(t, tt.wantMappingSet, mappingSet)
			assert.Equal(t, tt.wantStringSet, stringSet)

			require.Equal(t, len(tt.wantMappingTable), dic.MappingTable().Len())
			for i, v := range tt.wantMappingTable {
				mapp := dic.MappingTable().At(i)
				assert.Equal(t, v, mapp.FilenameStrindex())
			}
		})
	}
}

func newTestFrames(extraFrame bool) libpf.Frames {
	mapping := libpf.NewFrameMapping(libpf.FrameMappingData{
		File: libpf.NewFrameMappingFile(libpf.FrameMappingFileData{
			FileID: libpf.NewFileID(2, 3),
		}),
	})
	frames := make(libpf.Frames, 0, 5)
	frames.Append(&libpf.Frame{
		Type:            libpf.KernelFrame,
		AddressOrLineno: 0xef,
		FunctionName:    libpf.Intern("func1"),
		Mapping:         mapping,
	})
	frames.Append(&libpf.Frame{
		Type:            libpf.KernelFrame,
		AddressOrLineno: 0x1ef,
		FunctionName:    libpf.Intern("func2"),
		Mapping:         mapping,
	})
	frames.Append(&libpf.Frame{
		Type:            libpf.KernelFrame,
		AddressOrLineno: 0x2ef,
		FunctionName:    libpf.Intern("func3"),
		Mapping:         mapping,
	})
	frames.Append(&libpf.Frame{
		Type:            libpf.KernelFrame,
		AddressOrLineno: 0x3ef,
		FunctionName:    libpf.Intern("func4"),
		Mapping:         mapping,
	})
	frames.Append(&libpf.Frame{
		Type:            libpf.KernelFrame,
		AddressOrLineno: 0x4ef,
		FunctionName:    libpf.Intern("func5"),
		Mapping:         mapping,
	})

	if extraFrame {
		frames.Append(&libpf.Frame{
			Type:            libpf.KernelFrame,
			AddressOrLineno: 0x5ef,
			FunctionName:    libpf.Intern("func6"),
			Mapping:         mapping,
		})
	}
	return frames
}

func TestFunctionTableOrder(t *testing.T) {
	for _, tt := range []struct {
		name   string
		events map[*samples.TypeMetadata]samples.SampleToEvents

		wantFunctionTable        []string
		expectedResourceProfiles int
	}{
		{
			name:                     "no events",
			events:                   map[*samples.TypeMetadata]samples.SampleToEvents{},
			wantFunctionTable:        []string{""},
			expectedResourceProfiles: 0,
		}, {
			name:                     "single executable",
			expectedResourceProfiles: 1,
			events: map[*samples.TypeMetadata]samples.SampleToEvents{
				profileTypeSampling: {
					{}: {
						Frames:     newTestFrames(false),
						Timestamps: []uint64{1, 2, 3, 4, 5},
					},
					samples.SampleKey{Hash: libpf.NewTraceHash(0, 1)}: {
						Frames:     newTestFrames(true),
						Timestamps: []uint64{6, 7, 8, 9, 10, 11},
					},
				},
			},
			wantFunctionTable: []string{
				"", "func1", "func2", "func3", "func4", "func5", "func6",
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d, err := New(nil)
			require.NoError(t, err)
			tree := make(samples.TraceEventsTree)
			if len(tt.events) > 0 {
				tree[samples.ResourceKey{PID: 1}] = samples.ResourceToProfiles{Events: tt.events}
			}
			res, _ := testGenerate(d, tree, tt.name, "version")
			require.Equal(t, tt.expectedResourceProfiles, res.ResourceProfiles().Len())
			if tt.expectedResourceProfiles == 0 {
				// Do not check elements of ResourceProfile if there is no expected
				// ResourceProfile.
				return
			}
			require.Equal(t, 1, res.ResourceProfiles().At(0).ScopeProfiles().Len())
			expectedProfiles := len(tt.events)
			require.Equal(t, expectedProfiles, res.ResourceProfiles().
				At(0).ScopeProfiles().
				At(0).Profiles().Len())
			if expectedProfiles == 0 {
				return
			}
			dic := res.Dictionary()
			require.Equal(t, len(tt.wantFunctionTable), dic.FunctionTable().Len())
			for i := 0; i < dic.FunctionTable().Len(); i++ {
				funcName := dic.StringTable().At(int(dic.FunctionTable().At(i).NameStrindex()))
				assert.Equal(t, tt.wantFunctionTable[i], funcName)
			}
		})
	}
}

func TestProfileDuration(t *testing.T) {
	mapping := libpf.NewFrameMapping(libpf.FrameMappingData{
		File: libpf.NewFrameMappingFile(libpf.FrameMappingFileData{
			FileID: libpf.NewFileID(1, 2),
		}),
	})

	for _, tt := range []struct {
		name             string
		tree             samples.TraceEventsTree
		expectedTime     pcommon.Timestamp
		expectedDuration uint64
	}{
		{
			name: "samples within collection window",
			tree: samples.TraceEventsTree{
				samples.ResourceKey{PID: 1}: samples.ResourceToProfiles{Events: map[*samples.TypeMetadata]samples.SampleToEvents{
					profileTypeSampling: {
						{}: {
							// Timestamps within the collection window (1000-1060)
							Timestamps: []uint64{
								uint64(time.Unix(1010, 0).UnixNano()),
								uint64(time.Unix(1020, 0).UnixNano()),
								uint64(time.Unix(1030, 0).UnixNano()),
							},
						},
					},
				}},
				samples.ResourceKey{PID: 2}: samples.ResourceToProfiles{Events: map[*samples.TypeMetadata]samples.SampleToEvents{
					profileTypeSampling: {
						{}: {
							Timestamps: []uint64{uint64(time.Unix(1040, 0).UnixNano())},
						},
					},
				}},
			},
			expectedTime:     testProfileTime,
			expectedDuration: testProfileDuration,
		},
		{
			name: "adjusted start time for buffered samples",
			tree: samples.TraceEventsTree{
				samples.ResourceKey{PID: 1}: samples.ResourceToProfiles{Events: map[*samples.TypeMetadata]samples.SampleToEvents{
					profileTypeSampling: {
						{}: {
							Frames: newTestFrames(false),
							// Sample before collection start (990 vs 1000)
							Timestamps: []uint64{uint64(time.Unix(990, 0).UnixNano())},
						},
					},
				}},
			},
			expectedTime:     pcommon.Timestamp(time.Unix(990, 0).UnixNano()),
			expectedDuration: uint64(testCollectionEnd.Sub(time.Unix(990, 0)).Nanoseconds()),
		},
		{
			name: "adjusted across multiple containers",
			tree: samples.TraceEventsTree{
				samples.ResourceKey{PID: 1, ContainerID: libpf.Intern("container1")}: samples.ResourceToProfiles{Events: map[*samples.TypeMetadata]samples.SampleToEvents{
					profileTypeSampling: {
						{}: {
							Frames: singleFrameTrace(libpf.GoFrame, mapping, 0x10, "func1", libpf.NullString, 1),
							// Oldest sample at 985
							Timestamps: []uint64{uint64(time.Unix(985, 0).UnixNano())},
						},
					},
				}},
				samples.ResourceKey{PID: 2, ContainerID: libpf.Intern("container2")}: samples.ResourceToProfiles{Events: map[*samples.TypeMetadata]samples.SampleToEvents{
					profileTypeSampling: {
						{}: {
							Frames: singleFrameTrace(libpf.GoFrame, mapping, 0x20, "func2", libpf.NullString, 2),
							// Newer old sample at 995
							Timestamps: []uint64{uint64(time.Unix(995, 0).UnixNano())},
						},
					},
				}},
			},
			expectedTime:     pcommon.Timestamp(time.Unix(985, 0).UnixNano()),
			expectedDuration: uint64(testCollectionEnd.Sub(time.Unix(985, 0)).Nanoseconds()),
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d, err := New(nil)
			require.NoError(t, err)

			res, err := testGenerate(d, tt.tree, tt.name, "version")
			require.NoError(t, err)

			for i := 0; i < res.ResourceProfiles().Len(); i++ {
				rp := res.ResourceProfiles().At(i)
				for j := 0; j < rp.ScopeProfiles().Len(); j++ {
					sp := rp.ScopeProfiles().At(j)
					for k := 0; k < sp.Profiles().Len(); k++ {
						profile := sp.Profiles().At(k)
						assert.Equal(t, tt.expectedTime, profile.Time())
						assert.Equal(t, tt.expectedDuration, profile.DurationNano())
					}
				}
			}
		})
	}
}

func TestGenerate_EmptyTree(t *testing.T) {
	d, err := New(nil)
	require.NoError(t, err)

	tree := make(samples.TraceEventsTree)
	profiles, err := testGenerate(d, tree, "agent", "v1")
	require.NoError(t, err)
	assert.Equal(t, 0, profiles.ResourceProfiles().Len())
}

func singleFrameTrace(ty libpf.FrameType, mapping libpf.FrameMapping,
	lineno libpf.AddressOrLineno, funcName string, sourceFile libpf.String,
	sourceLine libpf.SourceLineno,
) libpf.Frames {
	frames := make(libpf.Frames, 0, 1)
	frames.Append(&libpf.Frame{
		Type:            ty,
		AddressOrLineno: lineno,
		FunctionName:    libpf.Intern(funcName),
		SourceFile:      sourceFile,
		SourceLine:      sourceLine,
		Mapping:         mapping,
	})
	return frames
}

func TestGenerate_SingleContainerSingleOrigin(t *testing.T) {
	d, err := New(nil)
	require.NoError(t, err)

	funcName := "main"
	filePath := libpf.Intern("/bin/test")
	mapping := libpf.NewFrameMapping(libpf.FrameMappingData{
		File: libpf.NewFrameMappingFile(libpf.FrameMappingFileData{
			FileID:   libpf.NewFileID(1, 2),
			FileName: filePath,
		}),
	})

	resourceKey := samples.ResourceKey{
		ExecutablePath: filePath,
		PID:            123,
		ContainerID:    libpf.Intern("container1"),
	}
	events := map[*samples.TypeMetadata]samples.SampleToEvents{
		profileTypeSampling: {
			{}: &samples.TraceEvents{
				Frames: singleFrameTrace(libpf.GoFrame, mapping,
					0x10, funcName, filePath, 42),
				Timestamps: []uint64{uint64(time.Unix(1010, 0).UnixNano())},
			},
		},
	}
	tree := samples.TraceEventsTree{
		resourceKey: samples.ResourceToProfiles{
			EnvVars: map[libpf.String]libpf.String{
				libpf.Intern("FOO"): libpf.Intern("BAR"),
			},
			Events: events,
		},
	}

	profiles, err := testGenerate(d, tree, "agent", "v1")
	require.NoError(t, err)
	require.Equal(t, 1, profiles.ResourceProfiles().Len())
	rp := profiles.ResourceProfiles().At(0)
	val, _ := rp.Resource().Attributes().Get(string(semconv.ContainerIDKey))
	assert.Equal(t, "container1", val.Str())
	assert.Equal(t, semconv.SchemaURL, rp.SchemaUrl())
	require.Equal(t, 1, rp.ScopeProfiles().Len())
	sp := rp.ScopeProfiles().At(0)
	assert.Equal(t, "agent", sp.Scope().Name())
	assert.Equal(t, "v1", sp.Scope().Version())
	assert.Equal(t, semconv.SchemaURL, sp.SchemaUrl())
	require.Equal(t, 1, sp.Profiles().Len())
	prof := sp.Profiles().At(0)
	assert.Equal(t, testProfileTime, prof.Time())
	assert.Equal(t, testProfileDuration, prof.DurationNano())

	t.Run("Check environment variable attribute", func(t *testing.T) {
		rp := profiles.ResourceProfiles().At(0)
		val, exists := rp.Resource().Attributes().Get("process.environment_variable.FOO")
		assert.True(t, exists,
			"Attribute 'process.environment_variable.FOO' should be in the resource attributes")
		assert.Equal(t, "BAR", val.Str(),
			"Environment variable value 'BAR' should be in the resource attributes")
	})
}

func TestGenerate_MultipleOriginsAndContainers(t *testing.T) {
	d, err := New(nil)
	require.NoError(t, err)

	mapping := libpf.NewFrameMapping(libpf.FrameMappingData{
		File: libpf.NewFrameMappingFile(libpf.FrameMappingFileData{
			FileID:   libpf.NewFileID(5, 6),
			FileName: libpf.Intern("/bin/foo"),
		}),
	})
	exec := libpf.Intern("/bin/foo")
	frames := singleFrameTrace(libpf.PythonFrame, mapping, 0x20, "f", exec, 1)

	resourceKey1 := samples.ResourceKey{
		ExecutablePath: exec,
		ContainerID:    libpf.Intern("c1"),
	}
	events1 := map[*samples.TypeMetadata]samples.SampleToEvents{
		profileTypeSampling: {
			{}: &samples.TraceEvents{
				Frames: frames,
				Timestamps: []uint64{
					uint64(time.Unix(1010, 0).UnixNano()),
					uint64(time.Unix(1020, 0).UnixNano()),
				},
			},
		},
		profileTypeOffCPU: {
			{}: &samples.TraceEvents{
				Frames: frames,
				Timestamps: []uint64{
					uint64(time.Unix(1030, 0).UnixNano()),
					uint64(time.Unix(1040, 0).UnixNano()),
				},
				Values: []int64{10, 20},
			},
		},
	}
	resourceKey2 := samples.ResourceKey{
		ExecutablePath: exec,
		ContainerID:    libpf.Intern("c2"),
	}
	events2 := map[*samples.TypeMetadata]samples.SampleToEvents{
		profileTypeSampling: {
			{}: &samples.TraceEvents{
				Frames:     frames,
				Timestamps: []uint64{uint64(time.Unix(1050, 0).UnixNano())},
			},
		},
	}
	tree := samples.TraceEventsTree{
		resourceKey1: samples.ResourceToProfiles{Events: events1},
		resourceKey2: samples.ResourceToProfiles{Events: events2},
	}

	profiles, err := testGenerate(d, tree, "agent", "v2")
	require.NoError(t, err)
	require.Equal(t, 2, profiles.ResourceProfiles().Len())

	// Since map iteration order is not guaranteed, we need to check containers by their ID
	containerProfileCounts := make(map[string]int)
	for i := 0; i < profiles.ResourceProfiles().Len(); i++ {
		rp := profiles.ResourceProfiles().At(i)
		val, exists := rp.Resource().Attributes().Get(string(semconv.ContainerIDKey))
		require.True(t, exists)
		containerID := val.Str()
		sp := rp.ScopeProfiles().At(0)
		profileCount := sp.Profiles().Len()
		containerProfileCounts[containerID] = profileCount

		// All profiles should have the same duration and start time based on collection window
		for j := range profileCount {
			prof := sp.Profiles().At(j)
			assert.Equal(t, testProfileTime, prof.Time(),
				"profile %d in container %s", j, containerID)
			assert.Equal(t, testProfileDuration, prof.DurationNano(),
				"profile %d in container %s", j, containerID)
		}
	}

	// c1 has both origins, so 2 profiles
	assert.Equal(t, 2, containerProfileCounts["c1"])
	// c2 has only sampling, so 1 profile
	assert.Equal(t, 1, containerProfileCounts["c2"])
}

func TestGenerate_StringAndFunctionTablePopulation(t *testing.T) {
	d, err := New(nil)
	require.NoError(t, err)

	funcName := "myfunc"
	filePath := libpf.Intern("/bin/bar")
	mapping := libpf.NewFrameMapping(libpf.FrameMappingData{
		File: libpf.NewFrameMappingFile(libpf.FrameMappingFileData{
			FileID:   libpf.NewFileID(7, 8),
			FileName: filePath,
		}),
	})

	resourceKey := samples.ResourceKey{
		ExecutablePath: filePath,
		ContainerID:    libpf.Intern("c"),
	}
	events := map[*samples.TypeMetadata]samples.SampleToEvents{
		profileTypeSampling: {
			{}: &samples.TraceEvents{
				Frames: singleFrameTrace(libpf.PythonFrame, mapping, 0x30,
					funcName, filePath, 123),
				Timestamps: []uint64{42},
			},
		},
	}
	tree := samples.TraceEventsTree{
		resourceKey: samples.ResourceToProfiles{Events: events},
	}

	profiles, err := testGenerate(d, tree, "agent", "v3")
	require.NoError(t, err)
	dic := profiles.Dictionary()
	// The string table should contain "" as first element, then function name and file path
	strs := dic.StringTable().At(0)
	assert.Contains(t, strs, "")
	// Convert StringSlice to a Go slice for assertion
	var stringTableSlice []string
	for i := 0; i < dic.StringTable().Len(); i++ {
		stringTableSlice = append(stringTableSlice, dic.StringTable().At(i))
	}
	assert.Contains(t, stringTableSlice, funcName)
	assert.Contains(t, stringTableSlice, filePath.String())
	// The function table should have the function name and file path indices set
	require.Equal(t, 2, dic.FunctionTable().Len())
	fn := dic.FunctionTable().At(1)
	assert.Equal(t, funcName, dic.StringTable().At(int(fn.NameStrindex())))
	assert.Equal(t, filePath.String(), dic.StringTable().At(int(fn.FilenameStrindex())))
}

func singleFrameNative(mappingFile libpf.FrameMappingFile, lineno libpf.AddressOrLineno,
	mappingStart, mappingEnd libpf.Address, mappingFileOffset uint64,
) libpf.Frames {
	frames := make(libpf.Frames, 0, 1)
	frames.Append(&libpf.Frame{
		Type:            libpf.NativeFrame,
		AddressOrLineno: lineno,
		Mapping: libpf.NewFrameMapping(libpf.FrameMappingData{
			Start:      mappingStart,
			End:        mappingEnd,
			FileOffset: mappingFileOffset,
			File:       mappingFile,
		}),
	})
	return frames
}

func TestGenerate_NativeFrame(t *testing.T) {
	d, err := New(nil)
	require.NoError(t, err)

	filePath := libpf.Intern("/usr/lib/libexample.so")
	mappingFile := libpf.NewFrameMappingFile(libpf.FrameMappingFileData{
		FileID:   libpf.NewFileID(9, 10),
		FileName: filePath,
	})

	resourceKey := samples.ResourceKey{
		ExecutablePath: filePath,
		PID:            789,
		ContainerID:    libpf.Intern("native_container"),
	}
	events := map[*samples.TypeMetadata]samples.SampleToEvents{
		profileTypeSampling: {
			{
				Hash:   libpf.NewTraceHash(0, 1),
				Comm:   libpf.NewCommFromString("abc"),
				TID:    42,
				CPU:    73,
				SpanID: libpf.SpanID{0x0, 0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0x7},
				TraceID: libpf.TraceID{0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
					0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27},
			}: &samples.TraceEvents{
				Frames: singleFrameNative(mappingFile, 0x1000, 0x1000, 0x2000, 0x100),
				Timestamps: []uint64{
					uint64(time.Unix(1010, 0).UnixNano()),
					uint64(time.Unix(1020, 0).UnixNano()),
					uint64(time.Unix(1030, 0).UnixNano()),
				},
			},
		},
	}
	tree := samples.TraceEventsTree{
		resourceKey: samples.ResourceToProfiles{Events: events},
	}

	profiles, err := testGenerate(d, tree, "agent", "v1")
	require.NoError(t, err)
	require.Equal(t, 1, profiles.ResourceProfiles().Len())

	// Check resource profile attributes
	rp := profiles.ResourceProfiles().At(0)
	val, exists := rp.Resource().Attributes().Get(string(semconv.ContainerIDKey))
	require.True(t, exists)
	assert.Equal(t, "native_container", val.Str())

	// Check scope profile
	require.Equal(t, 1, rp.ScopeProfiles().Len())
	sp := rp.ScopeProfiles().At(0)
	assert.Equal(t, "agent", sp.Scope().Name())
	assert.Equal(t, "v1", sp.Scope().Version())

	// Check profile
	require.Equal(t, 1, sp.Profiles().Len())
	prof := sp.Profiles().At(0)
	assert.Equal(t, testProfileTime, prof.Time())
	assert.Equal(t, testProfileDuration, prof.DurationNano())

	// Verify profile contains one sample
	assert.Equal(t, 1, prof.Samples().Len())
	sample := prof.Samples().At(0)
	assert.Empty(t, sample.Values().AsRaw())
	assert.Len(t, sample.TimestampsUnixNano().AsRaw(), 3)

	// Check that the mapping table contains our native frame mapping
	// (plus the dummy mapping at index 0)
	dic := profiles.Dictionary()
	assert.GreaterOrEqual(t, dic.MappingTable().Len(), 2,
		"Mapping table should have dummy mapping + native frame mapping")

	// Find the mapping for our native frame (not the dummy one at index 0)
	var nativeMapping pprofile.Mapping
	found := false
	for i := 1; i < dic.MappingTable().Len(); i++ { // Skip dummy mapping at index 0
		mapping := dic.MappingTable().At(i)
		if mapping.MemoryStart() == uint64(0x1000) {
			nativeMapping = mapping
			found = true
			break
		}
	}
	require.True(t, found, "Should find mapping for native frame")

	// Verify mapping details
	assert.Equal(t, uint64(0x1000), nativeMapping.MemoryStart())
	assert.Equal(t, uint64(0x2000), nativeMapping.MemoryLimit())
	assert.Equal(t, uint64(0x100), nativeMapping.FileOffset())

	// Verify the filename is correctly set in the mapping
	filenameStrIndex := nativeMapping.FilenameStrindex()
	filename := dic.StringTable().At(int(filenameStrIndex))
	assert.Equal(t, filePath.String(), filename)

	// For native frames, function information is not populated in the function table
	// since it's resolved by the backend. The function table should be empty.
	assert.Equal(t, 1, dic.FunctionTable().Len(),
		"Function table should be empty for native frames")

	// Verify SpanID and TraceID are set via Link
	linkIndex := sample.LinkIndex()
	assert.Positive(t, linkIndex, "Sample should have a link set (index > 0, since 0 is dummy)")
	link := dic.LinkTable().At(int(linkIndex))
	expectedSpanID := pcommon.SpanID{0x0, 0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0x7}
	expectedTraceID := pcommon.TraceID{0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
		0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27}
	assert.Equal(t, expectedSpanID, link.SpanID())
	assert.Equal(t, expectedTraceID, link.TraceID())

	// Verify Comm, TID, and CPU are set in sample attributes
	attributeIndices := sample.AttributeIndices().AsRaw()
	assert.NotEmpty(t, attributeIndices, "Sample should have attributes")

	attributeTable := dic.AttributeTable()
	stringTable := dic.StringTable()

	foundComm := false
	foundTID := false
	foundCPU := false

	for _, attrIdx := range attributeIndices {
		attr := attributeTable.At(int(attrIdx))
		keyStrIdx := attr.KeyStrindex()
		key := stringTable.At(int(keyStrIdx))

		switch key {
		case string(semconv.ThreadNameKey):
			assert.Equal(t, "abc", attr.Value().Str())
			foundComm = true
		case string(semconv.ThreadIDKey):
			assert.Equal(t, int64(42), attr.Value().Int())
			foundTID = true
		case string(semconv.CPULogicalNumberKey):
			assert.Equal(t, int64(73), attr.Value().Int())
			foundCPU = true
		}
	}

	assert.True(t, foundComm, "Sample should have Comm attribute set")
	assert.True(t, foundTID, "Sample should have TID attribute set")
	assert.True(t, foundCPU, "Sample should have CPU attribute set")
}

func TestGenerate_ErrorFrames(t *testing.T) {
	cases := []struct {
		frameType libpf.FrameType
		address   libpf.AddressOrLineno
		errorType string
	}{
		{libpf.DotnetFrame, 6002, ""},
		{libpf.DotnetFrame.Error(), 6002, "6002"},
		{libpf.UnknownFrame.Error(), 6001, "6001"},
	}

	var frames libpf.Frames
	for _, tc := range cases {
		frames.Append(&libpf.Frame{Type: tc.frameType, AddressOrLineno: tc.address})
	}
	tree := samples.TraceEventsTree{
		samples.ResourceKey{}: {
			Events: map[*samples.TypeMetadata]samples.SampleToEvents{
				profileTypeSampling: {
					{}: {Frames: frames, Timestamps: []uint64{uint64(testCollectionStart.UnixNano())}},
				},
			},
		},
	}
	d, err := New(nil)
	require.NoError(t, err)
	profiles, err := testGenerate(d, tree, "agent", "v1")
	require.NoError(t, err)

	dic := profiles.Dictionary()
	sample := profiles.ResourceProfiles().At(0).ScopeProfiles().At(0).Profiles().At(0).Samples().At(0)
	locations := dic.StackTable().At(int(sample.StackIndex())).LocationIndices().AsRaw()
	require.Len(t, locations, len(cases))
	for i, tc := range cases {
		loc := dic.LocationTable().At(int(locations[i]))
		attrs := make(map[string]string)
		for _, index := range loc.AttributeIndices().AsRaw() {
			attr := dic.AttributeTable().At(int(index))
			attrs[dic.StringTable().At(int(attr.KeyStrindex()))] = attr.Value().Str()
		}
		if tc.errorType == "" {
			assert.NotContains(t, attrs, string(semconv.ErrorTypeKey), "frame %d", i)
			assert.Equal(t, uint64(tc.address), loc.Address(), "frame %d", i)
		} else {
			assert.Equal(t, tc.errorType, attrs[string(semconv.ErrorTypeKey)], "frame %d", i)
			assert.EqualValues(t, 0, loc.Address(), "frame %d", i)
		}
	}
}

func TestStackTableOrder(t *testing.T) {
	for _, tt := range []struct {
		name   string
		events map[*samples.TypeMetadata]samples.SampleToEvents

		wantStackTable           [][]int32
		expectedLocationTableLen int
	}{
		{
			name: "single stack",
			events: map[*samples.TypeMetadata]samples.SampleToEvents{
				profileTypeSampling: {
					{}: {
						Frames:     newTestFrames(false),
						Timestamps: []uint64{1, 2, 3, 4, 5},
					},
				},
			},
			wantStackTable: [][]int32{
				nil, {1, 2, 3, 4, 5},
			},
			expectedLocationTableLen: 6,
		},
		{
			name: "multiple stacks",
			events: map[*samples.TypeMetadata]samples.SampleToEvents{
				profileTypeSampling: {
					{}: {
						Frames:     newTestFrames(false),
						Timestamps: []uint64{1, 2, 3, 4, 5},
					},
				},
				profileTypeOffCPU: {
					samples.SampleKey{Hash: libpf.NewTraceHash(0, 1)}: {
						Frames:     newTestFrames(true),
						Timestamps: []uint64{7, 8, 9, 10, 11, 12},
					},
					samples.SampleKey{Hash: libpf.NewTraceHash(0, 2)}: {
						Frames:     newTestFrames(false),
						Timestamps: []uint64{13, 14, 15, 16, 17},
					},
				},
			},
			wantStackTable: [][]int32{
				nil,
				{1, 2, 3, 4, 5},
				{1, 2, 3, 4, 5, 6},
			},
			expectedLocationTableLen: 7,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d, err := New(nil)
			require.NoError(t, err)
			tree := make(samples.TraceEventsTree)
			tree[samples.ResourceKey{}] = samples.ResourceToProfiles{Events: tt.events}
			res, _ := testGenerate(d, tree, tt.name, "version")

			dic := res.Dictionary()

			require.Equal(t, tt.expectedLocationTableLen, dic.LocationTable().Len())
			require.Equal(t, len(tt.wantStackTable), dic.StackTable().Len())
			// Profile types are processed in a stable, but not caller-visible,
			// order, so compare stacks as a set rather than by index.
			var gotStackTable [][]int32
			for i := 0; i < dic.StackTable().Len(); i++ {
				gotStackTable = append(gotStackTable, dic.StackTable().At(i).LocationIndices().AsRaw())
			}
			assert.ElementsMatch(t, tt.wantStackTable, gotStackTable)
		})
	}
}

func TestGenerate_Validate(t *testing.T) {
	d, err := New(nil)
	require.NoError(t, err)

	funcName := "myfunc"
	filePath := libpf.Intern("/bin/bar")
	mapping := libpf.NewFrameMapping(libpf.FrameMappingData{
		File: libpf.NewFrameMappingFile(libpf.FrameMappingFileData{
			FileID:   libpf.NewFileID(7, 8),
			FileName: filePath,
		}),
	})

	resourceKey := samples.ResourceKey{
		ExecutablePath: filePath,
		ContainerID:    libpf.Intern("native_container"),
	}
	events := map[*samples.TypeMetadata]samples.SampleToEvents{
		profileTypeSampling: {
			{
				Hash:   libpf.NewTraceHash(0, 1),
				Comm:   libpf.NewCommFromString("abc"),
				TID:    42,
				CPU:    73,
				SpanID: libpf.SpanID{0x0, 0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0x7},
				TraceID: libpf.TraceID{0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
					0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27},
			}: &samples.TraceEvents{
				Frames: singleFrameTrace(libpf.PythonFrame, mapping, 0x30,
					funcName, filePath, 123),
				Timestamps: []uint64{42},
			},
		},
	}
	tree := samples.TraceEventsTree{
		resourceKey: samples.ResourceToProfiles{Events: events},
	}

	profiles, err := testGenerate(d, tree, "agent", "v1")
	require.NoError(t, err)
	checkConformance(t, profiles)
}

// TestGenerate_SpanLinks makes sure that the encoded message keeps trace and
// span IDs as Link entries of ProfilesDictionary.link_table, and that
// Sample.link_index refers to them.
func TestGenerate_SpanLinks(t *testing.T) {
	d, err := New(nil)
	require.NoError(t, err)

	traceID := libpf.TraceID{0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
		0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27}
	spanA := libpf.SpanID{0x0, 0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0x7}
	spanB := libpf.SpanID{0x8, 0x9, 0xa, 0xb, 0xc, 0xd, 0xe, 0xf}

	// Probe profiles have no thread attributes, so a sample attribute can only
	// come from a leaked ID.
	profileType := &samples.TypeMetadata{
		SampleTypes:       []samples.SampleType{{Type: "events", Unit: "count"}},
		ReportValues:      true,
		OmitThreadContext: true,
	}
	filePath := libpf.Intern("/bin/app")
	mapping := libpf.NewFrameMapping(libpf.FrameMappingData{
		File: libpf.NewFrameMappingFile(libpf.FrameMappingFileData{
			FileID:   libpf.NewFileID(7, 8),
			FileName: filePath,
		}),
	})
	frames := singleFrameTrace(libpf.PythonFrame, mapping, 0x30, "f", filePath, 1)
	timestamp := uint64(testCollectionStart.Add(10 * time.Second).UnixNano())

	// A unique value identifies each sample in the encoded message.
	keys := map[int64]samples.SampleKey{
		1: {TraceID: traceID, SpanID: spanA},
		2: {TraceID: traceID, SpanID: spanA},
		3: {TraceID: traceID, SpanID: spanB},
		4: {},
		5: {SpanID: spanA},
	}
	events := samples.SampleToEvents{}
	for value, key := range keys {
		key.Hash = libpf.NewTraceHash(0, uint64(value))
		events[key] = &samples.TraceEvents{
			Frames:     frames,
			Timestamps: []uint64{timestamp},
			Values:     []int64{value},
		}
	}
	tree := samples.TraceEventsTree{
		{ExecutablePath: filePath, PID: 42}: samples.ResourceToProfiles{
			Events: map[*samples.TypeMetadata]samples.SampleToEvents{profileType: events},
		},
	}

	profiles, err := testGenerate(d, tree, "agent", "v1")
	require.NoError(t, err)
	data := checkConformance(t, profiles)

	// OTLP requires the zero Link at index 0. Each span adds one Link.
	links := data.GetDictionary().GetLinkTable()
	require.Len(t, links, 3)
	assert.Empty(t, links[0].GetTraceId())
	assert.Empty(t, links[0].GetSpanId())

	prof := data.GetResourceProfiles()[0].GetScopeProfiles()[0].GetProfiles()[0]
	require.Len(t, prof.GetSamples(), len(keys))
	linkOf := make(map[int64]int32, len(keys))
	for _, sample := range prof.GetSamples() {
		require.Len(t, sample.GetValues(), 1)
		assert.Empty(t, sample.GetAttributeIndices())
		linkOf[sample.GetValues()[0]] = sample.GetLinkIndex()
	}

	// Samples of one span share its Link.
	assert.Equal(t, linkOf[1], linkOf[2])
	assert.NotEqual(t, linkOf[1], linkOf[3])
	for value, span := range map[int64]libpf.SpanID{1: spanA, 3: spanB} {
		require.Positive(t, linkOf[value])
		link := links[linkOf[value]]
		assert.Equal(t, traceID[:], link.GetTraceId())
		assert.Equal(t, span[:], link.GetSpanId())
	}

	// OTLP needs both IDs in a Link, so these samples have no link.
	assert.Zero(t, linkOf[4])
	assert.Zero(t, linkOf[5])
}

func singleEventTree(rk samples.ResourceKey, resourceAttrs attribute.Set) samples.TraceEventsTree {
	filePath := libpf.Intern("/bin/svc")
	mapping := libpf.NewFrameMapping(libpf.FrameMappingData{
		File: libpf.NewFrameMappingFile(libpf.FrameMappingFileData{
			FileID:   libpf.NewFileID(7, 8),
			FileName: filePath,
		}),
	})
	return samples.TraceEventsTree{
		rk: samples.ResourceToProfiles{
			ResourceAttrs: resourceAttrs,
			Events: map[*samples.TypeMetadata]samples.SampleToEvents{
				profileTypeSampling: {
					{}: &samples.TraceEvents{
						Frames:     singleFrameTrace(libpf.NativeFrame, mapping, 0x10, "f", filePath, 1),
						Timestamps: []uint64{uint64(time.Unix(1010, 0).UnixNano())},
					},
				},
			},
		},
	}
}

// TestGenerate_ProcessContextResource makes sure that the resource gets the
// process context attributes, next to the attributes of the process and the
// agent.
func TestGenerate_ProcessContextResource(t *testing.T) {
	tests := map[string]struct {
		attrs attribute.Set
		// want holds the attributes from attrs. The test adds the attributes
		// of the process and the agent.
		want map[string]any
	}{
		"all value types": {
			attrs: attribute.NewSet(
				attribute.String("service.namespace", "team-a"),
				attribute.String("service.instance.id", "instance-42"),
				attribute.String("deployment.environment", "prod"),
				attribute.Int("not-a-string", 7),
				semconv.ServiceName("proto-svc"),
				attribute.StringSlice("service.tags", []string{"tag1", "tag2"}),
				attribute.Slice("mixed.values", attribute.StringValue("s"), attribute.Int64Value(2)),
				attribute.Map("service.metadata",
					attribute.String("nested.key", "nested-value"),
					attribute.Int("nested.count", 7)),
				attribute.Bool("service.active", true),
				attribute.Float64("service.weight", 3.14),
				attribute.KeyValue{Key: "service.blob", Value: attribute.ByteSliceValue([]byte{1, 2, 3})},
				attribute.BoolSlice("service.flags", []bool{true, false}),
				attribute.Int64Slice("service.ports", []int64{80, 443}),
				attribute.Float64Slice("service.weights", []float64{1.5, 2.5}),
				attribute.Map("deep.map",
					attribute.KeyValue{Key: "slice", Value: attribute.SliceValue(
						attribute.StringValue("a"), attribute.Int64Value(1))},
					attribute.KeyValue{Key: "map", Value: attribute.MapValue(
						attribute.String("k", "v"))}),
				attribute.Slice("deep.slice",
					attribute.MapValue(attribute.String("k", "v")),
					attribute.SliceValue(attribute.StringValue("inner"))),
			),
			want: map[string]any{
				"service.namespace":            "team-a",
				"service.instance.id":          "instance-42",
				"deployment.environment":       "prod",
				"not-a-string":                 int64(7),
				string(semconv.ServiceNameKey): "proto-svc",
				"service.tags":                 []any{"tag1", "tag2"},
				"mixed.values":                 []any{"s", int64(2)},
				"service.metadata": map[string]any{
					"nested.key":   "nested-value",
					"nested.count": int64(7),
				},
				"service.active":  true,
				"service.weight":  3.14,
				"service.blob":    []byte{1, 2, 3},
				"service.flags":   []any{true, false},
				"service.ports":   []any{int64(80), int64(443)},
				"service.weights": []any{1.5, 2.5},
				"deep.map": map[string]any{
					"slice": []any{"a", int64(1)},
					"map":   map[string]any{"k": "v"},
				},
				"deep.slice": []any{
					map[string]any{"k": "v"},
					[]any{"inner"},
				},
			},
		},
		// EMPTY values are valid OTLP. The resource keeps them as empty values
		// at each nesting level.
		"empty values": {
			attrs: attribute.NewSet(
				attribute.String("set", "v"),
				attribute.KeyValue{Key: "empty"},
				attribute.Slice("slice", attribute.StringValue("a"), attribute.Value{}),
				attribute.Map("map", attribute.String("kept", "v"), attribute.KeyValue{Key: "gone"}),
			),
			want: map[string]any{
				"set":   "v",
				"empty": nil,
				"slice": []any{"a", nil},
				"map":   map[string]any{"kept": "v", "gone": nil},
			},
		},
		"no attributes": {
			want: map[string]any{},
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			d, err := New(nil)
			require.NoError(t, err)
			tree := singleEventTree(samples.ResourceKey{
				ExecutablePath: libpf.Intern("/bin/svc"),
				PID:            42,
			}, tt.attrs)

			profiles, err := testGenerate(d, tree, "agent", "v1")
			require.NoError(t, err)
			require.Equal(t, 1, profiles.ResourceProfiles().Len())

			want := map[string]any{
				string(semconv.ProcessPIDKey):             int64(42),
				string(semconv.ProcessExecutablePathKey):  "/bin/svc",
				string(semconv.ProcessExecutableNameKey):  "svc",
				string(semconv.TelemetryDistroNameKey):    "agent",
				string(semconv.TelemetryDistroVersionKey): "v1",
			}
			maps.Copy(want, tt.want)
			assert.Equal(t, want, profiles.ResourceProfiles().At(0).Resource().Attributes().AsRaw())
		})
	}
}

func TestDerivedTypeProducesPrimaryAndDerived(t *testing.T) {
	d, err := New(nil)
	require.NoError(t, err)

	mapping := libpf.NewFrameMapping(libpf.FrameMappingData{
		File: libpf.NewFrameMappingFile(libpf.FrameMappingFileData{
			FileID:   libpf.NewFileID(11, 12),
			FileName: libpf.Intern("/bin/heap-app"),
		}),
	})
	frames := singleFrameTrace(libpf.NativeFrame, mapping, 0x1234, "", libpf.NullString, 0)

	timestamps := []uint64{
		uint64(time.Unix(1010, 0).UnixNano()),
		uint64(time.Unix(1020, 0).UnixNano()),
	}
	tree := samples.TraceEventsTree{
		{ExecutablePath: libpf.Intern("/bin/heap-app")}: samples.ResourceToProfiles{
			Events: map[*samples.TypeMetadata]samples.SampleToEvents{
				profileTypeDerived: {
					{}: &samples.TraceEvents{
						Frames:     frames,
						Timestamps: timestamps,
						Values:     []int64{128, 2, 256, 2},
					},
				},
			},
		},
	}

	profiles, err := testGenerate(d, tree, "agent", "v1")
	require.NoError(t, err)
	require.Equal(t, 1, profiles.ResourceProfiles().Len())
	sp := profiles.ResourceProfiles().At(0).ScopeProfiles().At(0)
	require.Equal(t, 2, sp.Profiles().Len())

	profilesByType := make(map[string]pprofile.Profile)
	strings := profiles.Dictionary().StringTable()
	for i := 0; i < sp.Profiles().Len(); i++ {
		prof := sp.Profiles().At(i)
		sampleType := prof.SampleType()
		profilesByType[strings.At(int(sampleType.TypeStrindex()))] = prof
	}

	primary, ok := profilesByType["primary_space"]
	require.True(t, ok)
	assert.Equal(t, "bytes", strings.At(int(primary.SampleType().UnitStrindex())))
	require.Equal(t, 1, primary.Samples().Len())
	assert.Equal(t, []int64{128, 256}, primary.Samples().At(0).Values().AsRaw())
	assert.Equal(t, timestamps, primary.Samples().At(0).TimestampsUnixNano().AsRaw())

	derivedCount, ok := profilesByType["derived_count"]
	require.True(t, ok)
	assert.Equal(t, "count", strings.At(int(derivedCount.SampleType().UnitStrindex())))
	require.Equal(t, 1, derivedCount.Samples().Len())
	assert.Equal(t, []int64{2, 2}, derivedCount.Samples().At(0).Values().AsRaw())
	assert.Equal(t, timestamps, derivedCount.Samples().At(0).TimestampsUnixNano().AsRaw())
}

// TestDerivedTypeReportValuesFalse verifies that when ReportValues is false,
// neither the primary nor the derived profile emits sample values (timestamps
// are still kept).
func TestDerivedTypeReportValuesFalse(t *testing.T) {
	d, err := New(nil)
	require.NoError(t, err)

	mapping := libpf.NewFrameMapping(libpf.FrameMappingData{
		File: libpf.NewFrameMappingFile(libpf.FrameMappingFileData{
			FileID:   libpf.NewFileID(11, 12),
			FileName: libpf.Intern("/bin/heap-app"),
		}),
	})
	frames := singleFrameTrace(libpf.NativeFrame, mapping, 0x1234, "", libpf.NullString, 0)

	timestamps := []uint64{
		uint64(time.Unix(1010, 0).UnixNano()),
		uint64(time.Unix(1020, 0).UnixNano()),
	}
	tree := samples.TraceEventsTree{
		{ExecutablePath: libpf.Intern("/bin/heap-app")}: samples.ResourceToProfiles{
			Events: map[*samples.TypeMetadata]samples.SampleToEvents{
				profileTypeDerivedNoReport: {
					{}: &samples.TraceEvents{
						Frames:     frames,
						Timestamps: timestamps,
						Values:     []int64{128, 2, 256, 2},
					},
				},
			},
		},
	}

	profiles, err := testGenerate(d, tree, "agent", "v1")
	require.NoError(t, err)
	sp := profiles.ResourceProfiles().At(0).ScopeProfiles().At(0)
	require.Equal(t, 2, sp.Profiles().Len())
	for i := 0; i < sp.Profiles().Len(); i++ {
		sample := sp.Profiles().At(i).Samples().At(0)
		assert.Empty(t, sample.Values().AsRaw())
		assert.Equal(t, timestamps, sample.TimestampsUnixNano().AsRaw())
	}
}

// TestDerivedTypeCopiesPerSampleValues verifies that each emitted profile
// selects its own column from the flat, event-major TraceEvents.Values array.
func TestDerivedTypeCopiesPerSampleValues(t *testing.T) {
	d, err := New(nil)
	require.NoError(t, err)

	mapping := libpf.NewFrameMapping(libpf.FrameMappingData{
		File: libpf.NewFrameMappingFile(libpf.FrameMappingFileData{
			FileID:   libpf.NewFileID(11, 12),
			FileName: libpf.Intern("/bin/heap-app"),
		}),
	})
	frames := singleFrameTrace(libpf.NativeFrame, mapping, 0x1234, "", libpf.NullString, 0)

	timestamps := []uint64{
		uint64(time.Unix(1010, 0).UnixNano()),
		uint64(time.Unix(1020, 0).UnixNano()),
		uint64(time.Unix(1030, 0).UnixNano()),
	}
	tree := samples.TraceEventsTree{
		{ExecutablePath: libpf.Intern("/bin/heap-app")}: samples.ResourceToProfiles{
			Events: map[*samples.TypeMetadata]samples.SampleToEvents{
				profileTypeDerived: {
					{}: &samples.TraceEvents{
						Frames:     frames,
						Timestamps: timestamps,
						Values:     []int64{1000, 10, 64, 1, 500, 1},
					},
				},
			},
		},
	}

	profiles, err := testGenerate(d, tree, "agent", "v1")
	require.NoError(t, err)

	sp := profiles.ResourceProfiles().At(0).ScopeProfiles().At(0)
	strings := profiles.Dictionary().StringTable()
	var derivedCount pprofile.Profile
	for i := 0; i < sp.Profiles().Len(); i++ {
		prof := sp.Profiles().At(i)
		if strings.At(int(prof.SampleType().TypeStrindex())) == "derived_count" {
			derivedCount = prof
		}
	}
	require.Equal(t, 1, derivedCount.Samples().Len())
	assert.Equal(t, []int64{10, 1, 1}, derivedCount.Samples().At(0).Values().AsRaw())
}

// TestGenerateSnapshots verifies that snapshots export as instant profiles at
// the collection end with their values, and that a buffered event moves only
// the event profiles.
func TestGenerateSnapshots(t *testing.T) {
	d, err := New(nil)
	require.NoError(t, err)

	inuse := &samples.TypeMetadata{
		SampleTypes: []samples.SampleType{
			{Type: "inuse_space", Unit: "bytes"},
			{Type: "inuse_objects", Unit: "count"},
		},
		ReportValues:      true,
		OmitThreadContext: true,
	}
	mapping := libpf.NewFrameMapping(libpf.FrameMappingData{
		File: libpf.NewFrameMappingFile(libpf.FrameMappingFileData{
			FileID:   libpf.NewFileID(15, 16),
			FileName: libpf.Intern("/bin/heap-app"),
		}),
	})
	frames := singleFrameTrace(libpf.NativeFrame, mapping, 0x1234, "", libpf.NullString, 0)
	buffered := testCollectionStart.Add(-time.Second)
	tree := samples.TraceEventsTree{
		{ExecutablePath: libpf.Intern("/bin/heap-app")}: samples.ResourceToProfiles{
			Events: map[*samples.TypeMetadata]samples.SampleToEvents{
				profileTypeOffCPU: {{}: &samples.TraceEvents{
					Frames:     frames,
					Timestamps: []uint64{uint64(buffered.UnixNano())},
					Values:     []int64{10},
				}},
			},
			Snapshots: map[*samples.TypeMetadata]samples.SampleToEvents{
				inuse: {{}: &samples.TraceEvents{Frames: frames, Values: []int64{4096, 7}}},
				// The row count of a type without ReportValues.
				profileTypeSampling: {{}: &samples.TraceEvents{Frames: frames, Values: []int64{2}}},
			},
		},
	}

	profiles, err := testGenerate(d, tree, "agent", "v1")
	require.NoError(t, err)
	checkConformance(t, profiles)

	profs := profiles.ResourceProfiles().At(0).ScopeProfiles().At(0).Profiles()
	require.Equal(t, 4, profs.Len())
	strings := profiles.Dictionary().StringTable()
	want := map[string][]int64{
		"off_cpu": {10}, "inuse_space": {4096}, "inuse_objects": {7}, "samples": {2},
	}
	for i := range profs.Len() {
		prof := profs.At(i)
		sampleType := strings.At(int(prof.SampleType().TypeStrindex()))
		require.Equal(t, 1, prof.Samples().Len())
		sample := prof.Samples().At(0)
		assert.Equal(t, want[sampleType], sample.Values().AsRaw(), sampleType)
		if sampleType == "off_cpu" {
			assert.Equal(t, pcommon.NewTimestampFromTime(buffered), prof.Time())
			assert.Equal(t, uint64(testCollectionEnd.Sub(buffered)), prof.DurationNano())
			assert.Equal(t, 1, sample.TimestampsUnixNano().Len())
			continue
		}
		assert.Equal(t, pcommon.NewTimestampFromTime(testCollectionEnd), prof.Time(), sampleType)
		assert.Zero(t, prof.DurationNano(), sampleType)
		assert.Zero(t, sample.TimestampsUnixNano().Len(), sampleType)
	}
}

// TestGeneratePeriod verifies that each profile carries its own sample type's
// Period, including the profiles emitted from a multi-sample-type event, and
// that sample types without a Period emit none.
func TestGeneratePeriod(t *testing.T) {
	d, err := New(nil)
	require.NoError(t, err)

	space := &samples.Period{Type: "space", Unit: "bytes", Value: 512 * 1024}
	profileTypeSpace := &samples.TypeMetadata{
		SampleTypes: []samples.SampleType{
			{Type: "primary_space", Unit: "bytes", Period: space},
			{Type: "derived_count", Unit: "count"},
		},
		ReportValues: true,
	}

	mapping := libpf.NewFrameMapping(libpf.FrameMappingData{
		File: libpf.NewFrameMappingFile(libpf.FrameMappingFileData{
			FileID:   libpf.NewFileID(13, 14),
			FileName: libpf.Intern("/bin/foo"),
		}),
	})
	frames := singleFrameTrace(libpf.NativeFrame, mapping, 0x1234, "", libpf.NullString, 0)
	ts := []uint64{uint64(time.Unix(1010, 0).UnixNano())}
	tree := samples.TraceEventsTree{
		{ExecutablePath: libpf.Intern("/bin/foo")}: samples.ResourceToProfiles{
			Events: map[*samples.TypeMetadata]samples.SampleToEvents{
				profileTypeSampling: {{}: &samples.TraceEvents{Frames: frames, Timestamps: ts}},
				profileTypeOffCPU: {{}: &samples.TraceEvents{
					Frames: frames, Timestamps: ts, Values: []int64{10},
				}},
				profileTypeSpace: {{}: &samples.TraceEvents{
					Frames: frames, Timestamps: ts, Values: []int64{128, 2},
				}},
			},
		},
	}

	profiles, err := testGenerate(d, tree, "agent", "v1")
	require.NoError(t, err)
	sp := profiles.ResourceProfiles().At(0).ScopeProfiles().At(0)
	require.Equal(t, 4, sp.Profiles().Len())

	type period struct {
		typ, unit string
		value     int64
	}
	strings := profiles.Dictionary().StringTable()
	got := make(map[string]period)
	for i := 0; i < sp.Profiles().Len(); i++ {
		prof := sp.Profiles().At(i)
		pt := prof.PeriodType()
		got[strings.At(int(prof.SampleType().TypeStrindex()))] = period{
			typ:   strings.At(int(pt.TypeStrindex())),
			unit:  strings.At(int(pt.UnitStrindex())),
			value: prof.Period(),
		}
	}

	assert.Equal(t, map[string]period{
		"samples":       {"cpu", "nanoseconds", 1e9 / 100},
		"off_cpu":       {},
		"primary_space": {"space", "bytes", 512 * 1024},
		"derived_count": {},
	}, got)
}

// TestGenerate_SampleAttributes makes sure that each profile of a sample type
// exports the correct sample attributes.
func TestGenerate_SampleAttributes(t *testing.T) {
	filePath := libpf.Intern("/bin/app")
	mapping := libpf.NewFrameMapping(libpf.FrameMappingData{
		File: libpf.NewFrameMappingFile(libpf.FrameMappingFileData{
			FileID:   libpf.NewFileID(7, 8),
			FileName: filePath,
		}),
	})
	frames := singleFrameTrace(libpf.PythonFrame, mapping, 0x30, "f", filePath, 1)
	timestamp := uint64(testCollectionStart.Add(10 * time.Second).UnixNano())
	gpu0 := attribute.NewSet(semconv.HwID("GPU-0"), semconv.HwTypeGpu)
	gpu1 := attribute.NewSet(semconv.HwID("GPU-1"), semconv.HwTypeGpu)
	thread := samples.SampleKey{Comm: libpf.NewCommFromString("worker"), TID: 7, CPU: 3}

	// sample is one sample of a test case.
	type sample struct {
		key    samples.SampleKey
		labels map[libpf.String]libpf.String
		attrs  attribute.Set
		// want holds the exported sample attributes.
		want map[string]any
	}
	tests := map[string]struct {
		omitThreadContext bool
		samples           []sample
	}{
		"thread context": {
			samples: []sample{{
				key: thread,
				want: map[string]any{
					string(semconv.ThreadNameKey):       "worker",
					string(semconv.ThreadIDKey):         int64(7),
					string(semconv.CPULogicalNumberKey): int64(3),
				},
			}},
		},
		// Snapshots have no thread. Zero IDs put the sample on thread 0 and
		// CPU 0.
		"thread context omitted": {
			omitThreadContext: true,
			samples:           []sample{{key: thread, want: map[string]any{}}},
		},
		"labels": {
			omitThreadContext: true,
			samples: []sample{{
				labels: map[libpf.String]libpf.String{libpf.Intern("tenant"): libpf.Intern("a")},
				want:   map[string]any{"process.context.label.tenant": "a"},
			}},
		},
		"sample attributes": {
			omitThreadContext: true,
			samples: []sample{
				{attrs: gpu0, want: map[string]any{"hw.id": "GPU-0", "hw.type": "gpu"}},
				{attrs: gpu1, want: map[string]any{"hw.id": "GPU-1", "hw.type": "gpu"}},
				{want: map[string]any{}},
			},
		},
		"sample attributes and thread context": {
			samples: []sample{{
				key:   thread,
				attrs: gpu0,
				want: map[string]any{
					"hw.id":                             "GPU-0",
					"hw.type":                           "gpu",
					string(semconv.ThreadNameKey):       "worker",
					string(semconv.ThreadIDKey):         int64(7),
					string(semconv.CPULogicalNumberKey): int64(3),
				},
			}},
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			d, err := New(nil)
			require.NoError(t, err)

			// With two sample types, the second profile copies the samples of
			// the first.
			profileType := &samples.TypeMetadata{
				SampleTypes: []samples.SampleType{
					{Type: "gpu_mem_time", Unit: "nanoseconds"},
					{Type: "gpu_mem_bytes", Unit: "bytes"},
				},
				ReportValues:      true,
				OmitThreadContext: tt.omitThreadContext,
			}
			// The value of the first sample type identifies each sample.
			events := samples.SampleToEvents{}
			for i, s := range tt.samples {
				value := int64(i + 1)
				key := s.key
				key.Hash = libpf.NewTraceHash(0, uint64(value))
				events[key] = &samples.TraceEvents{
					Labels:      s.labels,
					SampleAttrs: s.attrs,
					Frames:      frames,
					Timestamps:  []uint64{timestamp},
					Values:      []int64{value, value * 100},
				}
			}
			tree := samples.TraceEventsTree{
				{ExecutablePath: filePath, PID: 42}: samples.ResourceToProfiles{
					Events: map[*samples.TypeMetadata]samples.SampleToEvents{profileType: events},
				},
			}

			profiles, err := testGenerate(d, tree, "agent", "v1")
			require.NoError(t, err)
			checkConformance(t, profiles)

			dic := profiles.Dictionary()
			profs := profiles.ResourceProfiles().At(0).ScopeProfiles().At(0).Profiles()
			require.Equal(t, 2, profs.Len())
			for i := range profs.Len() {
				got := profs.At(i).Samples()
				require.Equal(t, len(tt.samples), got.Len())
				for j := range got.Len() {
					s := got.At(j)
					require.Equal(t, 1, s.Values().Len())
					value := s.Values().At(0)
					if i == 1 {
						value /= 100
					}
					require.True(t, value >= 1 && int(value) <= len(tt.samples),
						"unexpected value %d", value)
					attrs := make(map[string]any)
					for _, idx := range s.AttributeIndices().AsRaw() {
						kv := dic.AttributeTable().At(int(idx))
						attrs[dic.StringTable().At(int(kv.KeyStrindex()))] = kv.Value().AsRaw()
					}
					assert.Equal(t, tt.samples[value-1].want, attrs,
						"profile %d, sample %d", i, value)
				}
			}
		})
	}
}
