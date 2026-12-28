// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package processmanager // import "go.opentelemetry.io/ebpf-profiler/processmanager"

import (
	"context"
	"sync"
	"sync/atomic"

	lru "github.com/elastic/go-freelru"
	"github.com/zeebo/xxh3"

	"go.opentelemetry.io/ebpf-profiler/interpreter"
	"go.opentelemetry.io/ebpf-profiler/kallsyms"
	"go.opentelemetry.io/ebpf-profiler/libc"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfunsafe"
	"go.opentelemetry.io/ebpf-profiler/metrics"
	"go.opentelemetry.io/ebpf-profiler/process"
	"go.opentelemetry.io/ebpf-profiler/process/processcontext"
	pmebpf "go.opentelemetry.io/ebpf-profiler/processmanager/ebpfapi"
	eim "go.opentelemetry.io/ebpf-profiler/processmanager/execinfomanager"
	"go.opentelemetry.io/ebpf-profiler/reporter"
	"go.opentelemetry.io/ebpf-profiler/times"
	"go.opentelemetry.io/ebpf-profiler/util"
)

// elfInfo contains cached data from an executable needed for processing mappings.
// A negative cache entry may also be recorded with err set to indicate permanent
// error. This avoids inspection of non-ELF or corrupted files again and again.
type elfInfo struct {
	err           error
	lastModified  int64
	mappingFile   libpf.FrameMappingFile
	addressMapper pfelf.AddressMapper
}

// frameCacheKey is the LRU cache key for caching frames.
type frameCacheKey struct {
	// pid is the PID of the process if the frame had FRAME_FLAG_PID_SPECIFIC set
	pid libpf.PID
	// gen is the processInfo generation if the frame had FRAME_FLAG_PID_SPECIFIC set
	gen uint64
	// data is the frame data: frame header and the two first variable fields
	data [3]uint64
}

const kernelFrameCacheKeyLength = 3

// kernelFrameCacheKey creates a synthetic eBPF-shaped cache key for raw kernel
// frame addresses. The first word is the standard eBPF frame header and the
// remaining words are the raw address and kallsyms generation.
func kernelFrameCacheKey(address libpf.Address, generation kallsyms.Generation) frameCacheKey {
	return frameCacheKey{
		data: [kernelFrameCacheKeyLength]uint64{
			libpf.NewEbpfFrameHeader(libpf.KernelFrame, 0, kernelFrameCacheKeyLength, 0),
			uint64(address),
			uint64(generation),
		},
	}
}

// ProcessManager is responsible for managing the events happening throughout the lifespan of a
// process.
type ProcessManager struct {
	// A mutex to synchronize access to internal data within this struct.
	mu sync.RWMutex

	// interpreterTracerEnabled indicates if at last one non-native tracer is loaded.
	interpreterTracerEnabled bool

	// eim stores per executable (file ID) information.
	eim *eim.ExecutableInfoManager

	// pidToProcessInfo keeps the per-process state.
	pidToProcessInfo map[libpf.PID]*processInfo

	// exitEvents records the pid exit time and is a list of pending exit events to be handled.
	exitEvents map[libpf.PID]times.KTime

	// execEventsEnabled reports whether kernel exec events are attached and active.
	execEventsEnabled atomic.Bool

	// nextImageGen assigns a unique generation to each installed processInfo.
	// Protected by mu.
	nextImageGen uint64

	// pidsWithPrev tracks PIDs whose processInfo retains replaced images in prev.
	// Protected by mu.
	pidsWithPrev map[libpf.PID]libpf.Void

	// ebpf contains the interface to manipulate ebpf maps
	ebpf pmebpf.EbpfHandler

	// elfInfoCacheHit
	elfInfoCacheHit  atomic.Uint64
	elfInfoCacheMiss atomic.Uint64

	// frame conversion
	frameCacheHit  atomic.Uint64
	frameCacheMiss atomic.Uint64

	// mappingStats are statistics for parsing process mappings
	mappingStats struct {
		errProcNotExist    atomic.Uint32
		errProcESRCH       atomic.Uint32
		errProcPerm        atomic.Uint32
		numProcAttempts    atomic.Uint32
		maxProcParseUsec   atomic.Uint32
		totalProcParseUsec atomic.Uint32
		numProcParseErrors atomic.Uint32
	}

	// elfInfoCache provides a cache to quickly retrieve the ELF info and fileID for a particular
	// executable. It caches results based on iNode number and device ID. Locked LRU.
	elfInfoCache *lru.LRU[util.OnDiskFileIdentifier, elfInfo]

	// frameCache stores mappings from BPF frames or raw kernel frame addresses to
	// the symbolized frames. This avoids re-doing symbolization of frames that we
	// have recently seen already.
	frameCache *lru.LRU[frameCacheKey, libpf.Frames]

	// kernelSymbols resolves raw kernel frame addresses.
	kernelSymbols kallsyms.Resolver

	// traceReporter is the interface to report traces
	traceReporter reporter.TraceReporter

	// exeReporter is the interface to report executables
	exeReporter reporter.ExecutableReporter

	// Reporting function which is used to report information to our backend.
	metricsAddSlice func([]metrics.Metric)

	// pidPageToMappingInfoSize reflects the current size of the eBPF hash map
	// pid_page_to_mapping_info.
	pidPageToMappingInfoSize uint64

	// filterErrorFrames determines whether error frames are dropped by `ConvertTrace`.
	filterErrorFrames bool

	metaEnrichers []process.MetaEnricher

	// probeAttachers is the set of per-process probe attachers registered via
	// RegisterProbeAttacher. Protected by mu.
	probeAttachers []ProbeAttacher

	// attachedProbes tracks which ProbeAttacher have been successfully attached to each PID.
	// Using a set ensures each attacher is detached once per process image
	// regardless of how many matching mappings triggered Attach. Protected by mu.
	attachedProbes map[libpf.PID]map[ProbeAttacher]libpf.Void

	// origins holds the registered trace origins.
	origins *OriginRegistry

	// tracePool is a cache of decoded trace events to avoid GC pressure.
	tracePool sync.Pool

	// traceOps delivers copied trace events and cleanup boundaries to the
	// trace worker, its only consumer.
	traceOps chan traceOp

	// exitWatermark is the capture time up to which process exit events have
	// been cleaned up. Published under mu only after the cleanup completed.
	exitWatermark atomic.Int64

	// closed reports that traceOps was closed, making Close idempotent.
	closed atomic.Bool

	// workersWG tracks the trace worker and the auxiliary goroutines started
	// by New; Close waits for them to exit.
	workersWG sync.WaitGroup

	// lifecycleCancel stops the auxiliary goroutines started by New.
	lifecycleCancel context.CancelFunc

	// customLabels validates custom label keys/values pulled from eBPF and
	// tracks how many were dropped due to invalid UTF-8.
	customLabels customLabelValidator

	// threadLabels resolves thread-context label payloads and tracks how many
	// were dropped.
	threadLabels threadLabelResolver
}

// attachedInterpreter is an interpreter attached to a process.
type attachedInterpreter struct {
	odfi     util.OnDiskFileIdentifier
	instance interpreter.Instance
}

// usesAnonymousMappings returns whether any interpreter uses anonymous executable mappings.
func usesAnonymousMappings(interpreters []attachedInterpreter) bool {
	for _, ai := range interpreters {
		if ai.instance.UsesAnonymousMappings() {
			return true
		}
	}
	return false
}

// Mapping represents an executable memory mapping of a process.
type Mapping struct {
	// FrameMapping data for this mapping.
	FrameMapping libpf.FrameMapping

	// Vaddr represents the starting virtual address of the mapping.
	Vaddr libpf.Address

	// identity is the mappingIdentity, used to detect a replaced mapping.
	identity uint64
}

// mappingIdentity hashes the length, file offset and backing file of a mapping.
func mappingIdentity(m *process.RawMapping) uint64 {
	key := [...]uint64{m.Length, m.FileOffset, m.Device, m.Inode}
	return xxh3.Hash(pfunsafe.FromPointer(&key))
}

// processInfo contains information about the executable mappings,
// Thread Specific Data and attached interpreters of a process.
type processInfo struct {
	// generation uniquely identifies this process image within ProcessManager.
	generation uint64
	// execTime is when this image replaced prev via exec; zero for the initial image.
	execTime times.KTime
	// prev links to the previous image replaced by exec until processedUntil passes execTime.
	prev *processInfo
	// executable is the last observed executable path before metadata enrichment.
	executable libpf.String
	// process metadata, updated on executable changes
	meta process.Meta
	// processContext is the resolved OTel process-context snapshot.
	// Published under ProcessManager.mu.
	processContext processcontext.Info
	// executable mappings sorted by FileID and mapping start address
	mappings []Mapping
	// C-library Thread Specific Data information
	libcInfo *libc.LibcInfo
	// interpreters attached to the process, nil if none (copy-on-write)
	interpreters *[]attachedInterpreter
}

// attachedInterpreters returns the attached interpreters, none for a nil info. Read-only.
func (info *processInfo) attachedInterpreters() []attachedInterpreter {
	if info == nil || info.interpreters == nil {
		return nil
	}
	return *info.interpreters
}

// setAttachedInterpreters stores the interpreters. Do not modify the slice afterwards.
func (info *processInfo) setAttachedInterpreters(interpreters []attachedInterpreter) {
	info.interpreters = nil
	if len(interpreters) > 0 {
		info.interpreters = &interpreters
	}
}
