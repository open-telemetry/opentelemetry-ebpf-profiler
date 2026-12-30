// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package heap implements a probe that discovers and attaches USDT heap
// profiling probes (alloc/free) on a per-process basis.
package heap // import "go.opentelemetry.io/ebpf-profiler/probes/heap"

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"sync"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"

	"go.opentelemetry.io/ebpf-profiler/internal/log"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	"go.opentelemetry.io/ebpf-profiler/metrics"
	"go.opentelemetry.io/ebpf-profiler/process"
	pm "go.opentelemetry.io/ebpf-profiler/processmanager"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
	"go.opentelemetry.io/ebpf-profiler/rlimit"
	"go.opentelemetry.io/ebpf-profiler/support"
	"go.opentelemetry.io/ebpf-profiler/tracer"
	"go.opentelemetry.io/ebpf-profiler/usdt"
	"go.opentelemetry.io/ebpf-profiler/util"
)

const (
	heapProbeProvider = "otel_memory"
	allocProgName     = "uprobe_heap_alloc"
	allocOriginVar    = "origin_id_heap_alloc"
	freeProgName      = "uprobe_heap_free"
	freeOriginVar     = "origin_id_heap_free"
	allocLimitVar     = "heap_pid_alloc_limit"
)

// attachmentKey identifies one uprobe link within a single process. It is
// only unique within the per-PID attachments map and must not be used as a
// global key. It uses the on-disk identity rather than FileID because the
// kernel registers uprobes against an inode and file offset: separate inodes
// with identical contents share a FileID but each needs its own link.
type attachmentKey struct {
	odfi   util.OnDiskFileIdentifier
	name   string
	offset uint64
}

func attachmentKeyFor(mapping *process.RawMapping, name string, offset uint64) attachmentKey {
	return attachmentKey{
		odfi:   mapping.GetOnDiskFileIdentifier(),
		name:   name,
		offset: offset,
	}
}

type attachment struct {
	lnk       io.Closer
	specKeys  map[support.USDTSpecKey]libpf.Void
	detaching bool
}

// Probe implements tracer.Probe and processmanager.ProbeAttacher for USDT heap profiling.
type Probe struct {
	cfg        Config
	discoverer *usdt.Discoverer
	programs   map[string]*cebpf.Program
	usdtSpecs  *cebpf.Map
	tracker    *Tracker

	mu          sync.Mutex
	unloaded    bool
	attachments map[libpf.PID]map[attachmentKey]*attachment
	// orphanPIDs tracks exited PIDs whose eBPF alloc count exceeded the
	// pointers known to the userspace tracker (e.g. due to dropped alloc
	// traces), mapped to remaining sweep attempts. Cleared in a single
	// amortized sweep in ProduceSnapshots.
	orphanPIDs map[libpf.PID]uint8

	// liveMapMu guards the live-heap eBPF map handles below against Unload
	// closing them while Attach, Detach, or orphan sweeping is in flight.
	// Never acquired while holding mu (and vice versa).
	liveMapMu sync.RWMutex

	// heapAllocLive is the eBPF hash map correlating alloc/free for live-heap.
	heapAllocLive *cebpf.Map

	// heapPIDAllocCount gates per-PID live tracking and holds each PID's
	// current entry count in heap_alloc_live.
	heapPIDAllocCount *cebpf.Map

	// originAlloc and originFree are the dynamically-assigned origin IDs.
	originAlloc uint16
	originFree  uint16
}

// heapAllocKey mirrors the eBPF HeapAllocKey struct used as the key for
// the heap_alloc_live map.
type heapAllocKey struct {
	PID uint32
	_   uint32 // padding
	Ptr uint64
}

// New creates a heap probe with the given configuration.
func New(cfg Config) (*Probe, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &Probe{
		cfg:         cfg,
		attachments: make(map[libpf.PID]map[attachmentKey]*attachment),
	}, nil
}

// probeVirtualAddress translates a file offset to its runtime virtual address.
// The boolean reports whether the offset is contained in mapping. An address
// that would overflow is treated as not contained.
func probeVirtualAddress(mapping *process.RawMapping, fileOffset uint64) (uint64, bool) {
	if fileOffset < mapping.FileOffset {
		return 0, false
	}
	delta := fileOffset - mapping.FileOffset
	if delta >= mapping.Length || mapping.Vaddr > math.MaxUint64-delta {
		return 0, false
	}
	return mapping.Vaddr + delta, true
}

// Derive an unbiased object-count estimator from the
// byte-weighted values. Each event carries:
//
//	weighted_bytes = unbiased byte estimate (see ADR 00003)
//	size           = raw allocation size in bytes
//
// Object count = weighted_bytes / size. This is the standard
// convention used by tcmalloc, jemalloc, and Go's pprof.
//
// We compute this in userspace rather than eBPF to keep the
// kernel/userspace interface simple, preserve the raw size
// for potential future use (e.g. allocation-size histograms),
// and avoid the eBPF program needing to transform values.
//
// Fall back to 1 if size is unknown/zero rather than
// dividing by zero.
func allocObjectsValue(weightedBytes int64, rawSize uint64) int64 {
	size := int64(rawSize)
	if size <= 0 {
		return 1
	}
	return max(weightedBytes/size, 1)
}

func appendAllocValues(dst []int64, meta *samples.TraceEventMeta) []int64 {
	var weightedBytes int64
	var size uint64
	if len(meta.ContextValues) > 0 {
		weightedBytes = int64(meta.ContextValues[0])
	}
	if len(meta.ContextValues) > 2 {
		size = meta.ContextValues[2]
	}
	return append(dst, weightedBytes, allocObjectsValue(weightedBytes, size))
}

// Load implements tracer.Probe. It loads the heap eBPF programs and creates
// the USDT discoverer used during per-process attachment.
func (hp *Probe) Load(_ context.Context, reg tracer.ProbeRegistrar,
	pctx *tracer.ProbeContext,
) (err error) {
	// Register origin IDs. The eBPF programs read these from RODATA.
	hp.originAlloc, err = reg.Register(&pm.OriginEntry{
		Meta: &samples.TypeMetadata{
			SampleTypes: []samples.SampleType{
				{Type: "alloc_space", Unit: "bytes"},
				{Type: "alloc_objects", Unit: "count"},
			},
			ReportValues: true,
			AppendValues: appendAllocValues,
		},
		Hooks: hp,
	})
	if err != nil {
		return fmt.Errorf("registering heap alloc origin: %w", err)
	}
	hp.originFree, err = reg.Register(&pm.OriginEntry{
		Meta: &samples.TypeMetadata{
			SampleTypes:  []samples.SampleType{{Type: "heap_free", Unit: "count"}},
			AppendValues: samples.AppendFirstContextValue,
		},
		Hooks: hp,
	})
	if err != nil {
		return fmt.Errorf("registering heap free origin: %w", err)
	}

	// Determine which programs to load.
	progNames := []string{allocProgName}
	if hp.cfg.LiveHeapProfiling {
		progNames = append(progNames, freeProgName)
	}

	liveMapNames := []string{"heap_pid_alloc_count", "heap_alloc_live"}
	allMapNames := append([]string{"usdt_specs"}, liveMapNames...)

	// Load eBPF programs via ProbeContext.
	coll, err := pctx.CollectionSpecWith(
		allMapNames,
		progNames,
		[]string{allocOriginVar, freeOriginVar, allocLimitVar},
	)
	if err != nil {
		return fmt.Errorf("building collection spec: %w", err)
	}
	// Probe-owned maps bypass the tracer's normal map-size adaptation.
	coll.Maps["usdt_specs"].MaxEntries <<= uint32(hp.cfg.MapScaleFactor)
	for _, name := range liveMapNames {
		if hp.cfg.LiveHeapProfiling {
			coll.Maps[name].MaxEntries <<= uint32(hp.cfg.MapScaleFactor)
		} else {
			// uprobe_heap_alloc references these maps even when live-heap
			// profiling is disabled; create 1-entry placeholders for RewriteMaps.
			coll.Maps[name].MaxEntries = 1
		}
	}

	// Set origin IDs and per-PID alloc limit in RODATA.
	if v, ok := coll.Variables[allocOriginVar]; ok {
		if err := v.Set(hp.originAlloc); err != nil {
			return fmt.Errorf("setting %s: %w", allocOriginVar, err)
		}
	}
	if v, ok := coll.Variables[freeOriginVar]; ok {
		if err := v.Set(hp.originFree); err != nil {
			return fmt.Errorf("setting %s: %w", freeOriginVar, err)
		}
	}
	if v, ok := coll.Variables[allocLimitVar]; ok {
		if err := v.Set(uint32(hp.cfg.LiveHeapMaxEntriesPerPID)); err != nil {
			return fmt.Errorf("setting %s: %w", allocLimitVar, err)
		}
	}

	restoreRlimit, err := rlimit.MaximizeMemlock()
	if err != nil {
		return fmt.Errorf("adjusting memlock rlimit: %w", err)
	}
	defer restoreRlimit()

	// Everything created from here on is owned by Load until it returns
	// successfully, so release it on any error.
	probeMaps := make(map[string]*cebpf.Map, len(allMapNames))
	ebpfProgs := make(map[string]*cebpf.Program)
	defer func() {
		if err == nil {
			return
		}
		hp.usdtSpecs = nil
		hp.heapAllocLive = nil
		hp.heapPIDAllocCount = nil
		hp.programs = nil
		hp.discoverer = nil
		hp.tracker = nil
		for _, p := range ebpfProgs {
			_ = p.Close()
		}
		for _, m := range probeMaps {
			_ = m.Close()
		}
	}()

	for _, name := range allMapNames {
		m, mapErr := cebpf.NewMap(coll.Maps[name])
		if mapErr != nil {
			return fmt.Errorf("creating %s map: %w", name, mapErr)
		}
		probeMaps[name] = m
	}

	if err := pctx.RewriteMaps(coll, probeMaps); err != nil {
		return fmt.Errorf("rewriting maps: %w", err)
	}

	progs := make([]tracer.ProgLoaderHelper, 0, len(progNames))
	for _, name := range progNames {
		progs = append(progs, tracer.ProgLoaderHelper{
			Name:             name,
			NoTailCallTarget: true,
			Enable:           true,
		})
	}
	if err := pctx.LoadProbeUnwinders(coll, ebpfProgs, progs, 0); err != nil {
		return fmt.Errorf("loading heap eBPF programs: %w", err)
	}

	hp.programs = make(map[string]*cebpf.Program, len(ebpfProgs))
	if p, ok := ebpfProgs[allocProgName]; ok {
		hp.programs["alloc"] = p
	}
	if p, ok := ebpfProgs[freeProgName]; ok {
		hp.programs["free"] = p
	}
	hp.discoverer, err = usdt.NewDiscoverer()
	if err != nil {
		return fmt.Errorf("creating USDT discoverer: %w", err)
	}

	if hp.cfg.LiveHeapProfiling {
		hp.heapAllocLive = probeMaps["heap_alloc_live"]
		hp.heapPIDAllocCount = probeMaps["heap_pid_alloc_count"]
		hp.tracker = NewTracker()
	} else {
		for _, name := range liveMapNames {
			_ = probeMaps[name].Close()
			delete(probeMaps, name)
		}
	}

	// Register for per-process callbacks via ProbeAttacher.
	hp.usdtSpecs = probeMaps["usdt_specs"]
	if err := pctx.AddAttacher(hp); err != nil {
		return err
	}
	return nil
}

// Match implements processmanager.ProbeAttacher. The heap probe matches all
// executable mappings because USDT notes can be in any ELF binary.
func (hp *Probe) Match(_ process.Process, _ *process.RawMapping) bool {
	return true
}

type attachCandidate struct {
	key     attachmentKey
	point   usdt.AttachmentPoint
	prog    *cebpf.Program
	specKey support.USDTSpecKey
	spec    support.USDTSpec
}

type attachResult uint8

const (
	attachFailed attachResult = iota
	attachOK
	attachUnloaded
)

// Attach implements processmanager.ProbeAttacher.
func (hp *Probe) Attach(pr process.Process, mapping *process.RawMapping,
	fileID libpf.FileID, elfRef *pfelf.Reference,
) error {
	pid := pr.PID()

	// Discover USDT attachment points in this mapping. The discoverer
	// caches results by backing-file identity so repeated calls for the
	// same binary are cheap.
	points, err := hp.discoverer.Discover(elfRef, fileID)
	if err != nil {
		if len(points) == 0 {
			return fmt.Errorf("discovering USDT probes: %w", err)
		}
		log.Warnf("heap probe: skipped invalid USDT notes for PID %d mapping %s: %v",
			pid, mapping.Path, err)
	}

	freeCandidates, allocCandidates, freeFailed := hp.collectAttachCandidates(pid, mapping, points)
	if len(freeCandidates) == 0 && len(allocCandidates) == 0 {
		return nil
	}

	// Open the backing file to get an fd for the uprobe. We go through
	// OpenMappingFile (which uses /proc/<pid>/map_files) for deleted-file
	// and mount-namespace safety.
	mappingFile, err := pr.OpenMappingFile(mapping)
	if err != nil {
		return fmt.Errorf("open mapping %s: %w", mapping.Path, err)
	}
	defer mappingFile.Close()

	fdFile, ok := mappingFile.(interface{ Fd() uintptr })
	if !ok {
		return fmt.Errorf("mapping %s has no file descriptor", mapping.Path)
	}
	ex, err := link.OpenExecutable(fmt.Sprintf("/proc/self/fd/%d", fdFile.Fd()))
	if err != nil {
		return fmt.Errorf("open mapping %s as executable: %w", mapping.Path, err)
	}

	hp.attachCandidates(pid, freeCandidates, allocCandidates, freeFailed,
		func(c attachCandidate) attachResult {
			return hp.attachSite(ex, pid, c)
		})
	return nil
}

// collectAttachCandidates filters discovered USDT points to this probe's
// provider/programs and mapping range, parses argument specs, and drops sites
// already registered for pid. Free sites are returned separately so Attach can
// install every free probe before any alloc probe goes live.
func (hp *Probe) collectAttachCandidates(pid libpf.PID, mapping *process.RawMapping,
	points []usdt.AttachmentPoint,
) (freeCandidates, allocCandidates []attachCandidate, freeFailed bool) {
	for _, point := range points {
		if point.Provider != heapProbeProvider {
			continue
		}
		prog, ok := hp.programs[point.Name]
		if !ok {
			continue
		}
		// USDT notes identify sites by file offset, while the spec map is keyed by
		// the runtime PC. Ignore sites that belong to another mapping of this ELF.
		virtualAddress, contained := probeVirtualAddress(mapping, point.Location)
		if !contained {
			continue
		}
		isFree := point.Name == "free"
		parse := parseAllocSpec
		if isFree {
			parse = parseFreeSpec
		}
		spec, err := parse(point)
		if err != nil {
			if isFree {
				freeFailed = true
			}
			log.Warnf("heap probe: invalid arguments for %s:%s at offset %#x: %v",
				point.Provider, point.Name, point.Location, err)
			continue
		}
		key := attachmentKeyFor(mapping, point.Name, point.Location)
		// ProcessManager PIDs originate from the translated pid_events path,
		// matching get_pid_tgid_leader() in the firing BPF program.
		specKey := support.USDTSpecKey{
			Pid:     uint32(pid),
			Address: virtualAddress,
		}
		// This pre-check avoids reopening an already registered site in the common
		// case. The locked check in attachSite remains authoritative.
		hp.mu.Lock()
		attached := hp.attachments[pid][key]
		registered := false
		if attached != nil {
			_, registered = attached.specKeys[specKey]
		}
		hp.mu.Unlock()
		if registered {
			continue
		}
		c := attachCandidate{
			key: key, point: point, prog: prog, specKey: specKey, spec: spec,
		}
		if isFree {
			freeCandidates = append(freeCandidates, c)
		} else {
			allocCandidates = append(allocCandidates, c)
		}
	}
	return freeCandidates, allocCandidates, freeFailed
}

// attachCandidates installs all free probes before any alloc probe so that if
// live-heap tracking is already active for pid (e.g. from another library),
// alloc cannot record pointers before the matching free probe is installed.
// Live tracking is only enabled when every free site in this mapping succeeded.
func (hp *Probe) attachCandidates(pid libpf.PID,
	freeCandidates, allocCandidates []attachCandidate, freeFailed bool,
	attach func(attachCandidate) attachResult,
) {
	attachedFree := false
	for _, c := range freeCandidates {
		switch attach(c) {
		case attachUnloaded:
			return
		case attachOK:
			attachedFree = true
		case attachFailed:
			freeFailed = true
		}
	}

	for _, c := range allocCandidates {
		if attach(c) == attachUnloaded {
			return
		}
	}

	if attachedFree && !freeFailed && hp.cfg.LiveHeapProfiling {
		hp.enableHeapLivePID(pid)
	}
}

// attachSite reserves a single USDT site, registers its argument layout, and
// attaches the PID-scoped uprobe. Multiple mappings of the same file share one
// link while each runtime address gets its own specification.
func (hp *Probe) attachSite(ex *link.Executable, pid libpf.PID,
	candidate attachCandidate,
) attachResult {
	hp.mu.Lock()
	if hp.unloaded {
		hp.mu.Unlock()
		return attachUnloaded
	}
	attached := hp.attachments[pid][candidate.key]
	if attached != nil {
		if attached.detaching {
			hp.mu.Unlock()
			log.Warnf("heap probe: skip mapping for detaching %s:%s PID %d at address %#x",
				candidate.point.Provider, candidate.point.Name, pid,
				candidate.specKey.Address)
			return attachFailed
		}
		if _, exists := attached.specKeys[candidate.specKey]; exists {
			hp.mu.Unlock()
			return attachOK
		}
		if err := hp.usdtSpecs.Put(candidate.specKey, candidate.spec); err != nil {
			hp.mu.Unlock()
			metrics.Add(metrics.IDUSDTSpecsUpdate, 1)
			log.Warnf("heap probe: register arguments for %s:%s PID %d at address %#x: %v",
				candidate.point.Provider, candidate.point.Name, pid,
				candidate.specKey.Address, err)
			return attachFailed
		}
		attached.specKeys[candidate.specKey] = libpf.Void{}
		hp.mu.Unlock()
		// In some cases, e.g. with dlmopen, a library may be mapped in multiple
		// times. A PID-scoped uprobe is registered by inode and file offset, so
		// the existing link fires for every mapping of that site in this process.
		return attachOK
	}
	if err := hp.usdtSpecs.Put(candidate.specKey, candidate.spec); err != nil {
		hp.mu.Unlock()
		metrics.Add(metrics.IDUSDTSpecsUpdate, 1)
		log.Warnf("heap probe: register arguments for %s:%s PID %d at address %#x: %v",
			candidate.point.Provider, candidate.point.Name, pid,
			candidate.specKey.Address, err)
		return attachFailed
	}
	if hp.attachments[pid] == nil {
		hp.attachments[pid] = make(map[attachmentKey]*attachment)
	}
	pending := &attachment{specKeys: map[support.USDTSpecKey]libpf.Void{
		candidate.specKey: {},
	}}
	hp.attachments[pid][candidate.key] = pending
	hp.mu.Unlock()

	lnk, err := ex.Uprobe("", candidate.prog, &link.UprobeOptions{
		PID:          int(pid),
		Address:      candidate.point.Location,
		RefCtrOffset: candidate.point.SemaphoreOffset,
	})
	if err != nil {
		hp.mu.Lock()
		if hp.attachments[pid][candidate.key] == pending {
			// A matching reservation means neither Detach nor Unload has removed
			// the attachment state or taken ownership of the spec map.
			delete(hp.attachments[pid], candidate.key)
			if len(hp.attachments[pid]) == 0 {
				delete(hp.attachments, pid)
			}
			for specKey := range pending.specKeys {
				if deleteErr := hp.usdtSpecs.Delete(specKey); deleteErr != nil &&
					!errors.Is(deleteErr, cebpf.ErrKeyNotExist) {
					log.Warnf("heap probe: roll back arguments for PID %d at address %#x: %v",
						pid, specKey.Address, deleteErr)
				}
			}
		}
		hp.mu.Unlock()
		log.Warnf("heap probe: attach %s:%s for PID %d at offset %#x: %v",
			candidate.point.Provider, candidate.point.Name, pid,
			candidate.point.Location, err)
		return attachFailed
	}

	hp.mu.Lock()
	if hp.unloaded || pending.detaching || hp.attachments[pid][candidate.key] != pending {
		// Detach or Unload claimed or removed the reservation while the
		// kernel attachment was being created. Its cleanup owns the specs;
		// only the unpublished link remains for this goroutine to close.
		unloaded := hp.unloaded
		hp.mu.Unlock()
		if closeErr := lnk.Close(); closeErr != nil {
			log.Errorf("heap probe: close unpublished %s:%s link for PID %d: %v",
				candidate.point.Provider, candidate.point.Name, pid, closeErr)
		}
		if unloaded {
			return attachUnloaded
		}
		return attachFailed
	}
	pending.lnk = lnk
	hp.mu.Unlock()
	return attachOK
}

// Detach implements processmanager.ProbeAttacher.
func (hp *Probe) Detach(pid libpf.PID) {
	type cleanup struct {
		key      attachmentKey
		attached *attachment
		lnk      io.Closer
	}

	hp.mu.Lock()
	cleanups := make([]cleanup, 0, len(hp.attachments[pid]))
	for key, attached := range hp.attachments[pid] {
		if attached.detaching {
			continue
		}
		attached.detaching = true
		cleanups = append(cleanups, cleanup{key: key, attached: attached, lnk: attached.lnk})
		// Unload may take ownership of the remaining state while Close runs, so
		// make it clear that this goroutine owns the link from this point.
		attached.lnk = nil
	}
	hp.mu.Unlock()

	for _, cleanup := range cleanups {
		if cleanup.lnk != nil {
			if err := cleanup.lnk.Close(); err != nil {
				log.Errorf("heap probe: detach PID %d probe %s at offset %#x: %v",
					pid, cleanup.key.name, cleanup.key.offset, err)
			}
		}
	}

	hp.mu.Lock()
	for _, cleanup := range cleanups {
		// Pointer identity prevents an old cleanup from deleting a replacement
		// attachment and its specs if the same PID and key are reused.
		if hp.attachments[pid][cleanup.key] != cleanup.attached {
			// Unload or another cleanup already removed this reservation and its specs.
			continue
		}
		if hp.usdtSpecs != nil {
			for specKey := range cleanup.attached.specKeys {
				if err := hp.usdtSpecs.Delete(specKey); err != nil &&
					!errors.Is(err, cebpf.ErrKeyNotExist) {
					log.Errorf("heap probe: delete USDT arguments for PID %d at address %#x: %v",
						pid, specKey.Address, err)
				}
			}
		}
		delete(hp.attachments[pid], cleanup.key)
	}
	if len(hp.attachments[pid]) == 0 {
		delete(hp.attachments, pid)
	}
	hp.mu.Unlock()

	// Purge userspace live-heap state and collect pointers for eBPF cleanup.
	if hp.tracker == nil {
		return
	}
	ptrs, tracked := hp.tracker.HandleProcessExit(pid)
	if !tracked {
		return
	}

	var expected, deleted uint32
	hp.liveMapMu.RLock()
	pidKey := uint32(pid)
	if hp.heapPIDAllocCount != nil {
		if err := hp.heapPIDAllocCount.Lookup(pidKey, &expected); err != nil &&
			!errors.Is(err, cebpf.ErrKeyNotExist) {
			log.Warnf("heap probe: lookup heap_pid_alloc_count for PID %d: %v", pid, err)
		}
		if err := hp.heapPIDAllocCount.Delete(pidKey); err != nil &&
			!errors.Is(err, cebpf.ErrKeyNotExist) {
			log.Warnf("heap probe: delete heap_pid_alloc_count for PID %d: %v", pid, err)
		}
	}
	if hp.heapAllocLive != nil {
		for _, ptr := range ptrs {
			key := heapAllocKey{PID: pidKey, Ptr: ptr}
			if err := hp.heapAllocLive.Delete(key); err == nil {
				deleted++
			} else if !errors.Is(err, cebpf.ErrKeyNotExist) {
				log.Warnf("heap probe: delete heap_alloc_live for PID %d ptr %#x: %v",
					pid, ptr, err)
			}
		}
	}
	hp.liveMapMu.RUnlock()

	if deleted < expected {
		// Some allocs inserted into heap_alloc_live never reached userspace
		// (e.g. ringbuf full). Defer cleanup to ProduceSnapshots so Detach
		// never scans the global map under ProcessManager's lock.
		hp.mu.Lock()
		if !hp.unloaded {
			if hp.orphanPIDs == nil {
				hp.orphanPIDs = make(map[libpf.PID]uint8)
			}
			hp.orphanPIDs[pid] = maxOrphanSweepRetries
		}
		hp.mu.Unlock()
	}
}

// Unload implements tracer.Probe. Uprobe links are fd-backed, so the runtime
// releases them automatically when the profiler exits; per-PID cleanup also
// happens via Detach. We close any remaining links and probe-owned eBPF maps
// explicitly here so the lifecycle is clear and does not rely on Detach being
// called for every PID during shutdown.
func (hp *Probe) Unload() error {
	hp.mu.Lock()
	if hp.unloaded {
		hp.mu.Unlock()
		return nil
	}
	hp.unloaded = true
	attachments := hp.attachments
	specMap := hp.usdtSpecs
	hp.attachments = make(map[libpf.PID]map[attachmentKey]*attachment)
	hp.orphanPIDs = nil
	hp.usdtSpecs = nil
	hp.mu.Unlock()

	hp.liveMapMu.Lock()
	liveMaps := []*cebpf.Map{
		hp.heapAllocLive,
		hp.heapPIDAllocCount,
	}
	hp.heapAllocLive = nil
	hp.heapPIDAllocCount = nil
	hp.liveMapMu.Unlock()

	var errs error
	for pid, byKey := range attachments {
		for key, attached := range byKey {
			if attached.lnk != nil {
				if err := attached.lnk.Close(); err != nil {
					log.Errorf("heap probe: unload PID %d probe %s at offset %#x: %v",
						pid, key.name, key.offset, err)
					errs = errors.Join(errs, err)
				}
			}
			if specMap != nil {
				for specKey := range attached.specKeys {
					if err := specMap.Delete(specKey); err != nil &&
						!errors.Is(err, cebpf.ErrKeyNotExist) {
						errs = errors.Join(errs, err)
					}
				}
			}
		}
	}
	if specMap != nil {
		errs = errors.Join(errs, specMap.Close())
	}
	for _, m := range liveMaps {
		if m != nil {
			errs = errors.Join(errs, m.Close())
		}
	}
	return errs
}

// PreHandleTrace implements pm.TraceHandlerHooks. Consumes free events and
// lets alloc events continue through symbolization.
func (hp *Probe) PreHandleTrace(ctx *pm.TraceContext) bool {
	if ctx.Origin != hp.originFree {
		return true
	}
	if hp.tracker != nil && len(ctx.ContextValues) > 1 {
		hp.tracker.HandleFree(ctx.PID, ctx.ContextValues[1])
	}
	return false
}

// PostHandleTrace implements pm.TraceHandlerHooks. Records symbolized alloc
// events in the live heap tracker.
func (hp *Probe) PostHandleTrace(ctx *pm.TraceContext, trace *libpf.Trace) {
	if hp.tracker == nil || len(ctx.ContextValues) < 2 {
		return
	}
	var rawSize uint64
	if len(ctx.ContextValues) > 2 {
		rawSize = ctx.ContextValues[2]
	}
	hp.tracker.HandleAlloc(ctx.PID, ctx.ContextValues[1], trace.Hash(),
		int64(ctx.ContextValues[0]), rawSize, trace.Frames, Resource{
			Key:     ctx.ResourceKey,
			EnvVars: ctx.EnvVars,
			Attrs:   ctx.ResourceAttrs,
		})
}

// inuseProfileType describes the live-heap snapshot profile. The samples are
// produced by ProduceSnapshots rather than by trace events, so they carry no
// thread or CPU attribution.
var inuseProfileType = &samples.TypeMetadata{
	SampleTypes: []samples.SampleType{
		{Type: "inuse_space", Unit: "bytes"},
		{Type: "inuse_objects", Unit: "count"},
	},
	ReportValues:      true,
	AppendValues:      appendInuseValues,
	OmitThreadContext: true,
}

func appendInuseValues(dst []int64, meta *samples.TraceEventMeta) []int64 {
	var space, objects int64
	if len(meta.ContextValues) > 0 {
		space = int64(meta.ContextValues[0])
	}
	if len(meta.ContextValues) > 1 {
		objects = int64(meta.ContextValues[1])
	}
	return append(dst, space, objects)
}

// ProduceSnapshots implements samples.SnapshotSource. Returns inuse profiles
// from the live heap tracker snapshot.
func (hp *Probe) ProduceSnapshots() []samples.SnapshotProfile {
	if hp.tracker == nil {
		return nil
	}
	hp.sweepOrphanEntries()

	entries := hp.tracker.Snapshot()
	if len(entries) == 0 {
		return nil
	}

	result := make([]samples.SnapshotSample, len(entries))
	for i, e := range entries {
		result[i] = samples.SnapshotSample{
			ResourceKey:   e.Resource.Key,
			EnvVars:       e.Resource.EnvVars,
			ResourceAttrs: e.Resource.Attrs,
			TraceHash:     e.TraceHash,
			Frames:        e.Frames,
			ContextValues: []uint64{uint64(e.Space), uint64(e.Objects)},
		}
	}

	return []samples.SnapshotProfile{{
		ProfileType: inuseProfileType,
		Samples:     result,
	}}
}

// maxOrphanSweepRetries bounds how many reporting intervals an exited PID is
// retried if heap_alloc_live iteration fails.
const maxOrphanSweepRetries = 3

// sweepOrphanEntries removes heap_alloc_live entries left behind by exited
// PIDs whose alloc traces were dropped before reaching userspace. Amortized
// into a single pass per reporting interval, and a no-op when no drops occurred.
func (hp *Probe) sweepOrphanEntries() {
	hp.mu.Lock()
	if hp.unloaded || len(hp.orphanPIDs) == 0 {
		hp.mu.Unlock()
		return
	}
	pids := hp.orphanPIDs
	hp.orphanPIDs = nil
	hp.mu.Unlock()

	hp.liveMapMu.RLock()
	if hp.heapAllocLive == nil {
		hp.liveMapMu.RUnlock()
		return
	}

	var stale []heapAllocKey
	var key heapAllocKey
	var val uint64
	iter := hp.heapAllocLive.Iterate()
	for iter.Next(&key, &val) {
		if _, ok := pids[libpf.PID(key.PID)]; ok {
			stale = append(stale, key)
		}
	}
	iterErr := iter.Err()
	if iterErr != nil {
		log.Warnf("heap probe: iterate heap_alloc_live for orphan cleanup: %v", iterErr)
	}
	for _, key := range stale {
		if err := hp.heapAllocLive.Delete(key); err != nil &&
			!errors.Is(err, cebpf.ErrKeyNotExist) {
			log.Warnf("heap probe: delete orphan heap_alloc_live for PID %d ptr %#x: %v",
				key.PID, key.Ptr, err)
		}
	}
	hp.liveMapMu.RUnlock()

	if iterErr != nil {
		hp.requeueOrphanPIDs(pids)
	}
}

// requeueOrphanPIDs puts PIDs from a failed orphan sweep back into orphanPIDs
// with one fewer remaining attempt, skipping PIDs that exhausted retries or
// were re-attached while the sweep was in flight.
func (hp *Probe) requeueOrphanPIDs(pids map[libpf.PID]uint8) {
	hp.mu.Lock()
	defer hp.mu.Unlock()
	if hp.unloaded {
		return
	}
	for pid, remaining := range pids {
		if remaining <= 1 {
			log.Warnf("heap probe: giving up orphan cleanup for PID %d after %d attempts",
				pid, maxOrphanSweepRetries)
			continue
		}
		if len(hp.attachments[pid]) > 0 {
			continue
		}
		if _, alreadyQueued := hp.orphanPIDs[pid]; alreadyQueued {
			continue
		}
		if hp.orphanPIDs == nil {
			hp.orphanPIDs = make(map[libpf.PID]uint8)
		}
		hp.orphanPIDs[pid] = remaining - 1
	}
}

// enableHeapLivePID registers pid in the userspace live heap tracker and the
// heap_pid_alloc_count eBPF map. The tracker is enabled first so an early alloc
// sample cannot arrive before the tracker starts accepting events for pid.
func (hp *Probe) enableHeapLivePID(pid libpf.PID) {
	hp.mu.Lock()
	if hp.unloaded {
		hp.mu.Unlock()
		return
	}
	// If this PID was queued for orphan cleanup before being reused, drop it
	// so a deferred sweep does not delete the new process's live entries.
	delete(hp.orphanPIDs, pid)
	hp.mu.Unlock()

	if hp.tracker != nil {
		log.Debugf("heap probe: SetPIDLiveHeapSupport PID %d enabled=true", pid)
		hp.tracker.SetPIDLiveHeapSupport(pid, true)
	}

	hp.liveMapMu.RLock()
	defer hp.liveMapMu.RUnlock()
	if hp.heapPIDAllocCount == nil {
		return
	}

	key := uint32(pid)
	zero := uint32(0)
	if err := hp.heapPIDAllocCount.Update(key, zero, cebpf.UpdateNoExist); err != nil &&
		!errors.Is(err, cebpf.ErrKeyExist) {
		log.Warnf("heap probe: init heap_pid_alloc_count for PID %d: %v (map full?)", pid, err)
	}
}
