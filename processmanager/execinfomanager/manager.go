// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package execinfomanager // import "go.opentelemetry.io/ebpf-profiler/processmanager/execinfomanager"

import (
	"cmp"
	"debug/elf"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"os"
	"slices"
	"time"
	"unsafe"

	lru "github.com/elastic/go-freelru"

	"go.opentelemetry.io/ebpf-profiler/internal/log"

	"go.opentelemetry.io/ebpf-profiler/host"
	"go.opentelemetry.io/ebpf-profiler/interpreter"
	"go.opentelemetry.io/ebpf-profiler/interpreter/interpreterconfig"
	"go.opentelemetry.io/ebpf-profiler/libc"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	"go.opentelemetry.io/ebpf-profiler/libpf/xsync"
	"go.opentelemetry.io/ebpf-profiler/metrics"
	"go.opentelemetry.io/ebpf-profiler/nativeunwind"
	sdtypes "go.opentelemetry.io/ebpf-profiler/nativeunwind/stackdeltatypes"
	pmebpf "go.opentelemetry.io/ebpf-profiler/processmanager/ebpfapi"
	"go.opentelemetry.io/ebpf-profiler/support"
)

const (
	// deferredFileIDSize defines the maximum size of the deferredFileIDs LRU
	// cache that contains file IDs for which stack delta extraction is deferred
	// to avoid busy loops.
	deferredFileIDSize = 8192
	// TTL of entries in the deferredFileIDs LRU cache.
	deferredFileIDTimeout = 90 * time.Second

	// stackDeltaPairSize is the element size of the per-executable stack delta inner
	// arrays. Each element is a StackDeltaPair (two packed StackDeltas, 8 bytes).
	stackDeltaPairSize = unsafe.Sizeof(support.StackDeltaPair{})
)

// ErrDeferredFileID indicates that handling of stack deltas for a file ID failed
// and should only be tried again at a later point.
var ErrDeferredFileID = errors.New("deferred FileID")

// ExecutableInfo stores information about an executable (ELF file).
type ExecutableInfo struct {
	// Data stores per-executable interpreter information if the file ID that this
	// instance belongs to was previously identified as an interpreter. Otherwise,
	// this field is nil.
	Data interpreter.Data
	// LibcInfo stores libc information if the executable is libc, otherwise nil.
	LibcInfo *libc.LibcInfo
}

// ExecutableInfoManager manages all per-executable (FileID) information that we require to
// perform our native and interpreter unwinding. Executable information is de-duplicated between
// processes and is kept around as long as there is at least one process that is known to have
// the corresponding FileID loaded (reference counting). Tracking loaded executables is left to
// the caller.
//
// The manager is synchronized internally and all public methods can be called from an arbitrary
// number of threads simultaneously.
//
// The manager is responsible for managing entries in the following BPF maps:
//
// - exe_id_to_stack_deltas
// - interpreter_offsets
//
// All of these maps can be read by anyone, but are written to exclusively by this manager.
type ExecutableInfoManager struct {
	// sdp allows fetching stack deltas for executables.
	sdp nativeunwind.StackDeltaProvider

	// state bundles up all mutable state of the manager.
	state xsync.RWMutex[executableInfoManagerState]

	// deferredFileIDs caches file IDs for which stack delta extraction failed and
	// retrying extraction of stack deltas should be deferred for some time.
	deferredFileIDs *lru.SyncedLRU[host.FileID, libpf.Void]
}

// NewExecutableInfoManager creates a new instance of the executable info manager.
func NewExecutableInfoManager(
	sdp nativeunwind.StackDeltaProvider,
	ebpf pmebpf.EbpfHandler,
	interpretersConfig interpreterconfig.Config,
) (*ExecutableInfoManager, error) {
	loaders := interpretersConfig.Loaders()

	deferredFileIDs, err := lru.NewSynced[host.FileID, libpf.Void](deferredFileIDSize,
		func(id host.FileID) uint32 { return uint32(id) })
	if err != nil {
		return nil, err
	}
	deferredFileIDs.SetLifetime(deferredFileIDTimeout)

	return &ExecutableInfoManager{
		sdp: sdp,
		state: xsync.NewRWMutex(executableInfoManagerState{
			interpreterLoaders: loaders,
			executables:        map[host.FileID]*entry{},
			unusedExecutables:  map[host.FileID]time.Time{},
			ebpf:               ebpf,
		}),
		deferredFileIDs: deferredFileIDs,
	}, nil
}

// AddOrIncRef either adds information about an executable to the internal cache (when first
// encountering it) or increments the reference count if the executable is already known.
//
// The return value is copied instead of returning a pointer in order to spare us the use
// of getters and more complicated locking semantics.
func (mgr *ExecutableInfoManager) AddOrIncRef(fileID host.FileID,
	elfRef *pfelf.Reference,
) (ExecutableInfo, error) {
	if _, exists := mgr.deferredFileIDs.Get(fileID); exists {
		return ExecutableInfo{}, ErrDeferredFileID
	}

	// Fast path for executable info that is already present.
	state := mgr.state.WLock()
	info, ok := state.executables[fileID]
	if ok {
		defer mgr.state.WUnlock(&state)
		info.rc++
		if info.rc == 1 {
			delete(state.unusedExecutables, fileID)
		}
		return info.ExecutableInfo, nil
	}

	// Otherwise, gather interval data via SDP. This can take a while,
	// so we release the lock before doing this.
	mgr.state.WUnlock(&state)

	intervalData, err := mgr.sdp.GetIntervalDataForFile(elfRef)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			mgr.deferredFileIDs.Add(fileID, libpf.Void{})
		}
		return ExecutableInfo{}, fmt.Errorf("failed to extract interval data: %w", err)
	}
	if len(intervalData.Blocks) == 0 {
		ef, errx := elfRef.GetELF()
		if errx != nil {
			return ExecutableInfo{}, errx
		}
		intervalData = synthesizeIntervalData(ef)
	}

	// Also gather Libc info if applicable.
	var libcInfo *libc.LibcInfo
	if libc.IsPotentialLibcDSO(elfRef.FileName()) {
		if ef, errx := elfRef.GetELF(); errx == nil {
			libcInfo, _ = libc.ExtractLibcInfo(ef)
		}
	}

	var execRanges []execRange
	if ef, errx := elfRef.GetELF(); errx == nil {
		execRanges = extractExecLoadRanges(ef)
	}

	// Re-take the lock and check whether another thread beat us to
	// inserting the data while we were waiting for the write lock.
	state = mgr.state.WLock()
	defer mgr.state.WUnlock(&state)
	if info, ok = state.executables[fileID]; ok {
		info.rc++
		if info.rc == 1 {
			delete(state.unusedExecutables, fileID)
		}
		return info.ExecutableInfo, nil
	}

	// Load the data into BPF maps.
	numEntries, err := state.loadDeltas(fileID, intervalData, execRanges)
	if err != nil {
		mgr.deferredFileIDs.Add(fileID, libpf.Void{})
		return ExecutableInfo{}, fmt.Errorf("failed to load deltas: %w", err)
	}

	// Create the LoaderInfo for interpreter detection
	loaderInfo := interpreter.NewLoaderInfo(fileID, elfRef, intervalData)

	// Detect and load interpreter data
	interpData := state.detectAndLoadInterpData(loaderInfo)

	// Insert a corresponding record into our map.
	info = &entry{
		ExecutableInfo: ExecutableInfo{
			Data:     interpData,
			LibcInfo: libcInfo,
		},
		fileName:   elfRef.FileName(),
		numEntries: numEntries,
		rc:         1,
	}
	state.executables[fileID] = info

	return info.ExecutableInfo, nil
}

// ReportUncoveredFile logs a diagnostic warning at most once per loaded FileID when eBPF
// encounters a sampled PC in an uncovered unwind gap (STACK_DELTA_UNCOVERED).
// FileID is the canonical identity; the recorded fileName is descriptive metadata captured
// on first load and may not be unique if the same binary is mapped from multiple paths.
// Returns true if a diagnostic was newly reported, false if already reported or unknown.
func (mgr *ExecutableInfoManager) ReportUncoveredFile(fileID host.FileID) bool {
	state := mgr.state.WLock()
	defer mgr.state.WUnlock(&state)

	info, ok := state.executables[fileID]
	if !ok {
		log.Debugf("Uncovered unwind gap reported for unknown/unloaded FileID 0x%016x", uint64(fileID))
		return false
	}
	if info.uncoveredReported {
		return false
	}
	info.uncoveredReported = true
	log.Warnf("Executable %q (FileID 0x%016x) has sampled PCs in uncovered unwind gaps; native stack traces may be truncated",
		info.fileName, uint64(fileID))
	return true
}

// DecRef decrements the reference counter of the executable being tracked.
func (mgr *ExecutableInfoManager) DecRef(fileID host.FileID) error {
	state := mgr.state.WLock()
	defer mgr.state.WUnlock(&state)

	info, ok := state.executables[fileID]
	if !ok {
		return fmt.Errorf("FileID %v is not known to ExecutableInfoManager", fileID)
	}

	if info.rc == 0 {
		// This should be unreachable.
		return errors.New("state corruption in ExecutableInfoManager: encountered 0 RC")
	}

	info.rc--

	if info.rc == 0 {
		state.unusedExecutables[fileID] = time.Now()
	}

	return nil
}

// CleanupUnused removes tracked executables for which reference counter has reached zero
// more than `age` ago. During cleanup information about the file is removed from the manager
// and the corresponding BPF maps.
func (mgr *ExecutableInfoManager) CleanupUnused(age time.Duration) error {
	state := mgr.state.WLock()
	defer mgr.state.WUnlock(&state)

	cutoff := time.Now().Add(-age)

	for fileID, unusedSince := range state.unusedExecutables {
		if unusedSince.After(cutoff) {
			continue
		}

		info, ok := state.executables[fileID]
		if !ok {
			return fmt.Errorf("FileID %v is in state.unusedExecutables, but not in state.executables", fileID)
		}

		if info.rc != 0 {
			return fmt.Errorf("FileID %v has rc=%d when zero is expected", fileID, info.rc)
		}

		if err := state.unloadDeltas(fileID, info.numEntries); err != nil {
			return fmt.Errorf("failed remove fileID 0x%x from BPF maps: %w", fileID, err)
		}

		if info.Data != nil {
			info.Data.Unload(state.ebpf)
		}

		delete(state.executables, fileID)
		delete(state.unusedExecutables, fileID)
	}

	return nil
}

// NumInterpreterLoaders returns the number of interpreter loaders that are enabled.
func (mgr *ExecutableInfoManager) NumInterpreterLoaders() int {
	state := mgr.state.RLock()
	defer mgr.state.RUnlock(&state)
	return len(state.interpreterLoaders)
}

// UpdateMetricSummary updates the metrics in the given metric map.
func (mgr *ExecutableInfoManager) UpdateMetricSummary(summary metrics.Summary) {
	state := mgr.state.RLock()
	summary[metrics.IDNumExeIDLoadedToEBPF] = metrics.MetricValue(len(state.executables))
	var innerBytes uint64
	for _, info := range state.executables {
		innerBytes += uint64(stackDeltaPairSize) * uint64(info.numEntries)
	}
	summary[metrics.IDStackDeltaInnerBytes] = metrics.MetricValue(innerBytes)
	mgr.state.RUnlock(&state)

	deltaProviderStatistics := mgr.sdp.GetAndResetStatistics()
	summary[metrics.IDStackDeltaProviderSuccess] = metrics.MetricValue(deltaProviderStatistics.Success)
	summary[metrics.IDStackDeltaProviderExtractionError] = metrics.MetricValue(deltaProviderStatistics.ExtractionErrors)
}

type executableInfoManagerState struct {
	// interpreterLoaders is a list of loaders, each providing functionality
	// for loading the host agent support for a specific interpreter type.
	interpreterLoaders []interpreter.Loader

	// ebpf provides the interface to manipulate eBPF maps.
	ebpf pmebpf.EbpfHandler

	// executables is the primary mapping from file ID to executable information. Entries are
	// managed with reference counting and are synchronized with various eBPF maps:
	//
	// - exe_id_to_stack_deltas
	executables map[host.FileID]*entry

	// unusedExecutables is an additional mapping from file ID to the time when their reference
	// counter reached zero.
	unusedExecutables map[host.FileID]time.Time
}

// detectAndLoadInterpData attempts to detect the given executable as an interpreter. If detection
// succeeds, it then loads additional per-interpreter data into the BPF maps and returns the
// interpreter data. If multiple loaders recognize the executable, it returns a MultiInterpreter.
func (state *executableInfoManagerState) detectAndLoadInterpData(
	loaderInfo *interpreter.LoaderInfo,
) interpreter.Data {
	var matches []interpreter.Data //nolint:prealloc

	// Ask all interpreter loaders whether they want to handle this executable.
	for _, loader := range state.interpreterLoaders {
		data, err := loader.Load(state.ebpf, loaderInfo)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				// Very common if the process exited when we tried to analyze it.
				log.Debugf("Failed to load %v (%#016x): file not found",
					loaderInfo.FileName(), loaderInfo.FileID())
			} else {
				log.Warnf("Failed to load %v (%#016x): %v",
					loaderInfo.FileName(), loaderInfo.FileID(), err)
			}
			// Continue checking other loaders even if one fails
			continue
		}
		if data == nil {
			continue
		}

		log.Debugf("Interpreter data %v for %v (%#016x)",
			data, loaderInfo.FileName(), loaderInfo.FileID())
		matches = append(matches, data)
	}

	// Return based on how many interpreters matched
	switch len(matches) {
	case 0:
		return nil
	case 1:
		return matches[0]
	default:
		log.Debugf("Multiple interpreters (%d) matched for %v (%#016x)",
			len(matches), loaderInfo.FileName(), loaderInfo.FileID())
		return interpreter.NewMultiData(matches)
	}
}

// execRange represents an executable PT_LOAD segment virtual address interval [start, end).
type execRange struct {
	start uint64
	end   uint64
}

func extractExecLoadRanges(ef *pfelf.File) []execRange {
	if ef == nil {
		return nil
	}
	var ranges []execRange
	for i := range ef.Progs {
		p := &ef.Progs[i]
		if p.Type != elf.PT_LOAD || p.Flags&elf.PF_X == 0 || p.Filesz == 0 {
			continue
		}
		end, overflow := bits.Add64(p.Vaddr, p.Filesz, 0)
		if overflow != 0 || end <= p.Vaddr {
			continue
		}
		ranges = append(ranges, execRange{
			start: p.Vaddr,
			end:   end,
		})
	}
	return normalizeExecRanges(ranges)
}

// normalizeExecRanges drops empty/inverted intervals, sorts by start address,
// and coalesces overlapping or adjacent executable ranges so multi-segment gap
// splitting operates on strictly disjoint intervals.
func normalizeExecRanges(ranges []execRange) []execRange {
	if len(ranges) == 0 {
		return nil
	}
	out := make([]execRange, 0, len(ranges))
	for _, r := range ranges {
		if r.end > r.start {
			out = append(out, r)
		}
	}
	if len(out) == 0 {
		return nil
	}
	slices.SortFunc(out, func(a, b execRange) int {
		if c := cmp.Compare(a.start, b.start); c != 0 {
			return c
		}
		return cmp.Compare(a.end, b.end)
	})
	merged := out[:1]
	for _, r := range out[1:] {
		last := &merged[len(merged)-1]
		if r.start <= last.end {
			if r.end > last.end {
				last.end = r.end
			}
			continue
		}
		merged = append(merged, r)
	}
	return merged
}

// loadDeltas converts the sdtypes.StackDelta to StackDelta and passes that to
// the ebpf interface to be loaded to kernel maps, building a page descriptor
// for every 64kB page covering the deltas.
func (state *executableInfoManagerState) loadDeltas(
	fileID host.FileID,
	intervals *sdtypes.IntervalData,
	execRanges []execRange,
) (uint32, error) {
	numDeltas := intervals.NumDeltas
	if numDeltas == 0 {
		// If no deltas are extracted, cache the result but don't reserve memory in BPF maps.
		return 0, nil
	}

	execRanges = normalizeExecRanges(execRanges)

	// Encode the unwind-info. The page descriptors are built in the same loop:
	// each descriptor covers one 64kB page and points to the range of the
	// page's own delta pairs. Pages without own deltas get an empty range
	// that resolves via the descriptor's fallback unwind info: the unwind
	// info in effect at the end of the covering delta. Merges never cross
	// page boundaries, so one info covers the whole fallback range.
	var fallbackInfo sdtypes.UnwindInfo
	var firstPage, lastPage, lastAddr uint64
	encoder := sdtypes.NativeEncoder()
	rules := ruleTable{
		ruleIndex: map[sdtypes.StackDeltaRule]uint16{},
		extIndex:  map[sdtypes.UnwindInfo]uint16{},
	}
	ebpfDeltas := make([]pmebpf.StackDelta, 0, numDeltas)
	pageDescs := make([]pmebpf.StackDeltaPageDesc, 0,
		int(intervals.Blocks[len(intervals.Blocks)-1].End>>support.StackDeltaPageBits-
			intervals.Blocks[0].Start>>support.StackDeltaPageBits)+1)
	closePage := func() {
		// Every page slice must be padded to a pair boundary for the binary
		// search to work. Duplicate the page's last delta for padding if needed.
		if len(ebpfDeltas)%2 == 1 {
			ebpfDeltas = append(ebpfDeltas, ebpfDeltas[len(ebpfDeltas)-1])
		}
		last := &pageDescs[len(pageDescs)-1]
		last.NumPairs = uint16(uint32(len(ebpfDeltas))/2 - last.FirstPair)
	}
	// endInfo is the unwind info in effect after the delta: it differs from the
	// delta's unwind info only for merged deltas.
	addDelta := func(addr uint64, unwindInfo uint16, endInfo sdtypes.UnwindInfo, merged bool) error {
		if addr < lastAddr {
			return nil
		}
		if numDeltas := len(ebpfDeltas); numDeltas > 0 && !merged &&
			ebpfDeltas[numDeltas-1].UnwindInfo == unwindInfo {
			// Deduplicate consecutive deltas with identical unwind info.
			return nil
		}
		page := addr >> support.StackDeltaPageBits
		if len(pageDescs) == 0 {
			firstPage, lastPage = page, page
			// The first page has no covering delta: report the PCs below
			// its first own delta as invalid (STACK_DELTA_INVALID).
			pageDescs = append(pageDescs, pmebpf.StackDeltaPageDesc{
				FirstPair:    0,
				FallbackInfo: uint16(support.DeltaCommandFlag | support.UnwindCommandInvalid),
			})
		} else if page != lastPage {
			closePage()
			rule, isRule := encoder.Rule(fallbackInfo)
			fallbackIndex, err := rules.encodeUnwindInfo(fallbackInfo, rule, isRule)
			if err != nil {
				return err
			}
			for p := lastPage + 1; p <= page; p++ {
				pageDescs = append(pageDescs, pmebpf.StackDeltaPageDesc{
					FirstPair:    uint32(len(ebpfDeltas)) / 2,
					FallbackInfo: fallbackIndex,
				})
			}
		}
		lastPage = page
		lastAddr = addr
		ebpfDeltas = append(ebpfDeltas, pmebpf.StackDelta{
			AddrLow:    uint16(addr),
			UnwindInfo: unwindInfo,
		})
		fallbackInfo = endInfo
		return nil
	}

	for blockIndex, block := range intervals.Blocks {
		err := encoder.ForEachDelta(block, func(delta sdtypes.MergedDelta) error {
			addr := delta.Addr
			if delta.Info.Flags&support.UnwindFlagCommand != 0 &&
				delta.Info.Param == support.UnwindCommandSignal {
				// EBPF code does a -1 fixup for return addresses.
				// To match the signal handler function injected into
				// stack, the signal handler stack delta must start one
				// byte earlier to accommodate for the ebpf fixup.
				// C-libraries will have a 'nop' inserted to make sure
				// nothing conflicts.
				addr--
			}
			if addr < lastAddr {
				// Skip before encoding to not add unused rules.
				return nil
			}
			unwindInfo, err := rules.encodeUnwindInfo(delta.Info, delta.Rule,
				delta.IsRule)
			if err != nil {
				return err
			}
			return addDelta(addr, unwindInfo, delta.EndInfo, delta.Rule.Merge != 0)
		})
		if err != nil {
			return 0, err
		}
		// Check if blocks are far apart or last block.
		// Split [block.End, nextStart) across every executable PT_LOAD | PF_X segment
		// it intersects: executable intersections wider than MinimumGap are marked
		// UNCOVERED, while non-executable holes, short alignment stubs (<= MinimumGap),
		// and trailing addresses past the last executable segment remain INVALID.
		hasNext := blockIndex+1 < len(intervals.Blocks)
		nextStart := uint64(math.MaxUint64)
		if hasNext {
			nextStart = intervals.Blocks[blockIndex+1].Start
		}
		if !hasNext || (block.End < nextStart && nextStart-block.End > sdtypes.MinimumGap) {
			invalid := uint16(support.DeltaCommandFlag | support.UnwindCommandInvalid)
			uncovered := uint16(support.DeltaCommandFlag | support.UnwindCommandUncovered)
			cur := block.End

			for _, seg := range execRanges {
				if seg.end <= cur {
					continue
				}
				if seg.start >= nextStart {
					break
				}
				if cur < seg.start {
					gapEnd := min(seg.start, nextStart)
					if err := addDelta(cur, invalid, sdtypes.UnwindInfoInvalid, false); err != nil {
						return 0, err
					}
					cur = gapEnd
				}
				if cur >= nextStart {
					break
				}
				segEnd := min(seg.end, nextStart)
				if cur < segEnd {
					command := invalid
					info := sdtypes.UnwindInfoInvalid
					if segEnd-cur > sdtypes.MinimumGap {
						command = uncovered
						info = sdtypes.UnwindInfoUncovered
					}
					if err := addDelta(cur, command, info, false); err != nil {
						return 0, err
					}
					cur = segEnd
				}
			}

			if cur < nextStart {
				if err := addDelta(cur, invalid, sdtypes.UnwindInfoInvalid, false); err != nil {
					return 0, err
				}
			}
		}
	}

	// Close the last page. FirstPair values stay relative to the start of
	// the pair region.
	closePage()

	// Make the FirstPair values absolute: see the stack delta map layout in
	// support/ebpf/types.h.
	for index := range pageDescs {
		pageDescs[index].FirstPair += uint32(1 + len(pageDescs) + len(rules.entries))
	}

	// Update data to eBPF
	numEntries, err := state.ebpf.UpdateExeIDToStackDeltas(fileID, ebpfDeltas, pageDescs,
		rules.entries, firstPage)
	if err != nil {
		return 0,
			fmt.Errorf("failed UpdateExeIDToStackDeltas for FileID %x: %v", fileID, err)
	}

	return numEntries, nil
}

// ruleTable collects the StackDeltaRule entries of a stack delta map.
type ruleTable struct {
	entries   []sdtypes.StackDeltaRule
	ruleIndex map[sdtypes.StackDeltaRule]uint16
	extIndex  map[sdtypes.UnwindInfo]uint16
}

// encodeUnwindInfo maps the given UnwindInfo to the unwind info value of a stack delta,
// adding its rule to the table if needed. See STACK_DELTA_COMMAND_FLAG for the encoding.
func (t *ruleTable) encodeUnwindInfo(info sdtypes.UnwindInfo, rule sdtypes.StackDeltaRule,
	isRule bool,
) (uint16, error) {
	if info.Flags&support.UnwindFlagCommand != 0 {
		return uint16(info.Param) | support.DeltaCommandFlag, nil
	}
	var index uint16
	var ok bool
	if isRule {
		if index, ok = t.ruleIndex[rule]; !ok {
			index = uint16(len(t.entries))
			t.ruleIndex[rule] = index
			t.entries = append(t.entries, rule)
		}
	} else if index, ok = t.extIndex[info]; !ok {
		index = uint16(len(t.entries)) | support.DeltaIndexExtendedFlag
		t.extIndex[info] = index
		t.entries = sdtypes.AppendExtRule(t.entries, info)
	}
	if len(t.entries) > support.DeltaIndexExtendedFlag {
		return 0, fmt.Errorf("too many stack delta rules (%d)", len(t.entries))
	}
	return index, nil
}

// unloadDeltas removes information that was previously added by loadDeltas from our BPF maps.
func (state *executableInfoManagerState) unloadDeltas(fileID host.FileID, numEntries uint32) error {
	if numEntries == 0 {
		// Nothing to do: no data was inserted in the first place.
		return nil
	}

	return state.ebpf.DeleteExeIDToStackDeltas(fileID)
}

// entry is the type used in the EIM executable map.
type entry struct {
	// ExecutableInfo is the public portion of the EIM entry.
	ExecutableInfo
	// fileName is a descriptive path captured on first AddOrIncRef for diagnostics.
	fileName string
	// uncoveredReported tracks whether an uncovered-gap diagnostic has already been
	// logged for this loaded FileID (protected by mgr.state mutex).
	uncoveredReported bool
	// numEntries is the size of the stack delta map, or zero if there is none.
	numEntries uint32
	// rc determines in how many processes this executable is currently loaded.
	rc uint64
}
