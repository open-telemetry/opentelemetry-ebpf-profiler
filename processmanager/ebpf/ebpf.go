// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpf // import "go.opentelemetry.io/ebpf-profiler/processmanager/ebpf"

import (
	"context"
	"errors"
	"fmt"
	"math/bits"
	"reflect"
	"sync"
	"unsafe"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/features"
	"golang.org/x/exp/constraints"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/ebpf-profiler/internal/log"
	"go.opentelemetry.io/ebpf-profiler/interpreter/interpreterconfig"

	"go.opentelemetry.io/ebpf-profiler/host"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfunsafe"
	"go.opentelemetry.io/ebpf-profiler/lpm"
	"go.opentelemetry.io/ebpf-profiler/metrics"
	sdtypes "go.opentelemetry.io/ebpf-profiler/nativeunwind/stackdeltatypes"
	"go.opentelemetry.io/ebpf-profiler/processmanager/ebpfapi"
	"go.opentelemetry.io/ebpf-profiler/rlimit"
	"go.opentelemetry.io/ebpf-profiler/support"
	"go.opentelemetry.io/ebpf-profiler/util"
)

const (
	// updatePoolWorkers decides how many background workers we spawn to
	// process map-in-map updates.
	updatePoolWorkers = 16
	// updatePoolQueueCap decides the work queue capacity of each worker.
	updatePoolQueueCap = 8
)

type ebpfMapsImpl struct {
	// Interpreter related eBPF maps
	InterpreterOffsets *cebpf.Map `name:"interpreter_offsets"`
	PerlProcs          *cebpf.Map `name:"perl_procs"`
	PyProcs            *cebpf.Map `name:"py_procs"`
	HotspotProcs       *cebpf.Map `name:"hotspot_procs"`
	PhpProcs           *cebpf.Map `name:"php_procs"`
	RubyProcs          *cebpf.Map `name:"ruby_procs"`
	V8Procs            *cebpf.Map `name:"v8_procs"`
	BeamProcs          *cebpf.Map `name:"beam_procs"`
	LuaJitProcs        *cebpf.Map `name:"luajit_procs"`
	GoProcs            *cebpf.Map `name:"go_procs"`
	ThreadContextProcs *cebpf.Map `name:"thread_context_procs"`

	// Stackdelta and process related eBPF maps
	ExeIDToStackDeltaMaps []*cebpf.Map
	ExeIDToStackDeltaMeta *cebpf.Map `name:"exe_id_to_stackdelta_meta"`
	PidPageToMappingInfo  *cebpf.Map `name:"pid_page_to_mapping_info"`
	UnwindInfoArray       *cebpf.Map `name:"unwind_info_array"`
	ReportedPIDs          *cebpf.Map `name:"reported_pids"`

	// Template used to update the inner maps of ExeIDToStackDeltaMaps
	stackdeltaInnerMapTemplate *cebpf.MapSpec

	errCounterLock sync.Mutex
	errCounter     map[metrics.MetricID]int64

	// Support for batch operations on LPM eBPF maps was only
	// introduced with Linux kernel 5.13.
	hasLPMTrieBatchOperations bool

	updateWorkers *asyncMapUpdaterPool
}

// Compile time check to make sure ebpfMapsImpl satisfies the interface .
var _ ebpfapi.EbpfHandler = &ebpfMapsImpl{}

// LoadMaps checks if the needed maps for the process manager are available
// and loads their references into a package-internal structure.
//
// It further spawns background workers for deferred map updates; the given
// context can be used to terminate them on shutdown.
func LoadMaps(ctx context.Context, interpretersConfig interpreterconfig.Config,
	maps map[string]*cebpf.Map, stackdeltaInnerMapSpec *cebpf.MapSpec) (ebpfapi.EbpfHandler, error) {
	impl := &ebpfMapsImpl{
		stackdeltaInnerMapTemplate: stackdeltaInnerMapSpec,
	}
	impl.errCounter = make(map[metrics.MetricID]int64)

	implRefVal := reflect.ValueOf(impl).Elem()
	implRefType := reflect.TypeFor[ebpfMapsImpl]()
	for i := 0; i < implRefType.NumField(); i++ {
		fieldType := implRefType.Field(i)
		nameTag, ok := fieldType.Tag.Lookup("name")
		if !ok {
			continue
		}
		mapVal, ok := maps[nameTag]
		if !ok {
			if !interpretersConfig.IsMapEnabled(nameTag) {
				continue
			}
			return nil, fmt.Errorf("map %v is not available", nameTag)
		}
		implRefVal.Field(i).Set(reflect.ValueOf(mapVal))
	}

	numBuckets := support.StackDeltaBucketLargest - support.StackDeltaBucketSmallest + 1
	impl.ExeIDToStackDeltaMaps = make([]*cebpf.Map, numBuckets)
	for i := support.StackDeltaBucketSmallest; i <= support.StackDeltaBucketLargest; i++ {
		deltasMapName := fmt.Sprintf("exe_id_to_%d_stack_deltas", i)
		deltasMap, ok := maps[deltasMapName]
		if !ok {
			return nil, fmt.Errorf("map %v is not available", deltasMapName)
		}
		impl.ExeIDToStackDeltaMaps[i-support.StackDeltaBucketSmallest] = deltasMap
	}

	if err := probeBatchOperations(cebpf.LPMTrie); err == nil {
		log.Infof("Supports LPM trie eBPF map batch operations")
		impl.hasLPMTrieBatchOperations = true
	}

	impl.updateWorkers = newAsyncMapUpdaterPool(ctx, updatePoolWorkers, updatePoolQueueCap)

	return impl, nil
}

// UpdateInterpreterOffsets adds the given moduleRanges to the eBPF map interpreterOffsets.
func (impl *ebpfMapsImpl) UpdateInterpreterOffsets(ebpfProgIndex uint16, fileID host.FileID,
	offsetRanges []util.Range,
) error {
	key, value, err := ebpfapi.InterpreterOffsetKeyValue(ebpfProgIndex, fileID, offsetRanges)
	if err != nil {
		return err
	}
	if err := impl.InterpreterOffsets.Update(unsafe.Pointer(&key), unsafe.Pointer(&value),
		cebpf.UpdateAny); err != nil {
		// TODO: Used to be log.Fatalf, revisit if needed
		return fmt.Errorf("failed to place interpreter range in map: %v", err)
	}

	return nil
}

// DeleteInterpreterOffsets removes the entry of fileID from the eBPF map interpreterOffsets.
func (impl *ebpfMapsImpl) DeleteInterpreterOffsets(fileID host.FileID) error {
	key := uint64(fileID)
	if err := impl.InterpreterOffsets.Delete(unsafe.Pointer(&key)); err != nil {
		return fmt.Errorf("failed to remove interpreter range from map: %w", err)
	}
	return nil
}

// getInterpreterTypeMap returns the eBPF map for the given typ
// or an error if typ is not supported.
func (impl *ebpfMapsImpl) getInterpreterTypeMap(typ libpf.InterpreterType) (*cebpf.Map, error) {
	switch typ {
	case libpf.Perl:
		return impl.PerlProcs, nil
	case libpf.Python:
		return impl.PyProcs, nil
	case libpf.HotSpot:
		return impl.HotspotProcs, nil
	case libpf.PHP:
		return impl.PhpProcs, nil
	case libpf.Ruby:
		return impl.RubyProcs, nil
	case libpf.V8:
		return impl.V8Procs, nil
	case libpf.BEAM:
		return impl.BeamProcs, nil
	case libpf.Go:
		return impl.GoProcs, nil
	case libpf.LuaJIT:
		return impl.LuaJitProcs, nil
	case libpf.ThreadContext:
		return impl.ThreadContextProcs, nil
	default:
		return nil, fmt.Errorf("type %d is not (yet) supported", typ)
	}
}

// UpdateProcData adds the given PID specific data to the specified interpreter data eBPF map.
func (impl *ebpfMapsImpl) UpdateProcData(typ libpf.InterpreterType, pid libpf.PID,
	data unsafe.Pointer,
) error {
	log.Debugf("Loading symbol addresses into eBPF map for PID %d type %d",
		pid, typ)
	ebpfMap, err := impl.getInterpreterTypeMap(typ)
	if err != nil {
		return err
	}

	pid32 := uint32(pid)
	if err := ebpfMap.Update(unsafe.Pointer(&pid32), data, cebpf.UpdateAny); err != nil {
		if errors.Is(err, unix.E2BIG) {
			return fmt.Errorf("no more space in map %v", typ)
		}

		return fmt.Errorf("failed to add %v info: %s", typ, err)
	}
	return nil
}

// ProcDataSize returns the value size of the interpreter data eBPF map of the given type.
func (impl *ebpfMapsImpl) ProcDataSize(typ libpf.InterpreterType) (int, error) {
	ebpfMap, err := impl.getInterpreterTypeMap(typ)
	if err != nil {
		return 0, err
	}
	return int(ebpfMap.ValueSize()), nil
}

// DeleteProcData removes the given PID specific data of the specified interpreter data eBPF map.
func (impl *ebpfMapsImpl) DeleteProcData(typ libpf.InterpreterType, pid libpf.PID) error {
	log.Debugf("Removing symbol addresses from eBPF map for PID %d type %d",
		pid, typ)
	ebpfMap, err := impl.getInterpreterTypeMap(typ)
	if err != nil {
		return err
	}

	pid32 := uint32(pid)
	if err := ebpfMap.Delete(unsafe.Pointer(&pid32)); err != nil {
		return fmt.Errorf("failed to remove info: %w", err)
	}
	return nil
}

// getPIDPage initializes a PIDPage instance.
func getPIDPage(pid libpf.PID, key uint64, length uint32) support.PIDPage {
	// pid_page_to_mapping_info is an LPM trie and expects the pid and page
	// to be in big endian format.
	return support.PIDPage{
		Pid:       bits.ReverseBytes32(uint32(pid)),
		Page:      bits.ReverseBytes64(key),
		PrefixLen: support.BitWidthPID + length,
	}
}

// getPIDPageFromPrefix initializes a PIDPage instance from a PID and lpm.Prefix.
func getPIDPageFromPrefix(pid libpf.PID, prefix lpm.Prefix) support.PIDPage {
	return getPIDPage(pid, prefix.Key, prefix.Length)
}

// UpdatePidInterpreterMapping updates the eBPF map pidPageToMappingInfo with the
// data required to call the correct interpreter unwinder for that memory region.
func (impl *ebpfMapsImpl) UpdatePidInterpreterMapping(pid libpf.PID, prefix lpm.Prefix,
	interpreterProgram uint8, fileID host.FileID, bias uint64,
) error {
	cKey := getPIDPageFromPrefix(pid, prefix)
	biasAndUnwindProgram, err := support.EncodeBiasAndUnwindProgram(bias, interpreterProgram)
	if err != nil {
		return err
	}

	cValue := support.PIDPageMappingInfo{
		File_id:                 uint64(fileID),
		Bias_and_unwind_program: biasAndUnwindProgram,
	}

	return impl.PidPageToMappingInfo.Update(unsafe.Pointer(&cKey), unsafe.Pointer(&cValue),
		cebpf.UpdateNoExist)
}

// DeletePidInterpreterMapping removes the element specified by pid, prefix and a corresponding
// mapping size from the eBPF map pidPageToMappingInfo. It is normally used when an
// interpreter process dies or a region that formerly required interpreter-based unwinding is no
// longer needed.
func (impl *ebpfMapsImpl) DeletePidInterpreterMapping(pid libpf.PID, prefix lpm.Prefix) error {
	cKey := getPIDPageFromPrefix(pid, prefix)
	return impl.PidPageToMappingInfo.Delete(unsafe.Pointer(&cKey))
}

// trackMapError is a wrapper to report issues with changes to eBPF maps.
func (impl *ebpfMapsImpl) trackMapError(id metrics.MetricID, err error) error {
	if err != nil {
		impl.errCounterLock.Lock()
		impl.errCounter[id]++
		impl.errCounterLock.Unlock()
	}
	return err
}

// CollectMetrics returns gathered errors for changes to eBPF maps.
func (impl *ebpfMapsImpl) CollectMetrics() []metrics.Metric {
	impl.errCounterLock.Lock()
	defer impl.errCounterLock.Unlock()

	counts := make([]metrics.Metric, 0, 7)
	for id, value := range impl.errCounter {
		counts = append(counts, metrics.Metric{
			ID:    id,
			Value: metrics.MetricValue(value),
		})
		// As we don't want to report metrics with zero values on the next call,
		// we delete the entries from the map instead of just resetting them.
		delete(impl.errCounter, id)
	}

	return counts
}

// poolPIDPage caches reusable heap-allocated PIDPage instances
// to avoid excessive heap allocations.
var poolPIDPage = sync.Pool{
	New: func() any {
		return new(support.PIDPage)
	},
}

// getPIDPagePooled returns a heap-allocated and initialized PIDPage instance.
// After usage, put the instance back into the pool with poolPIDPage.Put().
func getPIDPagePooled(pid libpf.PID, prefix lpm.Prefix) *support.PIDPage {
	cPIDPage := poolPIDPage.Get().(*support.PIDPage)
	*cPIDPage = getPIDPageFromPrefix(pid, prefix)
	return cPIDPage
}

// poolPIDPageMappingInfo caches reusable heap-allocated PIDPageMappingInfo instances
// to avoid excessive heap allocations.
var poolPIDPageMappingInfo = sync.Pool{
	New: func() any {
		return new(support.PIDPageMappingInfo)
	},
}

// getPIDPageMappingInfo returns a heap-allocated and initialized PIDPageMappingInfo instance.
// After usage, put the instance back into the pool with poolPIDPageMappingInfo.Put().
func getPIDPageMappingInfo(fileID, biasAndUnwindProgram uint64) *support.PIDPageMappingInfo {
	cInfo := poolPIDPageMappingInfo.Get().(*support.PIDPageMappingInfo)
	cInfo.File_id = fileID
	cInfo.Bias_and_unwind_program = biasAndUnwindProgram

	return cInfo
}

// probeMapOperations tests if the BPF syscall supports operations by running a supplied closure.
// It returns nil if batch operations are supported for mapType or an error otherwise.
func probeMapOperations[T constraints.Unsigned](mapType cebpf.MapType, probe func(*cebpf.Map, ptrCastMarshaler[T], ptrCastMarshaler[uint64]) error) error {
	restoreRlimit, err := rlimit.MaximizeMemlock()
	if err != nil {
		// In environment like github action runners, we can not adjust rlimit.
		// Therefore we just return false here and do not use batch operations.
		return fmt.Errorf("failed to adjust rlimit: %w", err)
	}
	defer restoreRlimit()

	updates := 5
	mapSpec := &cebpf.MapSpec{
		Type:       mapType,
		KeySize:    8,
		ValueSize:  8,
		MaxEntries: uint32(updates),
		Flags:      features.BPF_F_NO_PREALLOC,
	}

	if mapType == cebpf.Array {
		// KeySize for Array maps always needs to be 4.
		mapSpec.KeySize = 4
		// Array maps are always preallocated.
		mapSpec.Flags = 0
	}

	probeMap, err := cebpf.NewMap(mapSpec)
	if err != nil {
		return fmt.Errorf("failed to create %s map for batch probing: %v",
			mapType, err)
	}
	defer probeMap.Close()

	return probe(probeMap, generateSlice[T](updates), generateSlice[uint64](updates))
}

// probeBatchOperationsInner is the inner check to be used by probeBatchOperations.
func probeBatchOperationsInner[T constraints.Unsigned](probeMap *cebpf.Map, keys ptrCastMarshaler[T], values ptrCastMarshaler[uint64]) error {
	n, err := probeMap.BatchUpdate(keys, values, nil)
	if err != nil {
		// Older kernel do not support batch operations on maps.
		// This is just fine and we return here.
		return err
	}
	if n != len(keys) {
		return fmt.Errorf("unexpected batch update return: expected %d but got %d",
			len(keys), n)
	}

	// Remove the probe entries from the map.
	m, err := probeMap.BatchDelete(keys, nil)
	if err != nil {
		return err
	}
	if m != len(keys) {
		return fmt.Errorf("unexpected batch delete return: expected %d but got %d",
			len(keys), m)
	}
	return nil
}

// probeBatchOperations tests if the BPF syscall supports batch update and delete operations.
// It returns nil if batch operations are supported for mapType or an error otherwise.
func probeBatchOperations(mapType cebpf.MapType) error {
	if mapType == cebpf.Array {
		return probeMapOperations(mapType, probeBatchOperationsInner[uint32])
	}

	return probeMapOperations(mapType, probeBatchOperationsInner[uint64])
}

// SupportsLPMTrieBatchOperations returns true if the kernel supports eBPF batch operations
// on LPM trie maps.
func (impl *ebpfMapsImpl) SupportsLPMTrieBatchOperations() bool {
	return impl.hasLPMTrieBatchOperations
}

// getMapID returns the mapID number to use for given number of stack deltas.
func getMapID(numDeltas uint32) (uint16, error) {
	significantBits := 32 - bits.LeadingZeros32(numDeltas)
	if significantBits <= support.StackDeltaBucketSmallest {
		return support.StackDeltaBucketSmallest, nil
	}
	if significantBits > support.StackDeltaBucketLargest {
		return 0, fmt.Errorf("no map available for %d stack deltas", numDeltas)
	}
	return uint16(significantBits), nil
}

// getOuterMap is a helper function to select the correct outer map for
// storing the stack deltas based on the mapID.
func (impl *ebpfMapsImpl) getOuterMap(mapID uint16) *cebpf.Map {
	if mapID < support.StackDeltaBucketSmallest ||
		mapID > support.StackDeltaBucketLargest {
		return nil
	}
	return impl.ExeIDToStackDeltaMaps[mapID-support.StackDeltaBucketSmallest]
}

// RemoveReportedPID removes a PID from the reported_pids eBPF map. The kernel component will
// place a PID in this map before it reports it to Go for further processing.
func (impl *ebpfMapsImpl) RemoveReportedPID(pid libpf.PID) {
	key := uint32(pid)
	_ = impl.ReportedPIDs.Delete(unsafe.Pointer(&key))
}

// UpdateUnwindInfo writes UnwindInfo into the unwind info array at the given index
func (impl *ebpfMapsImpl) UpdateUnwindInfo(index uint16, value sdtypes.UnwindInfo) error {
	if uint32(index) >= impl.UnwindInfoArray.MaxEntries() {
		return fmt.Errorf("unwind info array full (%d/%d items)",
			index, impl.UnwindInfoArray.MaxEntries())
	}
	key := uint32(index)
	return impl.trackMapError(metrics.IDUnwindInfoArrayUpdate,
		impl.UnwindInfoArray.Update(unsafe.Pointer(&key), unsafe.Pointer(&value),
			cebpf.UpdateAny))
}

// Compile-time assertions that a flat delta list is byte-identical to
// StackDeltaPair entries, so it can be reinterpreted as pairs without a copy.
var (
	_ = [1]struct{}{}[unsafe.Sizeof(support.StackDeltaPair{})/(2*unsafe.Sizeof(support.StackDelta{}))-1]
	_ = [1]struct{}{}[unsafe.Offsetof(support.StackDeltaPair{}.First)]
	_ = [1]struct{}{}[unsafe.Offsetof(support.StackDeltaPair{}.Second)/unsafe.Sizeof(support.StackDelta{})-1]
	_ = [1]struct{}{}[unsafe.Offsetof(support.StackDelta{}.AddrLow)]
	_ = [1]struct{}{}[unsafe.Offsetof(support.StackDelta{}.UnwindInfo)/2-1]
)

// UpdateExeIDToStackDeltas creates a nested map for fileID in the eBPF map exeIDTostack_deltas,
// inserts the page descriptors followed by the stack delta pairs into it, and updates the
// exe_id_to_stackdelta_meta map routing lookups to the nested map. Returns mapID or error.
func (impl *ebpfMapsImpl) UpdateExeIDToStackDeltas(fileID host.FileID,
	deltas []ebpfapi.StackDelta, pageDescs []ebpfapi.StackDeltaPageDesc,
	firstPage uint64,
) (mapID uint16, err error) {
	numEntries := len(pageDescs) + (len(deltas)+1)/2
	mapID, err = getMapID(uint32(numEntries))
	if err != nil {
		return 0, err
	}
	outerMap := impl.getOuterMap(mapID)

	restoreRlimit, err := rlimit.MaximizeMemlock()
	if err != nil {
		return 0, fmt.Errorf("failed to increase rlimit: %v", err)
	}
	defer restoreRlimit()

	innerMapSpec := impl.stackdeltaInnerMapTemplate.Copy()
	// Set the name of the inner map for easier debugging and
	// set the MaxEntries depending on mapID.
	innerMapSpec.Name = fmt.Sprintf("exe_id_to_%d_stack_deltas_inner", mapID)
	innerMapSpec.MaxEntries = 1 << mapID

	innerMap, err := cebpf.NewMap(innerMapSpec)
	if err != nil {
		return 0, fmt.Errorf("failed to create inner map: %v", err)
	}
	defer func() {
		if closeErr := innerMap.Close(); closeErr != nil {
			log.Errorf("Failed to close FD of inner map for 0x%x: %v", fileID, closeErr)
		}
	}()

	// We continue updating the inner map after enqueueing the update to the
	// outer map. Both the async update pool and our code below need an open
	// file descriptor to work, and we don't know which will complete first.
	// We thus clone the FD, transfer ownership of the clone to the update
	// pool and continue using our original FD whose lifetime is now no longer
	// tied to the FD used in the updater pool.
	innerMapCloned, err := innerMap.Clone()
	if err != nil {
		return 0, fmt.Errorf("failed to clone inner map: %v", err)
	}

	if err = impl.updateWorkers.EnqueueUpdate(outerMap, fileID, innerMapCloned); err != nil {
		return 0, err
	}
	defer func() {
		if err != nil {
			impl.updateWorkers.EnqueueUpdate(outerMap, fileID, nil)
		}
	}()

	// Write the page descriptors first, then the stack delta pairs. The
	// compile-time assertions above let the flat delta list be reinterpreted
	// as pairs without a copy; only a final odd delta needs its own update.
	numPages := len(pageDescs)
	if bulkPairs := len(deltas) / 2; bulkPairs > 0 {
		pairs := unsafe.Slice(
			(*support.StackDeltaPair)(unsafe.Pointer(unsafe.SliceData(deltas))), bulkPairs)
		pairKeys := make([]uint32, bulkPairs)
		for index := range pairKeys {
			pairKeys[index] = uint32(numPages + index)
		}
		_, err = innerMap.BatchUpdate(
			ptrCastMarshaler[uint32](pairKeys),
			ptrCastMarshaler[support.StackDeltaPair](pairs),
			&cebpf.BatchOptions{Flags: uint64(cebpf.UpdateAny)})
		if err != nil {
			return 0, impl.trackMapError(metrics.IDExeIDToStackDeltasBatchUpdate,
				fmt.Errorf("failed to batch insert %d elements for 0x%x "+
					"into exeIDTostack_deltas: %v",
					bulkPairs, fileID, err))
		}
	}
	if len(deltas)%2 == 1 {
		tailKey := uint32(numPages + len(deltas)/2)
		lastDelta := deltas[len(deltas)-1]
		tailPair := support.StackDeltaPair{First: lastDelta, Second: lastDelta}
		if err = innerMap.Update(unsafe.Pointer(&tailKey), unsafe.Pointer(&tailPair),
			cebpf.UpdateAny); err != nil {
			return 0, impl.trackMapError(metrics.IDExeIDToStackDeltasUpdate,
				fmt.Errorf("failed to insert the last stack delta for 0x%x "+
					"into exeIDTostack_deltas: %v", fileID, err))
		}
	}

	descKeys := make([]uint32, len(pageDescs))
	for index := range pageDescs {
		descKeys[index] = uint32(index)
	}
	_, err = innerMap.BatchUpdate(
		ptrCastMarshaler[uint32](descKeys),
		ptrCastMarshaler[support.StackDeltaPageDesc](pageDescs),
		&cebpf.BatchOptions{Flags: uint64(cebpf.UpdateAny)})
	if err != nil {
		return 0, impl.trackMapError(metrics.IDExeIDToStackDeltasBatchUpdate,
			fmt.Errorf("failed to batch insert %d page descriptors for 0x%x "+
				"into exeIDTostack_deltas: %v",
				len(pageDescs), fileID, err))
	}

	meta := support.StackDeltaMeta{
		FirstPage: uint32(firstPage),
		NumPages:  uint32(len(pageDescs)),
		MapID:     uint32(mapID),
	}
	if err = impl.ExeIDToStackDeltaMeta.Update(unsafe.Pointer(&fileID), unsafe.Pointer(&meta),
		cebpf.UpdateAny); err != nil {
		return 0, impl.trackMapError(metrics.IDExeIDToStackDeltaMetaUpdate,
			fmt.Errorf("failed to insert stack delta meta for 0x%x: %v", fileID, err))
	}

	return mapID, nil
}

// DeleteExeIDToStackDeltas removes all eBPF stack delta entries for given fileID and mapID number.
func (impl *ebpfMapsImpl) DeleteExeIDToStackDeltas(fileID host.FileID, mapID uint16) error {
	outerMap := impl.getOuterMap(mapID)
	if outerMap == nil {
		return fmt.Errorf("invalid mapID %d", mapID)
	}

	// Remove the metadata first so ebpf will not see an inconsistent state.
	if err := impl.ExeIDToStackDeltaMeta.Delete(unsafe.Pointer(&fileID)); err != nil &&
		!errors.Is(err, cebpf.ErrKeyNotExist) {
		return impl.trackMapError(metrics.IDExeIDToStackDeltaMetaDelete, err)
	}

	// Deleting the entry from the outer maps deletes also the entries of the inner
	// map associated with this outer key.
	impl.updateWorkers.EnqueueUpdate(outerMap, fileID, nil)

	return nil
}

// UpdatePidPageMappingInfo updates the pid and page combination with a corresponding fileID and
// bias as value to the eBPF map pid_page_to_mapping_info.
// Given a PID and a virtual address, the native unwinder can perform one lookup and obtain both
// the fileID of the text section that is mapped at this virtual address, and the offset into the
// text section that this page can be found at on disk.
func (impl *ebpfMapsImpl) UpdatePidPageMappingInfo(pid libpf.PID, prefix lpm.Prefix,
	fileID, bias uint64,
) error {
	biasAndUnwindProgram, err := support.EncodeBiasAndUnwindProgram(bias, support.ProgUnwindNative)
	if err != nil {
		return err
	}

	cKey := getPIDPagePooled(pid, prefix)
	defer poolPIDPage.Put(cKey)

	cValue := getPIDPageMappingInfo(fileID, biasAndUnwindProgram)
	defer poolPIDPageMappingInfo.Put(cValue)

	return impl.trackMapError(metrics.IDPidPageToMappingInfoUpdate,
		impl.PidPageToMappingInfo.Update(unsafe.Pointer(cKey), unsafe.Pointer(cValue),
			cebpf.UpdateAny))
}

// DeletePidPageMappingInfo removes the elements specified by prefixes from eBPF map
// pid_page_to_mapping_info and returns the number of elements removed.
func (impl *ebpfMapsImpl) DeletePidPageMappingInfo(pid libpf.PID, prefixes []lpm.Prefix) (uint64,
	error,
) {
	if impl.hasLPMTrieBatchOperations {
		deleted, err := impl.DeletePidPageMappingInfoBatch(pid, prefixes)
		if err != nil {
			// BatchDelete may return early and not run to completion. If that happens,
			// fall back to a single Delete pass to avoid leaking map entries.
			deleted2, _ := impl.DeletePidPageMappingInfoSingle(pid, prefixes)
			return (deleted + deleted2), err
		}
		return deleted, nil
	}
	return impl.DeletePidPageMappingInfoSingle(pid, prefixes)
}

func (impl *ebpfMapsImpl) DeletePidPageMappingInfoSingle(pid libpf.PID, prefixes []lpm.Prefix) (uint64,
	error,
) {
	cKey := &support.PIDPage{}
	var deleted uint64
	var combinedErrors error
	for _, prefix := range prefixes {
		*cKey = getPIDPageFromPrefix(pid, prefix)
		if err := impl.PidPageToMappingInfo.Delete(unsafe.Pointer(cKey)); err != nil {
			_ = impl.trackMapError(metrics.IDPidPageToMappingInfoDelete, err)
			combinedErrors = errors.Join(combinedErrors, err)
			continue
		}
		deleted++
	}
	return deleted, combinedErrors
}

func (impl *ebpfMapsImpl) DeletePidPageMappingInfoBatch(pid libpf.PID, prefixes []lpm.Prefix) (uint64,
	error,
) {
	// Prepare all keys based on the given prefixes.
	cKeys := make([]support.PIDPage, 0, len(prefixes))
	for _, prefix := range prefixes {
		cKeys = append(cKeys, getPIDPageFromPrefix(pid, prefix))
	}

	deleted, err := impl.PidPageToMappingInfo.BatchDelete(
		ptrCastMarshaler[support.PIDPage](cKeys), nil)

	// BatchDelete returns a count of deleted entries, so this should never happen.
	if deleted < 0 {
		err = errors.Join(err, fmt.Errorf("negative batch delete count: %d", deleted))
		deleted = 0
	}
	return uint64(deleted), impl.trackMapError(metrics.IDPidPageToMappingInfoBatchDelete, err)
}

// LookupPidPageInformation returns the fileID and bias for a given pid and page combination from
// the eBPF map pid_page_to_mapping_info.
// So far this function is used only in tests.
func (impl *ebpfMapsImpl) LookupPidPageInformation(pid libpf.PID, page uint64) (host.FileID,
	uint64, error,
) {
	cKey := getPIDPage(pid, page, support.BitWidthPage)
	cValue := support.PIDPageMappingInfo{}
	if err := impl.PidPageToMappingInfo.Lookup(unsafe.Pointer(&cKey),
		unsafe.Pointer(&cValue)); err != nil {
		return host.FileID(0), 0, fmt.Errorf("failed to lookup page 0x%x for PID %d: %v",
			page, pid, err)
	}
	bias, _ := support.DecodeBiasAndUnwindProgram(cValue.Bias_and_unwind_program)
	return host.FileID(cValue.File_id), bias, nil
}

// ptrCastMarshaler is a small wrapper type intended to be used with cilium's BatchUpdate and
// BackDelete functions.
//
// Usually cilium will send any slice passed to these functions through the standard library's
// binary.Write function. This not only uses reflection to inspect every single item in the slice,
// but also results in an avoidable copy.
//
// However, before cilium does this, it checks whether the type defines custom marshaling logic
// using the BinaryMarshaler interface. This type implements that interface and simply does an
// unsafe pointer cast, avoiding the reflection and allocation overhead entirely.
//
// Other than binary.Write this type does *NOT* perform *ANY* sanity checks. Users need to ensure
// that their T only contains primitive types, aliases of primitive types, or structs of them.
// Using a T that contains high-level Go types like slices, maps or pointers is undefined behavior.
type ptrCastMarshaler[T any] []T

func (r ptrCastMarshaler[T]) MarshalBinary() (data []byte, err error) {
	return pfunsafe.FromSlice(r), nil
}

// generateSlice returns a slice of type T and populates every value with its index.
func generateSlice[T constraints.Unsigned](num int) ptrCastMarshaler[T] {
	keys := make([]T, num)
	for k := range keys {
		keys[k] = T(k)
	}
	return keys
}
