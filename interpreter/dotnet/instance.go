// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package dotnet // import "go.opentelemetry.io/ebpf-profiler/interpreter/dotnet"

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"go.opentelemetry.io/ebpf-profiler/internal/log"

	"github.com/elastic/go-freelru"

	"go.opentelemetry.io/ebpf-profiler/host"
	"go.opentelemetry.io/ebpf-profiler/interpreter"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/lpm"
	"go.opentelemetry.io/ebpf-profiler/metrics"
	npsr "go.opentelemetry.io/ebpf-profiler/nopanicslicereader"
	"go.opentelemetry.io/ebpf-profiler/process"
	"go.opentelemetry.io/ebpf-profiler/remotememory"
	"go.opentelemetry.io/ebpf-profiler/reporter"
	"go.opentelemetry.io/ebpf-profiler/successfailurecounter"
	"go.opentelemetry.io/ebpf-profiler/util"
)

// dotnet internal constants which have not changed through the current
// git repository life time, and are unlikely to change.
const (
	// MethodDesc's method classification as defined in:
	// https://github.com/dotnet/runtime/blob/v7.0.15/src/coreclr/vm/method.hpp#L93
	mcIL = iota
	mcFCall
	mcNDirect
	mcEEImpl
	mcArray
	mcInstantiated
	mcComInterop
	mcDynamic
	mdcClassificationMask = 7

	// enum RangeSectionFlags
	// https://github.com/dotnet/runtime/blob/v7.0.15/src/coreclr/vm/codeman.h#L628
	rangeSectionCodeHeap = 2
	// https://github.com/dotnet/runtime/blob/v8.0.4/src/coreclr/vm/codeman.h#L664
	rangeSectionRangelist = 4
)

var methodClassficationName = []string{
	mcIL:           "method",
	mcFCall:        "fcall",
	mcNDirect:      "ndirect",
	mcEEImpl:       "eeimpl",
	mcArray:        "array",
	mcInstantiated: "instantiated",
	mcComInterop:   "cominterop",
	mcDynamic:      "dynamic",
}

// non-JIT code / stub types. The values are internal to us, and the runtime's
// StubCodeBlockKind is mapped to these with the dotnet*StubKinds tables.
const (
	codeStubUnknown = iota
	codeStubJump
	codeStubPrecode
	codeStubDynamicHelper
	codeStubStubPrecode
	codeStubFixupPrecode
	codeStubVirtualCallDispatch
	codeStubVirtualCallResolve
	codeStubVirtualCallLookup
	codeStubVirtualCallVtable
	codeStubLink
	codeStubThunkHeap
	codeStubDelegateInvoke
	codeStubVirtualCallCacheEntry
	codeStubCallCounting
	codeStubWrapper
	codeStubShuffleThunk

	// synthetic entries
	codeDynamic
	codeReadyToRun

	// keep these in sync with the dotnet_tracer.c
	codeJIT      = 0x1f
	codeFlagLeaf = 0x80

	// stubKindLast is the last valid StubCodeBlockKind (STUB_CODE_BLOCK_LAST). The JIT
	// code header has this instead of a pointer for stubs.
	stubKindLast = 0xf
)

var codeName = []string{
	codeStubUnknown:             "unknown",
	codeStubJump:                "jump",
	codeStubPrecode:             "precode",
	codeStubDynamicHelper:       "dynamic helper",
	codeStubStubPrecode:         "stub precode",
	codeStubFixupPrecode:        "fixup precode",
	codeStubVirtualCallDispatch: "VC/dispatch",
	codeStubVirtualCallResolve:  "VC/resolve",
	codeStubVirtualCallLookup:   "VC/lookup",
	codeStubVirtualCallVtable:   "VC/vtable",

	codeStubLink:                  "link",
	codeStubThunkHeap:             "thunk",
	codeStubDelegateInvoke:        "delegate",
	codeStubVirtualCallCacheEntry: "VC/cache",
	codeStubCallCounting:          "call counting",
	codeStubWrapper:               "wrapper",
	codeStubShuffleThunk:          "shuffle thunk",
	codeDynamic:                   "dynamic",
}

// dotnet8StubKinds maps the dotnet8-10 enum StubCodeBlockKind to our stub types.
// https://github.com/dotnet/runtime/blob/v8.0.4/src/coreclr/vm/codeman.h#L97
var dotnet8StubKinds = []uint{
	1: codeStubJump,
	2: codeStubPrecode,
	3: codeStubDynamicHelper,
	4: codeStubStubPrecode,
	5: codeStubFixupPrecode,
	6: codeStubVirtualCallDispatch,
	7: codeStubVirtualCallResolve,
	8: codeStubVirtualCallLookup,
	9: codeStubVirtualCallVtable,
}

// dotnet11StubKinds maps the renumbered dotnet11 enum StubCodeBlockKind to our stub types.
// https://github.com/dotnet/runtime/blob/v11.0.1/src/coreclr/vm/codeman.h#L97
var dotnet11StubKinds = []uint{
	1:   codeStubJump,
	2:   codeStubDynamicHelper,
	3:   codeStubStubPrecode,
	4:   codeStubFixupPrecode,
	5:   codeStubVirtualCallDispatch,
	6:   codeStubVirtualCallResolve,
	7:   codeStubVirtualCallLookup,
	8:   codeStubVirtualCallVtable,
	9:   codeStubCallCounting,
	0xa: codeStubWrapper,
	0xb: codeStubShuffleThunk,
}

var stubFrameName = func() []libpf.String {
	names := make([]libpf.String, len(codeName))
	for codeType, name := range codeName {
		names[codeType] = libpf.Intern("[stub: " + name + "]")
	}
	return names
}()

// stubDynamicFrameName is the fallback frame name for dynamic methods whose
// friendly name cannot be resolved.
var stubDynamicFrameName = stubFrameName[codeDynamic]

// dotnetMapping reflects mapping of PE file to process.
type dotnetMapping struct {
	start, end uint64
	info       *peInfo
}

// stringsHeapEntry is the value stored in dotnetInstance.stringsHeapAddrByPE.
// addr is the absolute process address of the PE's #Strings heap. gen is the
// SynchronizeMappings generation at which addr was last written, used to detect
// and prune entries for PEs that are no longer mapped.
type stringsHeapEntry struct {
	addr uint64
	gen  uint64
}

// dotnetRangeSection reflects the set of lpm prefixes for one range section.
type dotnetRangeSection struct {
	prefixes []lpm.Prefix
}

// rangeWalker carries per-walk state for walking a
// RangeSectionMap/RangeSectionList/RangeList. It deduplicates every pointer
// touched during the walk so that aliased or cyclic structures cannot cause
// exponential traversal or infinite loops.
type rangeWalker struct {
	// seenAddress records every address visited while walking: map levels,
	// fragment lists and RangeSections all live in the same address space, so
	// seeing the same address in any context means it was already processed.
	seenAddress map[libpf.Address]libpf.Void
}

// maxRangeSectionWalkNodes caps the number of distinct addresses that a
// single RangeSectionMap/RangeSectionList/RangeList walk may visit. A
// legitimate .NET process will never come close to this limit; it exists
// to bound memory growth when the target's in-memory structures are
// corrupt or adversarially crafted.
const maxRangeSectionWalkNodes = 1 << 20

// markSeen records addr and reports whether it is newly seen (true) or was
// already visited (false). It returns an error when the walk has exceeded
// maxRangeSectionWalkNodes, preventing unbounded memory growth on corrupt or
// adversarially crafted target structures.
func (w *rangeWalker) markSeen(addr libpf.Address) (bool, error) {
	if _, ok := w.seenAddress[addr]; ok {
		return false, nil
	}
	if len(w.seenAddress) >= maxRangeSectionWalkNodes {
		return false, fmt.Errorf("range walk exceeded %d-node limit", maxRangeSectionWalkNodes)
	}
	w.seenAddress[addr] = libpf.Void{}
	return true, nil
}

type dotnetInstance struct {
	interpreter.InstanceStubs

	// Symbolization metrics
	successCount atomic.Uint64
	failCount    atomic.Uint64

	// d is the interpreter data from dotnet (shared between processes)
	d *dotnetData
	// rm is used to access the remote process memory
	rm remotememory.RemoteMemory
	// bias is the ELF DSO load bias
	bias libpf.Address

	// Internal class instance pointers
	codeRangeListPtr                 libpf.Address
	precodeStubManagerPtr            libpf.Address
	stubLinkStubManagerPtr           libpf.Address
	thunkHeapStubManagerPtr          libpf.Address
	delegateInvokeStubManagerPtr     libpf.Address
	virtualCallStubManagerManagerPtr libpf.Address

	// mu guards mappings, stringsHeapAddrByPE and moduleToPEInfo against the
	// SynchronizeMappings <> Symbolize race. SynchronizeMappings runs on the
	// processPIDEvents goroutine without pm.mu held, while Symbolize runs under
	// pm.mu - so the two paths are concurrent and would otherwise race on map
	// writes (a fatal runtime panic) and slice rewrites. Symbolize takes RLock;
	// SynchronizeMappings takes Lock.
	mu sync.RWMutex

	// mappings contains the PE mappings to process memory space. Multiple individual
	// consecutive process.RawMappings may be merged to one mapping per PE file.
	mappings []dotnetMapping

	ranges map[libpf.Address]dotnetRangeSection

	// moduleToPEInfo maps Module* to it's peInfo. Since a dotnet instance will have
	// limited number of PE files mapped in, this is a map instead of a LRU.
	moduleToPEInfo map[libpf.Address]*peInfo

	// stringsHeapAddrByPE maps a PE's content hash (its peInfoCache key) to the absolute
	// process address of its #Strings heap in this process. The map is allocated
	// once and reused across SynchronizeMappings calls: each entry is stamped
	// with syncGen on touch, and entries not stamped this run are pruned. This
	// avoids allocating a fresh map per sync, which fires often even when the
	// set of loaded DLLs is stable.
	stringsHeapAddrByPE map[peHash]stringsHeapEntry

	// syncGen is incremented on every SynchronizeMappings call. Entries in
	// stringsHeapAddrByPE carry the generation at which they were last written;
	// any entry whose gen != syncGen at the end of the sync is stale.
	syncGen uint64

	addrToMethod *freelru.LRU[libpf.Address, *dotnetMethod]
}

// appendStubFrame appends a stub frame of given type
func (i *dotnetInstance) appendStubFrame(frames *libpf.Frames, codeType uint) {
	frames.Append(&libpf.Frame{
		Type:         libpf.DotnetFrame,
		FunctionName: stubFrameName[codeType],
	})
}

// addRange inserts a known memory mapping along with the needed data of it to ebpf maps
func (i *dotnetInstance) addRange(ebpf interpreter.EbpfHandler, pid libpf.PID,
	lowAddress, highAddress, mapBase libpf.Address, stubTypeOrHdrMap uint64,
) {
	// Inform the unwinder about this range
	prefixes, err := lpm.CalculatePrefixList(uint64(lowAddress), uint64(highAddress))
	if err != nil {
		log.Debugf("Failed to calculate lpm: %v", err)
		return
	}

	// Known stub types that have no stack frame
	switch stubTypeOrHdrMap {
	case codeStubPrecode, codeStubFixupPrecode, codeStubLink, codeStubThunkHeap,
		codeStubDelegateInvoke, codeStubVirtualCallVtable, codeStubCallCounting:
		stubTypeOrHdrMap |= codeFlagLeaf
	}

	unwinder := i.d.Get().codeMap.unwinder
	var rs dotnetRangeSection
	for _, prefix := range prefixes {
		err := ebpf.UpdatePidInterpreterMapping(pid, prefix, unwinder,
			host.FileID(stubTypeOrHdrMap), uint64(mapBase))
		if err != nil {
			log.Debugf("Failed to update interpreter mapping: %v", err)
			continue
		}
		rs.prefixes = append(rs.prefixes, prefix)
	}
	i.ranges[lowAddress] = rs
}

func (i *dotnetInstance) Detach(ebpf interpreter.EbpfHandler, pid libpf.PID) error {
	i.mu.Lock()
	defer i.mu.Unlock()

	failed := 0
	for _, rs := range i.ranges {
		for _, prefix := range rs.prefixes {
			if err := ebpf.DeletePidInterpreterMapping(pid, prefix); err != nil {
				log.Debugf("Failed to remove page 0x%x/%d for PID %d: %v",
					prefix.Key, prefix.Length, pid, err)
				failed++
			}
		}
	}
	if failed > 0 {
		return fmt.Errorf("failed to remove %d pages of dotnetInstance from PID %d",
			failed, pid)
	}
	return nil
}

// walkRangeList processes stub ranges from a RangeList
func (i *dotnetInstance) walkRangeList(ebpf interpreter.EbpfHandler, pid libpf.PID,
	headPtr libpf.Address, codeType uint,
) {
	// This hardcodes the layout of RangeList, Range and RangeListBlock from
	// https://github.com/dotnet/runtime/blob/v7.0.15/src/coreclr/inc/utilcode.h#L3556-L3579
	const numRangesInBlock = 10
	const rangeSize = 3 * 8
	blockSize := uint(numRangesInBlock*rangeSize + 8)
	block := make([]byte, blockSize)

	flagLeaf := uint(0)
	stubName := codeName[codeType]
	log.Debugf("Found %s stub range list head at %x", stubName, headPtr)
	blockNum := 0
	w := &rangeWalker{seenAddress: make(map[libpf.Address]libpf.Void)}
	for blockPtr := headPtr + 0x8; blockPtr != 0; blockNum++ {
		fresh, err := w.markSeen(blockPtr)
		if err != nil {
			return
		}
		if !fresh {
			return
		}
		if err := i.rm.Read(blockPtr, block); err != nil {
			log.Debugf("Failed to read %s stub range block %d: %v",
				stubName, blockNum, err)
			return
		}
		for index := range uint(numRangesInBlock) {
			startAddr := npsr.Ptr(block, index*rangeSize)
			endAddr := npsr.Ptr(block, index*rangeSize+8)
			id := npsr.Ptr(block, index*rangeSize+16)
			if startAddr == 0 || endAddr == 0 || id == 0 {
				return
			}
			if _, ok := i.ranges[startAddr]; ok {
				continue
			}
			log.Debugf("pid %d: %s: %d/%d: rangeList %x-%x id %x",
				pid, stubName, blockNum, index, startAddr, endAddr, id)
			i.addRange(ebpf, pid, startAddr, endAddr, startAddr, uint64(codeType|flagLeaf))
		}
		blockPtr = npsr.Ptr(block, numRangesInBlock*rangeSize)
	}
}

// addRangeSection processes a RangeSection structure and calls addRange as needed
func (i *dotnetInstance) addRangeSection(ebpf interpreter.EbpfHandler, pid libpf.PID,
	rangeSection []byte) error {
	// Extract interesting fields
	vms := &i.d.Get().Types
	lowAddress := npsr.Ptr(rangeSection, vms.RangeSection.RangeBegin)
	highAddress := npsr.Ptr(rangeSection, vms.RangeSection.RangeEndOpen)
	flags := npsr.Uint32(rangeSection, vms.RangeSection.Flags)
	if _, ok := i.ranges[lowAddress]; ok {
		return nil
	}

	// Check for stub RangeList (dotnet8+)
	if vms.RangeSection.RangeList != 0 && flags&rangeSectionRangelist != 0 {
		rangeListPtr := npsr.Ptr(rangeSection, vms.RangeSection.RangeList)
		stubKind := i.rm.Uint32(rangeListPtr +
			libpf.Address(vms.CodeRangeMapRangeList.RangeListType))
		log.Debugf("%x-%x flags:%x  rangeListPtr %#x, type %d",
			lowAddress, highAddress, flags,
			rangeListPtr, stubKind)
		i.addRange(ebpf, pid, lowAddress, highAddress, lowAddress, uint64(i.d.Get().stubType(stubKind)))
	}

	// Determine and parse the heapListOrZapModule content
	// https://github.com/dotnet/runtime/blob/v7.0.15/src/coreclr/vm/codeman.h#L640-L645
	if flags&rangeSectionCodeHeap != 0 {
		// heapListOrZapModule points to a heap list
		heapList := make([]byte, vms.CodeHeapListNode.SizeOf)
		heapListPtr := npsr.Ptr(rangeSection, vms.RangeSection.HeapList)

		if err := i.rm.Read(heapListPtr, heapList); err != nil {
			log.Debugf("Failed to read heapList at %#x", heapListPtr)
			return err
		}
		mapBase := npsr.Ptr(heapList, vms.CodeHeapListNode.MapBase)
		hdrMap := npsr.Ptr(heapList, vms.CodeHeapListNode.HeaderMap)
		heapListPtr = npsr.Ptr(heapList, vms.CodeHeapListNode.Next)
		heapStart := npsr.Ptr(heapList, vms.CodeHeapListNode.StartAddress)
		heapEnd := npsr.Ptr(heapList, vms.CodeHeapListNode.EndAddress)

		log.Debugf("%x-%x flags:%x  heap: next:%x %x-%x mapBase: %x headerMap: %x",
			lowAddress, highAddress, flags,
			heapListPtr, heapStart, heapEnd, mapBase, hdrMap)

		i.addRange(ebpf, pid, lowAddress, highAddress, mapBase, uint64(hdrMap))
	} else {
		// heapListOrZapModule points to a Module.
		modulePtr := npsr.Ptr(rangeSection, vms.RangeSection.R2RModule)
		// Find the memory mapping area for this module, and establish mapping from
		// Module* to the PE. This precaches the mapping for R2R modules and avoids
		// some remote memory reads.
		info, err := i.getPEInfoByAddress(uint64(lowAddress))
		if err != nil {
			return nil
		}
		i.moduleToPEInfo[modulePtr] = info
		log.Debugf("%x-%x flags:%x  module: %x -> %s",
			lowAddress, highAddress, flags,
			modulePtr, info.simpleName)
		i.addRange(ebpf, pid, lowAddress, highAddress, lowAddress, codeReadyToRun)
	}

	return nil
}

// walkRangeSectionList adds all RangeSections in a list (dotnet6 and dotnet7)
func (i *dotnetInstance) walkRangeSectionList(ebpf interpreter.EbpfHandler, pid libpf.PID) error {
	vms := &i.d.Get().Types
	rangeSection := make([]byte, vms.RangeSection.SizeOf)
	// walk the RangeSection list
	w := &rangeWalker{seenAddress: make(map[libpf.Address]libpf.Void)}
	ptr := i.rm.Ptr(i.codeRangeListPtr)
	for ptr != 0 {
		fresh, err := w.markSeen(ptr)
		if err != nil {
			return err
		}
		if !fresh {
			break
		}
		if err := i.rm.Read(ptr, rangeSection); err != nil {
			return err
		}
		if err := i.addRangeSection(ebpf, pid, rangeSection); err != nil {
			return err
		}
		ptr = npsr.Ptr(rangeSection, vms.RangeSection.next)
	}
	return nil
}

// walkRangeSectionMapFragments walks a RangeSectionMap::RangeSectionFragment list and processes
// the RangeSections from it.
func (i *dotnetInstance) walkRangeSectionMapFragments(ebpf interpreter.EbpfHandler, pid libpf.PID,
	fragmentPtr libpf.Address, w *rangeWalker,
) error {
	// https://github.com/dotnet/runtime/blob/v8.0.4/src/coreclr/vm/codeman.h#L974
	vms := &i.d.Get().Types
	fragment := make([]byte, 4*8)
	rangeSection := make([]byte, vms.RangeSection.SizeOf)
	for fragmentPtr != 0 {
		fresh, err := w.markSeen(fragmentPtr)
		if err != nil {
			return err
		}
		if !fresh {
			break
		}
		if err := i.rm.Read(fragmentPtr, fragment); err != nil {
			return fmt.Errorf("failed to read fragment: %v", err)
		}
		// Remove collectible bit
		fragmentPtr = npsr.Ptr(fragment, 0) &^ 1
		rangeSectionPtr := npsr.Ptr(fragment, 24)
		if fresh, err = w.markSeen(rangeSectionPtr); err != nil {
			return err
		}
		if !fresh {
			continue
		}

		if err := i.rm.Read(rangeSectionPtr, rangeSection); err != nil {
			return fmt.Errorf("failed to read range section: %v", err)
		}
		if err := i.addRangeSection(ebpf, pid, rangeSection); err != nil {
			return err
		}
	}
	return nil
}

// walkRangeSectionMapLevel walks recursively a level index of a RangeSectionMap.
func (i *dotnetInstance) walkRangeSectionMapLevel(ebpf interpreter.EbpfHandler, pid libpf.PID,
	levelMapPtr libpf.Address, level uint, w *rangeWalker,
) error {
	// https://github.com/dotnet/runtime/blob/v8.0.4/src/coreclr/vm/codeman.h#L999-L1002
	const maxLevel = 5
	const entriesInLevel = 256
	levelPointers := make([]byte, entriesInLevel*8)

	if err := i.rm.Read(levelMapPtr, levelPointers); err != nil {
		return fmt.Errorf("failed to read section level: %v", err)
	}
	for index := uint(0); index < uint(len(levelPointers)); index += 8 {
		// mask out collectible bit
		ptr := npsr.Ptr(levelPointers, index) &^ 1
		if ptr == 0 {
			continue
		}
		if level < maxLevel {
			fresh, err := w.markSeen(ptr)
			if err != nil {
				return err
			}
			if !fresh {
				continue
			}
			if err := i.walkRangeSectionMapLevel(ebpf, pid, ptr, level+1, w); err != nil {
				return err
			}
		} else {
			if err := i.walkRangeSectionMapFragments(ebpf, pid, ptr, w); err != nil {
				return err
			}
		}
	}
	return nil
}

// walkRangeSectionMap processes a dotnet8 RangeSectionMap to enumerate all RangeSections
func (i *dotnetInstance) walkRangeSectionMap(ebpf interpreter.EbpfHandler, pid libpf.PID) error {
	w := &rangeWalker{seenAddress: make(map[libpf.Address]libpf.Void)}
	return i.walkRangeSectionMapLevel(ebpf, pid, i.codeRangeListPtr, 1, w)
}

// resolveStringsHeapAddr returns the absolute process address of the #Strings
// heap when m covers the heap's file offset, or 0 if it does not. The translation
// uses the kernel's file-to-VA relationship (m.Vaddr maps to m.FileOffset in the
// backing file), which works uniformly for image-loaded PEs and 1:1 file mmaps
// without distinguishing the two layouts.
func resolveStringsHeapAddr(pi *peInfo, m *process.RawMapping) uint64 {
	heapOff := uint64(pi.stringsHeapFileOffset)
	heapEnd := heapOff + uint64(pi.stringsHeapSize)
	if heapOff < m.FileOffset || heapEnd > m.FileOffset+m.Length {
		return 0
	}
	return m.Vaddr + heapOff - m.FileOffset
}

func (i *dotnetInstance) getPEInfoByAddress(addressInModule uint64) (*peInfo, error) {
	idx, ok := slices.BinarySearchFunc(i.mappings, addressInModule,
		func(m dotnetMapping, addr uint64) int {
			if addr < m.start {
				return 1
			}
			if addr >= m.end {
				return -1
			}
			return 0
		})
	if !ok {
		return nil, fmt.Errorf("failed to find mapping for address %x", addressInModule)
	}

	mapping := &i.mappings[idx]
	return mapping.info, nil
}

func (i *dotnetInstance) getPEInfoByModulePtr(modulePtr libpf.Address) (*peInfo, error) {
	if info, ok := i.moduleToPEInfo[modulePtr]; ok {
		return info, nil
	}

	// If the Module does not have R2R executable code and we have not seen it yet,
	// we fallback to finding the PE info. The strategy is to read the SimpleName
	// member which is a pointer inside the memory mapped location of the PE .dll.
	// Read that and locate the memory mapping to get the PE info.
	vms := &i.d.Get().Types
	simpleNamePtr := i.rm.Ptr(modulePtr + libpf.Address(vms.Module.SimpleName))
	if simpleNamePtr == 0 {
		return nil, fmt.Errorf("module at %x, does not have name", modulePtr)
	}

	info, err := i.getPEInfoByAddress(uint64(simpleNamePtr))
	if err != nil {
		return nil, err
	}
	i.moduleToPEInfo[modulePtr] = info
	return info, nil
}

func (i *dotnetInstance) readMethod(methodDescPtr libpf.Address, debugInfoPtr libpf.Address) (*dotnetMethod, error) {
	cdac := i.d.Get()
	vms := &cdac.Types

	// Extract MethodDesc data
	methodDesc := make([]byte, vms.MethodDesc.SizeOf)
	if err := i.rm.Read(methodDescPtr, methodDesc); err != nil {
		return nil, err
	}

	tokenRemainder := npsr.Uint16(methodDesc, vms.MethodDesc.Flags3AndTokenRemainder)
	tokenRemainder &= cdac.calculated.MethodDescTokenRemainderMask
	chunkIndex := npsr.Uint8(methodDesc, vms.MethodDesc.ChunkIndex)
	classification := npsr.Uint16(methodDesc, vms.MethodDesc.Flags) & mdcClassificationMask
	dynamicName := libpf.NullString
	if classification == mcDynamic {
		dynamicName = stubDynamicFrameName
		if vms.DynamicMethodDesc.MethodName != 0 {
			if name := libpf.Intern(i.rm.StringPtr(methodDescPtr +
				libpf.Address(vms.DynamicMethodDesc.MethodName))); name != libpf.NullString {
				dynamicName = name
			}
		}
	}

	// Calculate the offset to the owning MethodDescChunk structure
	// https://github.com/dotnet/runtime/blob/main/src/coreclr/vm/method.hpp#L2321-L2328
	methodDescChunkPtr := methodDescPtr -
		libpf.Address(chunkIndex)*libpf.Address(cdac.Globals.MethodDescAlignment) -
		libpf.Address(vms.MethodDescChunk.SizeOf)

	log.Debugf("method @%x: classification '%v', tokenRemainder %x, chunkIndex %x -> chunkPtr %x",
		methodClassficationName[classification], methodDescPtr,
		tokenRemainder, chunkIndex, methodDescChunkPtr)

	// Read the MethodDescChunk
	methodDescChunk := make([]byte, vms.MethodDescChunk.SizeOf)
	if err := i.rm.Read(methodDescChunkPtr, methodDescChunk); err != nil {
		return nil, err
	}
	methodTablePtr := npsr.Ptr(methodDescChunk, vms.MethodDescChunk.MethodTable)
	tokenRange := npsr.Uint16(methodDescChunk, vms.MethodDescChunk.FlagsAndTokenRange)
	tokenRange &= cdac.calculated.MethodDescChunkTokenRangeMask

	// Merge the MethodDesc and MethodDescChunk bits of Token value
	// https://github.com/dotnet/runtime/blob/main/src/coreclr/vm/method.hpp#L76-L80
	index := uint32(tokenRange)<<cdac.Globals.MethodDescTokenRemainderBitCount + uint32(tokenRemainder)
	log.Debugf("methodchunk @%x: methodTablePtr %x: tokenRange %d, tokenRemainder %d -> index %d",
		methodDescChunkPtr, methodTablePtr, tokenRange, tokenRemainder, index)

	// Extract the loader module from the associated MethodTable
	// https://github.com/dotnet/runtime/blob/release/8.0/src/coreclr/vm/methodtable.cpp#L369-L383
	// FIXME: The dotnet runtime handles generic and array method differently.
	// Investigate if this needs adjustments to create correct method indexes.
	loaderModulePtr := i.rm.Ptr(methodTablePtr + libpf.Address(vms.MethodTable.Module))
	module, err := i.getPEInfoByModulePtr(loaderModulePtr)
	if err != nil && classification != mcDynamic {
		return nil, err
	}

	method := &dotnetMethod{
		classification: classification,
		dynamicName:    dynamicName,
		index:          index,
		module:         module,
	}
	if debugInfoPtr != 0 {
		if err := method.readDebugInfo(newCachingReader(i.rm, int64(debugInfoPtr),
			1024), cdac); err != nil {
			log.Debugf("debug info reading failed: %v", err)
		}
	}
	return method, nil
}

func (i *dotnetInstance) getMethod(codeHeaderPtr libpf.Address) (*dotnetMethod, error) {
	if method, ok := i.addrToMethod.Get(codeHeaderPtr); ok {
		return method, nil
	}

	vms := i.d.Get().Types
	codeHeader := make([]byte, vms.RealCodeHeader.SizeOf)
	if err := i.rm.Read(codeHeaderPtr, codeHeader); err != nil {
		return nil, err
	}

	debugInfoPtr := npsr.Ptr(codeHeader, vms.RealCodeHeader.DebugInfo)
	methodDescPtr := npsr.Ptr(codeHeader, vms.RealCodeHeader.MethodDesc)
	method, err := i.readMethod(methodDescPtr, debugInfoPtr)
	if err != nil {
		return nil, err
	}

	i.addrToMethod.Add(codeHeaderPtr, method)
	return method, nil
}

func (i *dotnetInstance) getDacSlot(slot uint) libpf.Address {
	// dotnet6 records everything as RVAs and starting dotnet7 they are pointers
	// see: https://github.com/dotnet/runtime/pull/68065
	dacTable := i.bias + libpf.Address(i.d.dacTableAddr)
	if i.d.version>>24 == 6 {
		slotPtr := dacTable + libpf.Address(slot*4)
		if rva := i.rm.Uint32(slotPtr); rva != 0 {
			return i.bias + libpf.Address(rva)
		}
	} else {
		slotPtr := dacTable + libpf.Address(slot*8)
		if ptr := i.rm.Ptr(slotPtr); ptr != 0 {
			return ptr
		}
	}
	return 0
}

func (i *dotnetInstance) getDacSlotPtr(slot uint) libpf.Address {
	ptr := i.getDacSlot(slot)
	if ptr == 0 {
		return 0
	}
	return i.rm.Ptr(ptr)
}

func (i *dotnetInstance) SynchronizeMappings(ebpf interpreter.EbpfHandler,
	exeReporter reporter.ExecutableReporter, pr process.Process,
	mappings []process.RawMapping,
) error {
	// get introspection data
	cdac, err := i.d.GetOrInit(func() (dotnetCdac, error) { return i.d.newVMData(i.rm, i.bias) })
	if err != nil {
		return err
	}

	// Lock after GetOrInit so first-time remote reads don't block Symbolize;
	// GetOrInit is itself synchronized and touches no per-instance state.
	i.mu.Lock()
	defer i.mu.Unlock()

	// find pointer to codeRangeList if needed
	vms := &cdac.Types
	if i.codeRangeListPtr == 0 {
		i.codeRangeListPtr = i.getDacSlot(cdac.dacTable.ExecutionManagerCodeRangeList)
		if i.codeRangeListPtr == 0 {
			// This is normal state if we attached to the process before
			// the dotnet runtime has initialized itself fully.
			log.Debugf("Dotnet DAC table is not yet initialized at %x", i.d.dacTableAddr)
			return nil
		}
		log.Debugf("Found code range list head at %x", i.codeRangeListPtr)
	}
	if i.precodeStubManagerPtr == 0 && cdac.dacTable.PrecodeStubManager != 0 {
		i.precodeStubManagerPtr = i.getDacSlotPtr(cdac.dacTable.PrecodeStubManager)
	}
	if i.stubLinkStubManagerPtr == 0 && cdac.dacTable.StubLinkStubManager != 0 {
		i.stubLinkStubManagerPtr = i.getDacSlotPtr(cdac.dacTable.StubLinkStubManager)
	}
	if i.thunkHeapStubManagerPtr == 0 && cdac.dacTable.ThunkHeapStubManager != 0 {
		i.thunkHeapStubManagerPtr = i.getDacSlotPtr(cdac.dacTable.ThunkHeapStubManager)
	}
	if i.delegateInvokeStubManagerPtr == 0 && cdac.dacTable.DelegateInvokeStubManager != 0 {
		i.delegateInvokeStubManagerPtr = i.getDacSlotPtr(cdac.dacTable.DelegateInvokeStubManager)
	}
	if i.virtualCallStubManagerManagerPtr == 0 && cdac.dacTable.VirtualCallStubManagerManager != 0 {
		i.virtualCallStubManagerManagerPtr = i.getDacSlotPtr(
			cdac.dacTable.VirtualCallStubManagerManager)
	}

	// Collect PE files. The set of loaded DLLs is typically stable across
	// syncs, so reuse stringsHeapAddrByPE across calls: bump syncGen, stamp
	// touched entries, and prune any that weren't stamped this run.
	dotnetMappings := []dotnetMapping{}
	i.syncGen++
	assigned := 0
	stringsResolved := false
	var prevKey util.OnDiskFileIdentifier
	var prevMaxVA uint64
	for idx := range mappings {
		m := &mappings[idx]
		// Some dotnet .dll files do not get executable mappings at all
		if m.IsAnonymous() {
			continue
		}
		if !strings.HasSuffix(m.Path, ".dll") {
			continue
		}

		// Does this extend the previous mapping
		if prevKey == m.GetOnDiskFileIdentifier() && m.Vaddr < prevMaxVA {
			last := &dotnetMappings[len(dotnetMappings)-1]
			last.end = m.Vaddr + m.Length
			// Sections of an image-loaded PE arrive as separate RawMappings; the
			// #Strings heap typically lives in a later section than the first.
			if !stringsResolved {
				stringsHeapAddr := resolveStringsHeapAddr(last.info, m)
				if stringsHeapAddr != 0 {
					stringsResolved = true
					i.stringsHeapAddrByPE[last.info.hash] = stringsHeapEntry{
						addr: stringsHeapAddr,
						gen:  i.syncGen,
					}
					assigned++
				}
			}
			continue
		}
		prevKey = m.GetOnDiskFileIdentifier()
		stringsResolved = false

		// Inspect the PE
		info := globalPeCache.Get(pr, m)
		if info.err != nil {
			return info.err
		}

		log.Debugf("%v -> %v guid %v", m.Path, info.simpleName, info.guid)

		exeReporter.ReportExecutable(&reporter.ExecutableMetadata{
			MappingFile: info.mapping.Value().File,
			Process:     pr,
			Mapping:     m,
		})

		dotnetMappings = append(dotnetMappings, dotnetMapping{
			start: m.Vaddr,
			end:   m.Vaddr + m.Length,
			info:  info,
		})
		stringsHeapAddr := resolveStringsHeapAddr(info, m)
		if stringsHeapAddr != 0 {
			stringsResolved = true
			i.stringsHeapAddrByPE[info.hash] = stringsHeapEntry{
				addr: stringsHeapAddr,
				gen:  i.syncGen,
			}
			assigned++
		}
		prevMaxVA = m.Vaddr + uint64(info.sizeOfImage)
	}

	// Prune entries for PEs no longer present. In the steady state the set of
	// loaded DLLs is unchanged so len(map) == assigned and we skip the walk.
	if len(i.stringsHeapAddrByPE) > assigned {
		for pe, e := range i.stringsHeapAddrByPE {
			if e.gen != i.syncGen {
				delete(i.stringsHeapAddrByPE, pe)
			}
		}
	}

	// mappings are in sorted order
	i.mappings = dotnetMappings

	for _, m := range dotnetMappings {
		log.Debugf("mapped %x-%x %s", m.start, m.end, m.info.simpleName)
	}

	if err := i.d.walkRangeSectionsMethod(i, ebpf, pr.PID()); err != nil {
		log.Debugf("Failed to walk code ranges: %v", err)
	}
	if i.precodeStubManagerPtr != 0 {
		if vms.PrecodeStubManager.StubPrecodeRangeList != 0 {
			rangeListPtr := i.precodeStubManagerPtr +
				libpf.Address(vms.PrecodeStubManager.StubPrecodeRangeList)
			i.walkRangeList(ebpf, pr.PID(), rangeListPtr, codeStubPrecode)
		}
		if vms.PrecodeStubManager.FixupPrecodeRangeList != 0 {
			rangeListPtr := i.precodeStubManagerPtr +
				libpf.Address(vms.PrecodeStubManager.FixupPrecodeRangeList)
			i.walkRangeList(ebpf, pr.PID(), rangeListPtr, codeStubFixupPrecode)
		}
	}
	if i.stubLinkStubManagerPtr != 0 {
		rangeListPtr := i.stubLinkStubManagerPtr + libpf.Address(vms.StubManager.SizeOf)
		i.walkRangeList(ebpf, pr.PID(), rangeListPtr, codeStubLink)
	}
	if i.thunkHeapStubManagerPtr != 0 {
		rangeListPtr := i.thunkHeapStubManagerPtr + libpf.Address(vms.StubManager.SizeOf)
		i.walkRangeList(ebpf, pr.PID(), rangeListPtr, codeStubThunkHeap)
	}
	if i.delegateInvokeStubManagerPtr != 0 {
		rangeListPtr := i.delegateInvokeStubManagerPtr + libpf.Address(vms.StubManager.SizeOf)
		i.walkRangeList(ebpf, pr.PID(), rangeListPtr, codeStubDelegateInvoke)
	}
	if i.virtualCallStubManagerManagerPtr != 0 && vms.VirtualCallStubManager.Next != 0 {
		managerPtr := i.virtualCallStubManagerManagerPtr + libpf.Address(vms.StubManager.SizeOf)
		managerPtr = i.rm.Ptr(managerPtr)
		for num := 0; managerPtr != 0 && num < 10; num++ {
			rangeListPtr := managerPtr + libpf.Address(vms.StubManager.SizeOf)

			// This hard codes the virtual call range list member order at:
			// https://github.com/dotnet/runtime/blob/v7.0.15/src/coreclr/vm/virtualcallstub.h#L437
			// https://github.com/dotnet/runtime/blob/v8.0.4/src/coreclr/vm/virtualcallstub.h#L338
			switch i.d.version >> 24 {
			case 7:
				i.walkRangeList(ebpf, pr.PID(), rangeListPtr, codeStubVirtualCallLookup)

				rangeListPtr += libpf.Address(vms.lockedRangeList.SizeOf)
				i.walkRangeList(ebpf, pr.PID(), rangeListPtr, codeStubVirtualCallResolve)

				rangeListPtr += libpf.Address(vms.lockedRangeList.SizeOf)
				i.walkRangeList(ebpf, pr.PID(), rangeListPtr, codeStubVirtualCallDispatch)

				rangeListPtr += libpf.Address(vms.lockedRangeList.SizeOf)
				i.walkRangeList(ebpf, pr.PID(), rangeListPtr, codeStubVirtualCallCacheEntry)

				rangeListPtr += libpf.Address(vms.lockedRangeList.SizeOf)
				i.walkRangeList(ebpf, pr.PID(), rangeListPtr, codeStubVirtualCallVtable)
			case 8:
				i.walkRangeList(ebpf, pr.PID(), rangeListPtr, codeStubVirtualCallCacheEntry)
			}

			managerPtr = i.rm.Ptr(managerPtr + libpf.Address(vms.VirtualCallStubManager.Next))
		}
	}
	return nil
}

func (i *dotnetInstance) GetAndResetMetrics() ([]metrics.Metric, error) {
	addrToMethodStats := i.addrToMethod.ResetMetrics()

	return []metrics.Metric{
		{
			ID:    metrics.IDDotnetSymbolizationSuccesses,
			Value: metrics.MetricValue(i.successCount.Swap(0)),
		},
		{
			ID:    metrics.IDDotnetSymbolizationFailures,
			Value: metrics.MetricValue(i.failCount.Swap(0)),
		},
		{
			ID:    metrics.IDDotnetAddrToMethodHit,
			Value: metrics.MetricValue(addrToMethodStats.Hits),
		},
		{
			ID:    metrics.IDDotnetAddrToMethodMiss,
			Value: metrics.MetricValue(addrToMethodStats.Misses),
		},
	}, nil
}

func (i *dotnetInstance) Symbolize(ef libpf.EbpfFrame, frames *libpf.Frames, _ libpf.FrameMapping) error {
	if !ef.Type().IsInterpType(libpf.Dotnet) {
		return interpreter.ErrMismatchInterpreterType
	}

	// RLock for the duration: reads mappings/stringsHeapAddrByPE and (on cache
	// miss) writes moduleToPEInfo. Concurrent Symbolize calls are serialized
	// by pm.mu, so the write-under-RLock is safe - only SynchronizeMappings
	// needs to be excluded.
	i.mu.RLock()
	defer i.mu.RUnlock()

	sfCounter := successfailurecounter.New(&i.successCount, &i.failCount)
	defer sfCounter.DefaultToFailure()

	codeHeaderAndType := ef.Variable(0)
	subframeType := uint(codeHeaderAndType & 0x1f)
	codeHeaderPtr := libpf.Address(codeHeaderAndType >> 5)
	pcOffset := uint32(ef.Data())

	switch subframeType {
	case codeReadyToRun:
		// Ready to Run (Non-JIT) frame running directly code from a PE file
		module, err := i.getPEInfoByAddress(uint64(codeHeaderPtr))
		if err != nil {
			return err
		}
		// The Line ID is the Relative Virtual Address (RVA) within the PE file where
		// PC is executing:
		// - on non-leaf frames, it is the return address
		// - on leaf frames, it is the address after the CALL machine opcode
		frames.Append(&libpf.Frame{
			Type:            libpf.DotnetFrame,
			AddressOrLineno: libpf.AddressOrLineno(pcOffset),
			FunctionName: module.resolveR2RMethodName(pcOffset, i.rm,
				i.stringsHeapAddrByPE[module.hash].addr),
			SourceFile: module.simpleName,
			Mapping:    module.mapping,
		})
	case codeJIT:
		if codeHeaderPtr <= stubKindLast {
			i.appendStubFrame(frames, i.d.Get().stubType(uint32(codeHeaderPtr)))
			break
		}
		// JITted frame in anonymous mapping
		method, err := i.getMethod(codeHeaderPtr)
		if err != nil {
			return err
		}
		if method.classification == mcDynamic {
			frame := &libpf.Frame{
				Type:         libpf.DotnetFrame,
				FunctionName: method.dynamicName,
			}
			if method.module != nil {
				frame.SourceFile = method.module.simpleName
				frame.Mapping = method.module.mapping
			}
			frames.Append(frame)
			break
		}
		if method.index == 0 {
			i.appendStubFrame(frames, codeDynamic)
			break
		}

		ilOffset := method.mapPCOffsetToILOffset(pcOffset, ef.Flags().ReturnAddress())

		// The Line ID format is:
		//  4 bits  Set to 0xf to indicate JIT frame.
		// 28 bits  Method index
		// 32 bits  IL offset within that method. On non-leaf frames, it is
		//          pointing to CALL instruction if the debug info was accurate.
		lineID := libpf.AddressOrLineno(0xf0000000+method.index)<<32 +
			libpf.AddressOrLineno(ilOffset)
		methodName := method.module.resolveMethodName(method.index, i.rm,
			i.stringsHeapAddrByPE[method.module.hash].addr)
		frames.Append(&libpf.Frame{
			Type:            libpf.DotnetFrame,
			AddressOrLineno: lineID,
			SourceFile:      method.module.simpleName,
			FunctionName:    methodName,
			FunctionOffset:  ilOffset,
			Mapping:         method.module.mapping,
		})
	default:
		// Stub code
		i.appendStubFrame(frames, subframeType)
	}

	sfCounter.ReportSuccess()
	return nil
}
