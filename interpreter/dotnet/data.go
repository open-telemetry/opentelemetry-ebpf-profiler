// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package dotnet // import "go.opentelemetry.io/ebpf-profiler/interpreter/dotnet"

import (
	"debug/elf"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strconv"

	"go.opentelemetry.io/ebpf-profiler/internal/log"

	"github.com/elastic/go-freelru"

	"go.opentelemetry.io/ebpf-profiler/interpreter"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfunsafe"
	"go.opentelemetry.io/ebpf-profiler/libpf/xsync"
	"go.opentelemetry.io/ebpf-profiler/remotememory"
	"go.opentelemetry.io/ebpf-profiler/support"
)

// dotnetCdacHeader is the Dotnet CDAC header
// https://github.com/dotnet/runtime/blob/v10.0.2/docs/design/datacontracts/contract-descriptor.md
type dotnetCdacHeader struct {
	magic     uint64
	flags     uint32
	descrSize uint32
	descrPtr  uint64
	dataCount uint32
	pad0      uint32
	dataPtr   uint64
}

// contractVersion is a helper type to decode a Contract version from CDAC JSON contract
type contractVersion uint32

// contractCoreCLR marks the dotnet11+ "c<N>" versions, which restarted the numbering.
const contractCoreCLR contractVersion = 1 << 31

func (cv *contractVersion) UnmarshalJSON(b []byte) error {
	var ver uint32
	var spec string

	if err := json.Unmarshal(b, &spec); err == nil && len(spec) >= 2 {
		val, err := strconv.ParseUint(spec[1:], 10, 31)
		if err == nil && spec[0] == 'c' {
			*cv = contractCoreCLR | contractVersion(val)
			return nil
		}
	} else if err := json.Unmarshal(b, &ver); err == nil && ver < uint32(contractCoreCLR) {
		*cv = contractVersion(ver)
		return nil
	}
	return fmt.Errorf("unsupported contract spec: %s", b)
}

func (cv contractVersion) String() string {
	if cv&contractCoreCLR != 0 {
		return fmt.Sprintf("c%d", uint32(cv&^contractCoreCLR))
	}
	return strconv.FormatUint(uint64(cv), 10)
}

// globalInt is a helper type to decode a Global definition from CDAC JSON contract
// https://github.com/dotnet/runtime/blob/v10.0.2/docs/design/datacontracts/data_descriptor.md#global-values
type globalInt uint64

func (gv *globalInt) UnmarshalJSON(b []byte) error {
	var value string
	var fields []string
	if err := json.Unmarshal(b, &fields); err == nil {
		if len(fields) < 2 {
			return errors.New("unknown global var format")
		}

		switch fields[1] {
		case "uint8", "uint16", "uint32", "uint64":
			value = fields[0]
		default:
			return fmt.Errorf("unexpected global var type: %v", fields[1])
		}
	} else if err := json.Unmarshal(b, &value); err != nil {
		return err
	}
	val, err := strconv.ParseUint(value, 0, 64)
	if err != nil {
		return err
	}
	*gv = globalInt(val)
	return nil
}

// dotnetCdac reflects the Dotnet JSON contract descriptor data, and contains
// the fields from CDAC that we currently need.
type dotnetCdac struct {
	Types struct {
		// https://github.com/dotnet/runtime/blob/v7.0.15/src/coreclr/vm/lockedrangelist.h#L12
		lockedRangeList struct {
			SizeOf uint
		}
		// https://github.com/dotnet/runtime/blob/v7.0.15/src/coreclr/vm/codeman.h#L612
		RangeSection struct {
			RangeBegin    uint
			RangeEndOpen  uint
			next          uint // old dotnet6/7 (different from NextForDelete in CDAC)
			Flags         uint
			HeapList      uint
			R2RModule     uint
			RangeList     uint
			NextForDelete uint
			SizeOf        uint `json:"!"`
		}
		// https://github.com/dotnet/runtime/blob/v8.0.4/src/coreclr/vm/loaderallocator.hpp#L44
		CodeRangeMapRangeList struct {
			// https://github.com/dotnet/runtime/blob/v8.0.4/src/coreclr/vm/loaderallocator.hpp#L180
			RangeListType uint
		}
		// https://github.com/dotnet/runtime/blob/v7.0.15/src/coreclr/vm/codeman.h#L466
		CodeHeapListNode struct {
			Next         uint
			StartAddress uint
			EndAddress   uint
			MapBase      uint
			HeaderMap    uint
			SizeOf       uint `json:"!"`
		}
		// https://github.com/dotnet/runtime/blob/v7.0.15/src/coreclr/vm/codeman.h#L131-L135
		// NOTE: USE_INDIRECT_CODEHEADER is defined on architectures we care about, and this
		// really reflects the struct _hpRealCodeHdr.
		RealCodeHeader struct {
			DebugInfo  uint
			MethodDesc uint
			SizeOf     uint
		}
		// https://github.com/dotnet/runtime/blob/v7.0.15/src/coreclr/vm/method.hpp#L193
		// https://github.com/dotnet/runtime/blob/v7.0.15/src/coreclr/vm/method.hpp#L1670
		MethodDesc struct {
			Flags3AndTokenRemainder uint
			ChunkIndex              uint
			Flags                   uint
			SizeOf                  uint `json:"!"`
		}
		// https://github.com/dotnet/runtime/blob/v9.0.0/src/coreclr/debug/runtimeinfo/datadescriptor.h#L332-L335
		DynamicMethodDesc struct {
			MethodName uint
		}
		// https://github.com/dotnet/runtime/blob/v7.0.15/src/coreclr/vm/method.hpp#L2163
		// https://github.com/dotnet/runtime/blob/v7.0.15/src/coreclr/vm/method.hpp#L2344
		MethodDescChunk struct {
			MethodTable        uint
			FlagsAndTokenRange uint
			SizeOf             uint `json:"!"`
		}
		// https://github.com/dotnet/runtime/blob/v7.0.15/src/coreclr/vm/methodtable.h#L518
		// https://github.com/dotnet/runtime/blob/v7.0.15/src/coreclr/vm/methodtable.h#L3548
		MethodTable struct {
			Module uint
		}
		// https://github.com/dotnet/runtime/blob/v7.0.15/src/coreclr/vm/ceeload.h#L601
		Module struct {
			SimpleName uint
			Path       uint // used to calculate the private SimpleName field
		}
		// https://github.com/dotnet/runtime/blob/v7.0.15/src/coreclr/inc/patchpointinfo.h#L176-L190
		PatchpointInfo struct {
			SizeOf         uint `json:"!"`
			NumberOfLocals uint
		}
		// https://github.com/dotnet/runtime/blob/v7.0.15/src/coreclr/vm/stubmgr.h#L204
		StubManager struct {
			SizeOf uint `json:"!"`
		}
		// https://github.com/dotnet/runtime/blob/v7.0.15/src/coreclr/vm/stubmgr.h#L402
		PrecodeStubManager struct {
			StubPrecodeRangeList  uint
			FixupPrecodeRangeList uint
		}
		// https://github.com/dotnet/runtime/blob/v7.0.15/src/coreclr/vm/virtualcallstub.h#L721-L768
		VirtualCallStubManager struct {
			Next uint
		}
	}

	Globals struct {
		MethodDescTokenRemainderBitCount globalInt
		MethodDescAlignment              globalInt
	}

	Contracts struct {
		ExecutionManager contractVersion
		// DebugInfo is present starting dotnet11
		DebugInfo contractVersion
	}

	// The additional data not present in CDAC that we track or synthesize.

	// https://github.com/dotnet/runtime/blob/v7.0.15/src/coreclr/debug/ee/dactable.cpp#L81
	dacTable struct {
		// https://github.com/dotnet/runtime/blob/v7.0.15/src/coreclr/inc/dacvars.h#L78
		ExecutionManagerCodeRangeList uint
		PrecodeStubManager            uint
		StubLinkStubManager           uint
		ThunkHeapStubManager          uint
		DelegateInvokeStubManager     uint
		VirtualCallStubManagerManager uint
	}

	// codeMap is determined by the ExecutionManager contract.
	codeMap struct {
		// unwinder is the eBPF program supporting the nibble map format.
		unwinder uint8
		// stubKinds maps the runtime's StubCodeBlockKind to our stub types.
		stubKinds []uint
	}

	// debugInfo describes the DebugInfo encoding.
	debugInfo struct {
		// unsupported is set if the DebugInfo contract is not known.
		unsupported bool
		// chunkHeader is set if DebugInfo starts with the dotnet11+ chunk size header.
		chunkHeader bool
		// boundsSourceBits is the source type width in bit packed bounds (dotnet10+),
		// or zero if the bounds are nibble encoded.
		boundsSourceBits uint
		// noCallSites is set if the JIT does not emit CALL_INSTRUCTION bounds (dotnet11+).
		noCallSites bool
	}

	calculated struct {
		MethodDescChunkTokenRangeMask uint16
		MethodDescTokenRemainderMask  uint16
	}
}

type dotnetData struct {
	// version contains the version
	version uint32

	// machine is the ELF machine type of the target process (e.g. elf.EM_X86_64, elf.EM_AARCH64)
	machine elf.Machine

	// dacTableAddr contains the ELF symbol 'g_dacTable' value
	// https://github.com/dotnet/runtime/blob/v7.0.15/src/coreclr/debug/ee/dactable.cpp#L80-L81
	dacTableAddr libpf.SymbolValue

	// cdacDescAddr contains the ELF symbol 'DotNetRuntimeContractDescriptor' value
	// https://github.com/dotnet/runtime/blob/v10.0.2/docs/design/datacontracts/contract-descriptor.md
	cdacDescAddr libpf.SymbolValue

	// method to walk range sections
	walkRangeSectionsMethod func(i *dotnetInstance, ebpf interpreter.EbpfHandler,
		pid libpf.PID) error

	// Once protected dotnetCdac
	xsync.Once[dotnetCdac]
}

func (d *dotnetData) String() string {
	ver := d.version
	return fmt.Sprintf("dotnet %d.%d.%d", (ver>>24)&0xff, (ver>>16)&0xff, ver&0xffff)
}

func (d *dotnetData) Attach(ebpf interpreter.EbpfHandler, pid libpf.PID, bias libpf.Address,
	rm remotememory.RemoteMemory,
) (interpreter.Instance, error) {
	log.Debugf("Attach PID %d, bias %x", pid, bias)

	addrToMethod, err := freelru.New[libpf.Address, *dotnetMethod](interpreter.LruFunctionCacheSize,
		libpf.Address.Hash32)
	if err != nil {
		return nil, err
	}

	return &dotnetInstance{
		d:                   d,
		rm:                  rm,
		bias:                bias,
		ranges:              make(map[libpf.Address]dotnetRangeSection),
		moduleToPEInfo:      make(map[libpf.Address]*peInfo),
		addrToMethod:        addrToMethod,
		stringsHeapAddrByPE: make(map[peHash]stringsHeapEntry),
	}, nil
}

func (d *dotnetData) Unload(_ interpreter.EbpfHandler) {
}

func (i *dotnetInstance) UsesAnonymousMappings() bool {
	return true
}

// applyContracts selects the algorithms matching the contract versions.
func (c *dotnetCdac) applyContracts() error {
	switch c.Contracts.ExecutionManager {
	case 1:
		c.codeMap.unwinder = support.ProgUnwindDotnet
		c.codeMap.stubKinds = dotnet8StubKinds
	case 2:
		c.codeMap.unwinder = support.ProgUnwindDotnet10
		c.codeMap.stubKinds = dotnet8StubKinds
	case contractCoreCLR | 1:
		c.codeMap.unwinder = support.ProgUnwindDotnet10
		c.codeMap.stubKinds = dotnet11StubKinds
	default:
		return fmt.Errorf("unsupported ExecutionManager contract: %v",
			c.Contracts.ExecutionManager)
	}

	switch c.Contracts.DebugInfo {
	case 0:
		// Not present before dotnet11
	case contractCoreCLR | 1:
		c.debugInfo.chunkHeader = true
		c.debugInfo.boundsSourceBits = 3
		c.debugInfo.noCallSites = true
	default:
		// Affects only the IL offsets, so continue without them
		log.Warnf("Unsupported dotnet DebugInfo contract: %v", c.Contracts.DebugInfo)
		c.debugInfo.unsupported = true
	}
	return nil
}

// stubType converts the runtime's StubCodeBlockKind to our stub type.
func (c *dotnetCdac) stubType(kind uint32) uint {
	if uint64(kind) < uint64(len(c.codeMap.stubKinds)) {
		return c.codeMap.stubKinds[kind]
	}
	return codeStubUnknown
}

func (d *dotnetData) newVMData(rm remotememory.RemoteMemory, bias libpf.Address) (dotnetCdac, error) {
	cdac := dotnetCdac{}
	vms := &cdac.Types

	// Addresses
	cdac.dacTable.ExecutionManagerCodeRangeList = 0x0
	vms.RealCodeHeader.DebugInfo = 0x0
	vms.StubManager.SizeOf = 0x10

	// Introspection data present in CDAC starting dotnet 10
	if d.version < dotnetVer(10, 0, 0) {
		cdac.Contracts.ExecutionManager = 1

		// Slot numbers
		cdac.dacTable.StubLinkStubManager = 0xa
		cdac.dacTable.ThunkHeapStubManager = 0xb

		vms.RangeSection.RangeBegin = 0x0
		vms.RangeSection.RangeEndOpen = 0x8

		vms.CodeHeapListNode.Next = 0x0
		vms.CodeHeapListNode.StartAddress = 0x10
		vms.CodeHeapListNode.EndAddress = 0x18
		vms.CodeHeapListNode.MapBase = 0x20
		vms.CodeHeapListNode.HeaderMap = 0x28
		vms.CodeHeapListNode.SizeOf = 0x30

		vms.RealCodeHeader.MethodDesc = 0x18 // NOTE: 0x20 if FEATURE_GDBJIT

		// NOTE: MethodDesc layout is quite different if _DEBUG build
		cdac.Globals.MethodDescAlignment = 0x8
		vms.MethodDesc.Flags3AndTokenRemainder = 0x0
		vms.MethodDesc.ChunkIndex = 0x2
		vms.MethodDesc.Flags = 0x6
		vms.MethodDesc.SizeOf = 0x8

		vms.MethodDescChunk.MethodTable = 0
		vms.MethodDescChunk.FlagsAndTokenRange = 0x12
		vms.MethodDescChunk.SizeOf = 0x18

		vms.MethodTable.Module = 0x18 // NOTE: 0x20 if _DEBUG build
	}

	// Version specific introspection data
	switch d.version >> 24 {
	case 6, 7:
		cdac.dacTable.DelegateInvokeStubManager = 0xe
		vms.RangeSection.next = 0x18
		vms.RangeSection.Flags = 0x28
		vms.RangeSection.HeapList = 0x30
		vms.RangeSection.R2RModule = 0x30
		vms.RangeSection.SizeOf = 0x38
		d.walkRangeSectionsMethod = (*dotnetInstance).walkRangeSectionList
	case 8, 9:
		cdac.Globals.MethodDescTokenRemainderBitCount = 12
		vms.RangeSection.Flags = 0x10
		vms.RangeSection.R2RModule = 0x20
		vms.RangeSection.HeapList = 0x28
		vms.RangeSection.RangeList = 0x30
		vms.RangeSection.SizeOf = 0x38
		if d.machine == elf.EM_AARCH64 {
			vms.Module.SimpleName = 0x110
		} else {
			vms.Module.SimpleName = 0x108
		}
		fallthrough
	case 10, 11:
		vms.CodeRangeMapRangeList.RangeListType = 0x120
		vms.PatchpointInfo.SizeOf = 32
		vms.PatchpointInfo.NumberOfLocals = 8
		d.walkRangeSectionsMethod = (*dotnetInstance).walkRangeSectionMap
	}

	switch d.version >> 24 {
	case 6:
		cdac.Globals.MethodDescTokenRemainderBitCount = 14
		vms.Module.SimpleName = 0x8
		vms.PatchpointInfo.SizeOf = 20
		vms.PatchpointInfo.NumberOfLocals = 0
	case 7:
		cdac.Globals.MethodDescTokenRemainderBitCount = 13
		// Module inherits from ModuleBase with quite a bit of data
		// see: https://github.com/dotnet/runtime/pull/71271
		vms.Module.SimpleName = 0x100
		// PatchpointInfo was adjusted in:
		// https://github.com/dotnet/runtime/pull/65196
		// https://github.com/dotnet/runtime/pull/61712
		vms.PatchpointInfo.SizeOf = 32
		vms.PatchpointInfo.NumberOfLocals = 8
		// PrecodeStubManager is useful in dotnet7 only
		cdac.dacTable.PrecodeStubManager = 0x9
		vms.lockedRangeList.SizeOf = 0x120
		vms.PrecodeStubManager.StubPrecodeRangeList = vms.StubManager.SizeOf
		vms.PrecodeStubManager.FixupPrecodeRangeList = vms.StubManager.SizeOf +
			vms.lockedRangeList.SizeOf
		cdac.dacTable.VirtualCallStubManagerManager = 0xf
		vms.VirtualCallStubManager.Next = 0x6e8
	case 8:
		cdac.dacTable.VirtualCallStubManagerManager = 0xe
		vms.VirtualCallStubManager.Next = 0x268
	case 10:
		cdac.dacTable.StubLinkStubManager = 0xa
		// dotnet10 has no DebugInfo contract
		cdac.debugInfo.boundsSourceBits = 2
	}

	if d.cdacDescAddr != libpf.SymbolValueInvalid {
		var hdr dotnetCdacHeader
		if err := rm.Read(libpf.Address(d.cdacDescAddr)+bias, pfunsafe.FromPointer(&hdr)); err != nil {
			return dotnetCdac{}, err
		}
		if hdr.magic != 0x0043414443434e44 || hdr.descrSize > 64*1024 {
			return dotnetCdac{}, fmt.Errorf("invalid cdac header: magic=%x, size=%d",
				hdr.magic, hdr.descrSize)
		}
		jsonData := make([]byte, hdr.descrSize)
		if err := rm.Read(libpf.Address(hdr.descrPtr), jsonData); err != nil {
			return dotnetCdac{}, err
		}
		if err := json.Unmarshal(jsonData, &cdac); err != nil {
			return dotnetCdac{}, err
		}

		// Synthesize missing data
		if vms.Module.SimpleName == 0 {
			vms.Module.SimpleName = vms.Module.Path - 8
		}
		if vms.CodeHeapListNode.SizeOf == 0 {
			vms.CodeHeapListNode.SizeOf = vms.CodeHeapListNode.HeaderMap + 8
		}
		if vms.RangeSection.RangeList == 0 {
			vms.RangeSection.RangeList = vms.RangeSection.HeapList + 8
		}
		if vms.RangeSection.SizeOf == 0 {
			vms.RangeSection.SizeOf = vms.RangeSection.NextForDelete
		}
	}
	vms.RealCodeHeader.SizeOf = vms.RealCodeHeader.MethodDesc + 8

	if err := cdac.applyContracts(); err != nil {
		return dotnetCdac{}, err
	}

	// Validate that all struct sizes used for allocations are within bounds.
	// The JSON descriptor is read from target memory and is attacker-controlled.
	structs := reflect.ValueOf(&cdac.Types).Elem()
	for i := 0; i < structs.NumField(); i++ {
		sizeOf := structs.Field(i).FieldByName("SizeOf")
		if !sizeOf.IsValid() {
			continue
		}
		if s := sizeOf.Uint(); s > maxDotnetStructSize {
			return dotnetCdac{}, fmt.Errorf("%s.SizeOf value %d out of bounds",
				structs.Type().Field(i).Name, s)
		}
	}

	// Calculated masks
	cdac.calculated.MethodDescTokenRemainderMask = (1 << cdac.Globals.MethodDescTokenRemainderBitCount) - 1
	cdac.calculated.MethodDescChunkTokenRangeMask = (1 << (24 - cdac.Globals.MethodDescTokenRemainderBitCount)) - 1

	return cdac, nil
}
