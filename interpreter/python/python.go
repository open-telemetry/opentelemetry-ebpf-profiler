// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package python // import "go.opentelemetry.io/ebpf-profiler/interpreter/python"

import (
	"bytes"
	"debug/elf"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"unsafe"

	"github.com/elastic/go-freelru"

	"go.opentelemetry.io/ebpf-profiler/asm/amd"
	"go.opentelemetry.io/ebpf-profiler/host"
	"go.opentelemetry.io/ebpf-profiler/internal/log"
	"go.opentelemetry.io/ebpf-profiler/interpreter"
	"go.opentelemetry.io/ebpf-profiler/libc"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfunsafe"
	"go.opentelemetry.io/ebpf-profiler/metrics"
	npsr "go.opentelemetry.io/ebpf-profiler/nopanicslicereader"
	"go.opentelemetry.io/ebpf-profiler/process"
	"go.opentelemetry.io/ebpf-profiler/remotememory"
	"go.opentelemetry.io/ebpf-profiler/reporter"
	"go.opentelemetry.io/ebpf-profiler/successfailurecounter"
	"go.opentelemetry.io/ebpf-profiler/support"
	"go.opentelemetry.io/ebpf-profiler/tls"
	"go.opentelemetry.io/ebpf-profiler/util"
)

// The following regexs are intended to match either a path to a Python binary or
// library.
var (
	pythonRegex    = regexp.MustCompile(`^(?:.*/)?python(\d)\.(\d+)(d|m|dm)?$`)
	libpythonRegex = regexp.MustCompile(`^(?:.*/)?libpython(\d)\.(\d+)[^/]*`)
)

// pythonVer builds a version number from readable numbers
func pythonVer(major, minor uint16) uint16 {
	return major*0x100 + minor
}

const (
	// maxPyMemberDefs caps the number of PyMemberDef entries traversed when
	// reading introspection data; real tables hold a few dozen entries.
	maxPyMemberDefs = 256
)

func readPyVersionHex(ef *pfelf.File) (major uint8, minor uint8, err error) {
	// Py_Version is referenced in CPython internals for versioned Python binaries.
	// https://github.com/python/cpython/blob/v3.11.0/Doc/c-api/apiabiversion.rst
	addr, err := ef.LookupSymbolAddress("Py_Version")
	if err != nil {
		return 0, 0, err
	}
	rm := ef.GetRemoteMemory()
	versionHex := rm.Uint32(libpf.Address(addr))
	major = uint8((versionHex >> 24) & 0xff)
	minor = uint8((versionHex >> 16) & 0xff)
	if major == 0 {
		return 0, 0, fmt.Errorf("invalid Py_Version 0x%x", versionHex)
	}
	return major, minor, nil
}

//nolint:lll
type pythonData struct {
	// fileID keys the interpreter_offsets entry owned by this data.
	fileID host.FileID

	version uint16

	autoTLSKey libpf.SymbolValue

	// For Python 3.15+: tlsGilstate is the location of _Py_tss_gilstate.
	tlsGilstate *tls.Var

	noneStruct libpf.SymbolValue

	// vmStructs reflects the Python Interpreter introspection data we want
	// need to extract data from the runtime. The fields are named as they are
	// in the Python code. Eventually some of these fields will be read from
	// the Python introspection data, and matched using the reflection names.
	vmStructs struct {
		// https://github.com/python/cpython/blob/deaf509e8fc6e0363bd6f26d52ad42f976ec42f2/Include/cpython/object.h#L148
		PyTypeObject struct {
			BasicSize libpf.Address `name:"tp_basicsize"`
			Members   libpf.Address `name:"tp_members"`
		}
		// https://github.com/python/cpython/blob/deaf509e8fc6e0363bd6f26d52ad42f976ec42f2/Include/structmember.h#L18
		PyMemberDef struct {
			Sizeof libpf.Address
			Name   uint `name:"name"`
			Offset uint `name:"offset"`
		}
		// https://github.com/python/cpython/blob/deaf509e8fc6e0363bd6f26d52ad42f976ec42f2/Include/cpython/unicodeobject.h#L72
		PyASCIIObject struct {
			Data uint `name:"data"`
		}
		PyCodeObject struct {
			// Sizeof is PyCode_Type.tp_basicsize read from target memory; the
			// maxValue tag bounds it to prevent forged-size allocation bombs.
			Sizeof         uint `maxValue:"255"`
			ArgCount       uint `name:"co_argcount"`
			KwOnlyArgCount uint `name:"co_kwonlyargcount"`
			Flags          uint `name:"co_flags"`
			FirstLineno    uint `name:"co_firstlineno"`
			Filename       uint `name:"co_filename"`
			Name           uint `name:"co_name"`
			Lnotab         uint `name:"co_lnotab"`
			Linetable      uint `name:"co_linetable"` // Python 3.10+
			QualName       uint `name:"co_qualname"`  // Python 3.11+
		}
		// https://github.com/python/cpython/blob/deaf509e8fc6e0363bd6f26d52ad42f976ec42f2/Include/object.h#L109
		PyVarObject struct {
			ObSize uint `name:"ob_size"`
		}
		PyBytesObject struct {
			Sizeof uint
		}
		// https://github.com/python/cpython/blob/deaf509e8fc6e0363bd6f26d52ad42f976ec42f2/Include/cpython/pystate.h#L82
		PyThreadState struct {
			Frame uint `name:"frame" maxValue:"255"`
		}
		PyFrameObject struct {
			Back        uint `name:"f_back" maxValue:"120"`
			Code        uint `name:"f_code" maxValue:"120" allowZero:"true"`
			LastI       uint `name:"f_lasti" maxValue:"120"`
			EntryMember uint `maxValue:"127"` // field depends on python version
			EntryVal    uint // value depends on python version
		}
		// https://github.com/python/cpython/blob/v3.14.0/Include/cpython/code.h#L38
		// https://github.com/python/cpython/blob/v3.14.0/Include/internal/pycore_interpframe_structs.h#L42
		ThreadLocalBytecode struct {
			CodeArray uint `maxValue:"255"`
			Index     uint `maxValue:"124"`
		}
		// https://github.com/python/cpython/blob/deaf509e8fc6e0363bd6f26d52ad42f976ec42f2/Include/cpython/pystate.h#L38
		PyCFrame struct {
			CurrentFrame uint `name:"current_frame"`
		}
	}
}

var _ interpreter.Data = &pythonData{}

func (d *pythonData) String() string {
	return fmt.Sprintf("Python %d.%d", d.version>>8, d.version&0xff)
}

func (d *pythonData) Attach(_ interpreter.EbpfHandler, _ libpf.PID, bias libpf.Address,
	rm remotememory.RemoteMemory,
) (interpreter.Instance, error) {
	addrToCodeObject, err := freelru.New[libpf.Address, *pythonCodeObject](interpreter.LruFunctionCacheSize,
		libpf.Address.Hash32)
	if err != nil {
		return nil, err
	}

	i := &pythonInstance{
		d:                d,
		rm:               rm,
		bias:             bias,
		addrToCodeObject: addrToCodeObject,
	}

	switch {
	case d.version >= pythonVer(3, 11):
		i.getFuncOffset = walkLocationTable
	case d.version == pythonVer(3, 10):
		i.getFuncOffset = walkLineTable
	default:
		i.getFuncOffset = mapByteCodeIndexToLine
	}

	return i, nil
}

func (d *pythonData) Unload(ebpf interpreter.EbpfHandler) {
	if err := ebpf.DeleteInterpreterOffsets(d.fileID); err != nil {
		log.Warnf("Failed to unload Python interpreter offsets: %v", err)
	}
}

// pythonCodeObject contains the information we cache for a corresponding
// Python interpreter's PyCodeObject structures.
type pythonCodeObject struct {
	// As of Python 3.10 elements of PyCodeObject have changed and so we need
	// to handle them differently. To be able to do so we keep track of the python version.
	version uint16

	// name is the extracted co_name (the unqualified method or function name)
	name libpf.String

	// sourceFileName is the extracted co_filename field
	sourceFileName libpf.String

	// For Python version < 3.10 lineTable is the extracted co_lnotab, and contains the
	// "bytecode index" to "line number" mapping data.
	// For Python version >= 3.10 lineTable is the extracted co_linetable.
	lineTable []byte

	// firstLineNo is the extracted co_firstlineno field, and contains the line
	// number where the method definition in source code starts
	firstLineNo uint32

	// ebpfChecksum is the simple hash of few PyCodeObject fields sent from eBPF
	// to verify that the data we extracted from remote process is still valid
	ebpfChecksum uint32
}

// readVarint returns a variable length encoded unsigned integer from a location table entry.
func readVarint(r io.ByteReader) uint32 {
	val := uint32(0)
	b := byte(0x40)
	for shift := 0; b&0x40 != 0; shift += 6 {
		var err error
		b, err = r.ReadByte()
		if err != nil || b&0x80 != 0 {
			return 0
		}
		val |= uint32(b&0x3f) << shift
	}
	return val
}

// readSignedVarint returns a variable length encoded signed integer from a location table entry.
func readSignedVarint(r io.ByteReader) int32 {
	uval := readVarint(r)
	if uval&1 != 0 {
		return -int32(uval >> 1)
	}
	return int32(uval >> 1)
}

// walkLocationTable implements the algorithm to read entries from the location table.
// This was introduced in Python 3.11.
// https://github.com/python/cpython/blob/deaf509e8fc6e0363bd6f26d52ad42f976ec42f2/Objects/locations.md
//
//nolint:lll
func walkLocationTable(m *pythonCodeObject, bci uint32) uint32 {
	r := bytes.NewReader(m.lineTable)
	curI := uint32(0)
	line := int32(0)
	for curI <= bci {
		firstByte, err := r.ReadByte()
		if err != nil || firstByte&0x80 == 0 {
			log.Debugf("first byte: sync lost (%x) or error: %v",
				firstByte, err)
			return 0
		}

		code := (firstByte >> 3) & 15
		curI += uint32(firstByte&7) + 1

		// Handle the 16 possible different codes known as _PyCodeLocationInfoKind.
		//nolint:lll
		// https://github.com/python/cpython/blob/deaf509e8fc6e0363bd6f26d52ad42f976ec42f2/Include/cpython/code.h#L219
		switch code {
		case 0, 1, 2, 3, 4, 5, 6, 7, 8, 9:
			// PY_CODE_LOCATION_INFO_SHORT does not hold line information.
			_, _ = r.ReadByte()
		case 10, 11, 12:
			// PY_CODE_LOCATION_INFO_ONE_LINE embeds the line information in the code
			// follows two bytes containing new columns.
			line += int32(code - 10)
			_, _ = r.ReadByte()
			_, _ = r.ReadByte()
		case 13:
			// PY_CODE_LOCATION_INFO_NO_COLUMNS
			line += readSignedVarint(r)
		case 14:
			// PY_CODE_LOCATION_INFO_LONG
			line += readSignedVarint(r)
			_ = readVarint(r)
			_ = readVarint(r)
			_ = readVarint(r)
		case 15:
			// PY_CODE_LOCATION_INFO_NONE does not hold line information
			line = -1
		default:
			log.Debugf("Unexpected PyCodeLocationInfoKind %d", code)
			return 0
		}
	}
	if line < 0 {
		line = 0
	}
	return uint32(line)
}

// walkLineTable implements the algorithm to walk the line number table that was introduced
// with Python 3.10. While firstLineNo still holds the line number of the function, the line
// number table extends this information with the offset into this function.
func walkLineTable(m *pythonCodeObject, bci uint32) uint32 {
	// The co_linetab format is specified in python Objects/lnotab_notes.txt
	addrq := bci * 2
	lineTable := m.lineTable
	var line, start, end uint32
	for i := 0; i < len(lineTable); i += 2 {
		sDelta := lineTable[i]
		lDelta := int8(lineTable[i+1])
		start = end
		end = start + uint32(sDelta)
		if lDelta == -128 {
			// A line delta of -128 is a special indicator mentioned in
			// Objects/lnotab_notes.txt and indicates an invalid line number.
			if end > addrq {
				return 0
			}
			continue
		}
		line += uint32(lDelta)
		if end == start {
			continue
		}
		if end > addrq {
			return line
		}
	}
	return 0
}

func mapByteCodeIndexToLine(m *pythonCodeObject, bci uint32) uint32 {
	// The co_lntab format is specified in python Objects/lnotab_notes.txt
	lineno := uint32(0)
	addr := uint(0)
	// The lnotab length is checked to be even before it's extracted in getCodeObject()
	lnotab := m.lineTable
	for i := 0; i < len(lnotab); i += 2 {
		addr += uint(lnotab[i])
		if addr > uint(bci) {
			return lineno
		}
		lineno += uint32(lnotab[i+1])
		if lnotab[i+1] >= 0x80 {
			lineno -= 0x100
		}
	}
	return lineno
}

// getFuncOffsetFunc provides functionality to return a function offset from a PyCodeObject
type getFuncOffsetFunc func(m *pythonCodeObject, bci uint32) uint32

type pythonInstance struct {
	interpreter.InstanceStubs

	// Python symbolization metrics
	successCount atomic.Uint64
	failCount    atomic.Uint64

	d    *pythonData
	rm   remotememory.RemoteMemory
	bias libpf.Address

	// addrToCodeObject maps a Python Code object to a pythonCodeObject which caches
	// the needed data from it.
	addrToCodeObject *freelru.LRU[libpf.Address, *pythonCodeObject]

	// getFuncOffset provides fast access in order to get the function offset for different
	// Python interpreter versions.
	getFuncOffset getFuncOffsetFunc

	// procInfoInserted tracks whether we've already inserted process info into BPF maps.
	procInfoInserted bool

	// gilstateSettled is set once retrying to locate _Py_tss_gilstate is pointless.
	gilstateSettled bool
	libcInfo        libc.LibcInfo
	hasLibcInfo     bool
}

var _ interpreter.Instance = &pythonInstance{}

func (p *pythonInstance) GetAndResetMetrics() ([]metrics.Metric, error) {
	addrToCodeObjectStats := p.addrToCodeObject.ResetMetrics()

	return []metrics.Metric{
		{
			ID:    metrics.IDPythonSymbolizationSuccesses,
			Value: metrics.MetricValue(p.successCount.Swap(0)),
		},
		{
			ID:    metrics.IDPythonSymbolizationFailures,
			Value: metrics.MetricValue(p.failCount.Swap(0)),
		},
		{
			ID:    metrics.IDPythonAddrToCodeObjectHit,
			Value: metrics.MetricValue(addrToCodeObjectStats.Hits),
		},
		{
			ID:    metrics.IDPythonAddrToCodeObjectMiss,
			Value: metrics.MetricValue(addrToCodeObjectStats.Misses),
		},
		{
			ID:    metrics.IDPythonAddrToCodeObjectAdd,
			Value: metrics.MetricValue(addrToCodeObjectStats.Inserts),
		},
		{
			ID:    metrics.IDPythonAddrToCodeObjectDel,
			Value: metrics.MetricValue(addrToCodeObjectStats.Removals),
		},
	}, nil
}

func (p *pythonInstance) UpdateLibcInfo(ebpf interpreter.EbpfHandler, pid libpf.PID,
	libcInfo libc.LibcInfo) error {
	p.libcInfo = libcInfo
	p.hasLibcInfo = true
	return p.updateProcInfo(ebpf, pid)
}

// SynchronizeMappings retries locating _Py_tss_gilstate, as libpython might not
// have been relocated yet on earlier attempts.
func (p *pythonInstance) SynchronizeMappings(ebpf interpreter.EbpfHandler,
	_ reporter.ExecutableReporter, pr process.Process, _ []process.RawMapping) error {
	if !p.hasLibcInfo {
		return nil
	}
	return p.updateProcInfo(ebpf, pr.PID())
}

func (p *pythonInstance) updateProcInfo(ebpf interpreter.EbpfHandler, pid libpf.PID) error {
	d := p.d
	libcInfo := p.libcInfo

	// Prevent duplicate inserts
	if p.procInfoInserted && p.gilstateSettled {
		return nil
	}

	// Without _Py_tss_gilstate we need TSDInfo to access thread state via
	// pthread_getspecific. Since UpdateLibcInfo may be called multiple times
	// as LibcInfo is collected from multiple DSOs, wait until we have TSDInfo
	// before inserting proc data.
	tlsGilstate, settled := p.locateGilstate(libcInfo)
	if !tlsGilstate.Valid && (d.autoTLSKey == 0 || !libcInfo.HasTSDInfo()) {
		return nil
	}
	if p.procInfoInserted && !tlsGilstate.Valid {
		p.gilstateSettled = settled
		return nil
	}

	vm := &d.vmStructs

	cdata := support.PyProcInfo{
		AutoTLSKeyAddr: uint64(d.autoTLSKey) + uint64(p.bias),
		Tls_tstate:     tlsGilstate,
		TsdInfo:        libcInfo.TSDInfo,

		PyThreadState_frame:            uint8(vm.PyThreadState.Frame),
		PyCFrame_current_frame:         uint8(vm.PyCFrame.CurrentFrame),
		PyFrameObject_f_back:           uint8(vm.PyFrameObject.Back),
		PyFrameObject_f_code:           uint8(vm.PyFrameObject.Code),
		PyFrameObject_f_lasti:          uint8(vm.PyFrameObject.LastI),
		PyFrameObject_entry_member:     uint8(vm.PyFrameObject.EntryMember),
		PyFrameObject_entry_val:        uint8(vm.PyFrameObject.EntryVal),
		PyCodeObject_co_argcount:       uint8(vm.PyCodeObject.ArgCount),
		PyCodeObject_co_kwonlyargcount: uint8(vm.PyCodeObject.KwOnlyArgCount),
		PyCodeObject_co_flags:          uint8(vm.PyCodeObject.Flags),
		PyCodeObject_co_firstlineno:    uint8(vm.PyCodeObject.FirstLineno),
		PyCodeObject_sizeof:            uint8(vm.PyCodeObject.Sizeof),
		PyFrameObject_tlbc_index:       uint8(vm.ThreadLocalBytecode.Index),
	}
	if d.noneStruct != libpf.SymbolValue(0) {
		cdata.NoneStructAddr = uint64(d.noneStruct) + uint64(p.bias)
	}
	if d.version >= pythonVer(3, 11) && d.version < pythonVer(3, 13) {
		// During python 3.11 and 3.12 the PyThreadState.frame points to a _PyCFrame object:
		// from https://github.com/python/cpython/commit/f291404a802d6a1bc50f817c7a26ff3ac9a199ff
		// to   https://github.com/python/cpython/commit/006e44f9502308ec3d14424ad8bd774046f2be8e
		cdata.Frame_is_cframe = 1
	}
	if d.version >= pythonVer(3, 11) {
		cdata.Lasti_is_codeunit = 1
	}

	err := ebpf.UpdateProcData(libpf.Python, pid, unsafe.Pointer(&cdata))
	if err != nil {
		return err
	}

	p.procInfoInserted = true
	p.gilstateSettled = settled || tlsGilstate.Valid
	return err
}

// locateGilstate returns the TLS info for _Py_tss_gilstate and whether retrying
// later could change the result.
func (p *pythonInstance) locateGilstate(libcInfo libc.LibcInfo) (
	info support.TLSVarInfo, settled bool) {
	d := p.d
	if d.tlsGilstate == nil {
		return support.TLSVarInfo{}, true
	}

	info, pending, err := d.tlsGilstate.Locate(p.rm, p.bias)
	if err == nil && pending != nil {
		info, err = pending.VarInfo(libcInfo.DTVInfo)
	}
	if err != nil {
		log.Debugf("Python: _Py_tss_gilstate not located: %v", err)
		// Not yet relocated, or DTV info still missing
		temporary := errors.Is(err, tls.ErrUnresolved) || errors.Is(err, tls.ErrNeedDTV)
		return support.TLSVarInfo{}, !temporary
	}
	return info, true
}

func (p *pythonInstance) Detach(ebpf interpreter.EbpfHandler, pid libpf.PID) error {
	if !p.procInfoInserted {
		return nil
	}

	err := ebpf.DeleteProcData(libpf.Python, pid)
	if err != nil {
		return fmt.Errorf("failed to detach pythonInstance from PID %d: %v",
			pid, err)
	}
	return nil
}

// frozenNameToFileName convert special Python file names into real file names.
// Return the new file name or the unchanged input if it wasn't a frozen file name
// or the format was not as expected.
//
// Examples seen regularly with python3.7 and python3.8:
//
//	"<frozen importlib._bootstrap>" --> "_bootstrap.py"
//	"<frozen importlib._bootstrap_external>" --> "_bootstrap_external.py"
func frozenNameToFileName(sourceFileName string) (string, error) {
	if !strings.HasPrefix(sourceFileName, "<frozen ") {
		return sourceFileName, nil
	}

	if sourceFileName[len(sourceFileName)-1] != '>' {
		return "", fmt.Errorf("missing terminator in frozen file '%s'", sourceFileName)
	}

	b := strings.LastIndexByte(sourceFileName, '.') + 1
	if b == 0 {
		b = 8 // advance to file name, starting after '<frozen '
	}

	fName := sourceFileName[b : len(sourceFileName)-1]
	if fName == "" {
		return "", fmt.Errorf("unexpected empty frozen file '%s'", sourceFileName)
	}

	return fName + ".py", nil
}

func (p *pythonInstance) getCodeObject(addr libpf.Address,
	ebpfChecksum uint32,
) (*pythonCodeObject, error) {
	if addr == 0 {
		return nil, errors.New("failed to read code object: null pointer")
	}
	if ebpfChecksum != 0 {
		// A zero checksum indicates code object read failed in the kernel (e.g. paged out).
		if value, ok := p.addrToCodeObject.Get(addr); ok {
			m := value
			if m.ebpfChecksum == ebpfChecksum {
				return m, nil
			}
		}
	}

	vms := &p.d.vmStructs
	cobj := make([]byte, vms.PyCodeObject.Sizeof)
	if err := p.rm.Read(addr, cobj); err != nil {
		return nil, fmt.Errorf("failed to read code object: %v", err)
	}

	// Parse the PyCodeObject structure
	firstLineNo := npsr.Uint32(cobj, vms.PyCodeObject.FirstLineno)
	argCount := npsr.Uint32(cobj, vms.PyCodeObject.ArgCount)
	kwonlyArgCount := npsr.Uint32(cobj, vms.PyCodeObject.KwOnlyArgCount)
	flags := npsr.Uint32(cobj, vms.PyCodeObject.Flags)
	data := libpf.Address(vms.PyASCIIObject.Data)

	var lineInfoPtr libpf.Address
	if p.d.version < pythonVer(3, 10) {
		lineInfoPtr = npsr.Ptr(cobj, vms.PyCodeObject.Lnotab)
	} else {
		lineInfoPtr = npsr.Ptr(cobj, vms.PyCodeObject.Linetable)
	}

	var name string
	if vms.PyCodeObject.QualName != 0 {
		name = p.rm.String(data + npsr.Ptr(cobj, vms.PyCodeObject.QualName))
	}
	if name == "" {
		name = p.rm.String(data + npsr.Ptr(cobj, vms.PyCodeObject.Name))
	}
	if !util.IsValidString(name) {
		log.Debugf("Extracted invalid Python method/function name at 0x%x '%v'",
			addr, []byte(name))
		return nil, fmt.Errorf("extracted invalid Python method/function name from address 0x%x",
			addr)
	}

	sourcePath := p.rm.String(data + npsr.Ptr(cobj, vms.PyCodeObject.Filename))
	sourceFileName := ""

	// Correct frozen files to be displayed correctly in the UI
	sourceFileName, err := frozenNameToFileName(sourcePath)
	if err != nil {
		sourceFileName = sourcePath
	}
	if !util.IsValidString(sourceFileName) {
		log.Debugf("Extracted invalid Python source file name at 0x%x '%v'",
			addr, []byte(sourceFileName))
		return nil, fmt.Errorf("extracted invalid Python source file name from address 0x%x",
			addr)
	}

	ebpfChecksumCalculated := (argCount << 25) + (kwonlyArgCount << 18) +
		(flags << 10) + firstLineNo
	if ebpfChecksum != 0 && ebpfChecksum != ebpfChecksumCalculated {
		return nil, fmt.Errorf("read code object was stale: %x != %x",
			ebpfChecksum, ebpfChecksumCalculated)
	}

	lineTableSize := p.rm.Uint64(lineInfoPtr + libpf.Address(vms.PyVarObject.ObSize))
	if lineTableSize >= 0x10000 || (p.d.version < pythonVer(3, 11) && lineTableSize&1 != 0) {
		return nil, fmt.Errorf("invalid line table size (%v)", lineTableSize)
	}
	lineTable := make([]byte, lineTableSize)
	err = p.rm.Read(lineInfoPtr+libpf.Address(vms.PyBytesObject.Sizeof)-1, lineTable)
	if err != nil {
		return nil, fmt.Errorf("failed to read line table: %v", err)
	}

	pco := &pythonCodeObject{
		version:        p.d.version,
		name:           libpf.Intern(name),
		sourceFileName: libpf.Intern(sourceFileName),
		firstLineNo:    firstLineNo,
		lineTable:      lineTable,
		ebpfChecksum:   ebpfChecksumCalculated,
	}
	p.addrToCodeObject.Add(addr, pco)
	return pco, nil
}

const (
	bytecodeIndexMask    = 0x0fffffff
	unknownBytecodeIndex = bytecodeIndexMask
)

// CPython can free unused bytecode copies and reuse their TLBC indices
// between sampling and symbolization. If the slot is reused, the sampled
// instruction pointer may no longer refer to the current bytecode copy.
// https://github.com/python/cpython/blob/v3.14.0/Objects/codeobject.c#L3281-L3290
// https://github.com/python/cpython/blob/v3.14.0/Objects/codeobject.c#L3510-L3522
func (p *pythonInstance) threadLocalBytecodeIndex(code, instr libpf.Address, copyIndex uint64) uint32 {
	if instr&1 != 0 {
		return unknownBytecodeIndex
	}
	vms := &p.d.vmStructs
	sizeOffset := vms.PyVarObject.ObSize
	arrayOffset := vms.ThreadLocalBytecode.CodeArray
	if arrayOffset <= sizeOffset {
		return unknownBytecodeIndex
	}
	cobj := make([]byte, arrayOffset-sizeOffset+8)
	if err := p.rm.Read(code+libpf.Address(sizeOffset), cobj); err != nil {
		return unknownBytecodeIndex
	}
	units := npsr.Uint64(cobj, 0)
	array := npsr.Ptr(cobj, arrayOffset-sizeOffset)
	if array == 0 {
		return unknownBytecodeIndex
	}
	size := int64(p.rm.Uint64(array))
	if size <= 0 || copyIndex >= uint64(size) {
		return unknownBytecodeIndex
	}
	base := p.rm.Ptr(array + libpf.Address((copyIndex+1)*8))
	delta := uint64(instr - base)
	bytecodeIndex := delta / 2
	if base == 0 || delta&1 != 0 || bytecodeIndex >= units || delta > 0x10000000 {
		return unknownBytecodeIndex
	}
	return uint32(bytecodeIndex)
}

func (p *pythonInstance) Symbolize(ef libpf.EbpfFrame, frames *libpf.Frames, _ libpf.FrameMapping) error {
	if !ef.Type().IsInterpType(libpf.Python) {
		return interpreter.ErrMismatchInterpreterType
	}

	// Extract the Python frame bitfields from the file and line variables
	ptr := libpf.Address(ef.Variable(0))
	position := ef.Variable(1) >> 32
	objectID := uint32(ef.Variable(1))

	sfCounter := successfailurecounter.New(&p.successCount, &p.failCount)
	defer sfCounter.DefaultToFailure()

	// Extract and symbolize
	m, err := p.getCodeObject(ptr, objectID)
	if err != nil {
		return fmt.Errorf("failed to get python object %x: %v", objectID, err)
	}

	lastI := uint32(position) & bytecodeIndexMask
	if instr := ef.Data(); instr != 0 {
		// For TLBC frames, position holds the full copy index.
		lastI = p.threadLocalBytecodeIndex(ptr, libpf.Address(instr), position)
		if lastI == unknownBytecodeIndex {
			return errors.New("failed to resolve thread-local bytecode index")
		}
	}
	functionOffset := p.getFuncOffset(m, lastI)
	frames.Append(&libpf.Frame{
		Type:           libpf.PythonFrame,
		FunctionName:   m.name,
		SourceFile:     m.sourceFileName,
		SourceLine:     libpf.SourceLineno(m.firstLineNo + functionOffset),
		FunctionOffset: functionOffset,
	})

	sfCounter.ReportSuccess()
	return nil
}

// fieldByPythonName searches obj for a field by its Python name using the struct tags.
func fieldByPythonName(obj reflect.Value, fieldName string) reflect.Value {
	objType := obj.Type()
	for i := 0; i < obj.NumField(); i++ {
		objField := objType.Field(i)
		if nameTag, ok := objField.Tag.Lookup("name"); ok {
			for name := range strings.SplitSeq(nameTag, ",") {
				if name == fieldName {
					return obj.Field(i)
				}
			}
		}
		if fieldName == objField.Name {
			return obj.Field(i)
		}
	}
	return reflect.Value{}
}

// maxValueTag is the struct tag that bounds an introspection field read from
// target memory.
const maxValueTag = "maxValue"

// Tagged fields must be nonzero unless the offset explicitly allows zero.
func validateMaxValue(field reflect.StructField, value uint64) error {
	maxStr, ok := field.Tag.Lookup(maxValueTag)
	if !ok {
		return nil
	}
	maxVal, err := strconv.ParseUint(maxStr, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid %s maxValue tag %q: %v", field.Name, maxStr, err)
	}
	if value > maxVal || (value == 0 && field.Tag.Get("allowZero") != "true") {
		return fmt.Errorf("unexpected %s value %d (max %d)", field.Name, value, maxVal)
	}
	return nil
}

func (p *pythonData) validateVMStructs(hasTLBC bool) error {
	for group, obj := range reflect.ValueOf(&p.vmStructs).Elem().Fields() {
		if group.Name == "ThreadLocalBytecode" && !hasTLBC {
			continue
		}
		for field, value := range obj.Fields() {
			if p.version < pythonVer(3, 11) && field.Name == "EntryMember" {
				continue
			}
			if err := validateMaxValue(field, value.Uint()); err != nil {
				return fmt.Errorf("%s: %w", group.Name, err)
			}
		}
	}
	return nil
}

// fileMemory reads pointers from the ELF file. A pointer that the file stores
// as zero is taken from its RELATIVE relocation, as the dynamic loader does.
type fileMemory struct {
	ef     *pfelf.File
	rm     remotememory.RemoteMemory
	relocs map[libpf.Address]libpf.Address
}

func (m *fileMemory) ptr(addr libpf.Address) libpf.Address {
	if p := m.rm.Ptr(addr); p != 0 {
		return p
	}
	if m.relocs == nil {
		relocs, err := m.ef.RelativeRelocations()
		if err != nil {
			log.Debugf("failed to read RELATIVE relocations: %v", err)
		}
		m.relocs = relocs
	}
	return m.relocs[addr]
}

func (m *fileMemory) stringPtr(addr libpf.Address) string {
	if p := m.ptr(addr); p != 0 {
		return m.rm.String(p)
	}
	return ""
}

func (d *pythonData) readIntrospectionData(mem *fileMemory, symbol libpf.SymbolName,
	vmObj any,
) error {
	ef := mem.ef
	typeData, err := ef.LookupSymbolAddress(symbol)
	if err != nil {
		return fmt.Errorf("symbol '%s' not found", symbol)
	}
	rm := ef.GetRemoteMemory()
	vms := &d.vmStructs
	typedataAddress := libpf.Address(typeData)
	reflection := reflect.ValueOf(vmObj).Elem()
	if field, ok := reflection.Type().FieldByName("Sizeof"); ok {
		size := rm.Uint64(typedataAddress + vms.PyTypeObject.BasicSize)
		if err := validateMaxValue(field, size); err != nil {
			return err
		}
		reflection.FieldByIndex(field.Index).SetUint(size)
	}

	membersPtr := mem.ptr(typedataAddress + vms.PyTypeObject.Members)
	if membersPtr == 0 {
		return nil
	}

	membersEnd := membersPtr + maxPyMemberDefs*vms.PyMemberDef.Sizeof
	for addr := membersPtr; addr < membersEnd; addr += vms.PyMemberDef.Sizeof {
		memberName := mem.stringPtr(addr + libpf.Address(vms.PyMemberDef.Name))
		if memberName == "" {
			break
		}
		if f := fieldByPythonName(reflection, memberName); f.IsValid() {
			offset := rm.Uint32(addr + libpf.Address(vms.PyMemberDef.Offset))
			f.SetUint(uint64(offset))
		}
	}
	return nil
}

// gilstateAccessor reaches the thread state bound to the OS thread. It reads
// the autoTSSkey up to Python 3.14, and the non-exported thread-local
// _Py_tss_gilstate from 3.15 on.
const gilstateAccessor libpf.SymbolName = "PyGILState_GetThisThreadState"

// decodeStub will resolve a given symbol, extract the code for it, and analyze
// the code to resolve specified argument parameter to the first jump/call.
func decodeStub(ef *pfelf.File, memoryBase libpf.SymbolValue,
	symbolName libpf.SymbolName,
) (libpf.SymbolValue, error) {
	// Read and decode the code for the symbol
	sym, code, err := ef.SymbolData(symbolName, 64)
	if err != nil {
		return libpf.SymbolValueInvalid, fmt.Errorf("unable to read '%s': %v",
			symbolName, err)
	}
	var value libpf.SymbolValue
	switch ef.Machine {
	case elf.EM_AARCH64:
		value, err = decodeStubArgumentARM64(code, uint64(sym.Address), memoryBase), nil
	case elf.EM_X86_64:
		value, err = decodeStubArgumentAMD64(code, uint64(sym.Address), uint64(memoryBase))
	default:
		return libpf.SymbolValueInvalid, fmt.Errorf("unsupported arch %s", ef.Machine.String())
	}

	// Sanity check the value range and alignment
	if err != nil || value%4 != 0 {
		return libpf.SymbolValueInvalid, fmt.Errorf("decode stub %s 0x%x %s failed (0x%x):  %v",
			symbolName, sym.Address, hex.Dump(code), value, err)
	}
	// If base symbol (_PyRuntime) is not provided, accept any found value.
	if memoryBase == 0 && value != 0 {
		return value, nil
	}
	// Check that the found value is within reasonable distance from the given symbol.
	if value > memoryBase && value < memoryBase+4096 {
		return value, nil
	}
	return libpf.SymbolValueInvalid, fmt.Errorf("decode stub %s 0x%x %s failed (0x%x)",
		symbolName, sym.Address, hex.Dump(code), value)
}

func GetLoader(_ Config) interpreter.Loader {
	return interpreter.NewLoader(loader, []interpreter.InterpreterResource{
		{MapName: BPFMapName, ProgID: uint32(support.ProgUnwindPython), ProgName: "unwind_python"},
	})
}

func (p *pythonData) parseDebugHeader(rm remotememory.RemoteMemory, runtime libpf.Address,
) (hasTLBC bool, err error) {
	// Field positions within _Py_DebugOffsets, in uint64 units.
	var currentFrameOffset, frameOffset, obSizeOffset, asciiSizeOffset uint
	var basicSizeOffset uint
	switch p.version {
	case pythonVer(3, 13):
		currentFrameOffset, frameOffset, obSizeOffset, asciiSizeOffset = 23, 28, 65, 70
	case pythonVer(3, 14):
		currentFrameOffset, frameOffset, obSizeOffset, asciiSizeOffset = 26, 31, 75, 80
	case pythonVer(3, 15):
		currentFrameOffset, frameOffset, obSizeOffset, asciiSizeOffset = 26, 39, 87, 92
		basicSizeOffset = 64
	default:
		return false, fmt.Errorf("unsupported CPython debug offsets version: %#x", p.version)
	}

	const uint64Size = 8
	headerSize := (asciiSizeOffset + 1) * uint64Size
	header := make([]byte, headerSize)
	if err := rm.Read(runtime, header); err != nil {
		return false, fmt.Errorf("read CPython debug offsets: %w", err)
	}
	if pfunsafe.ToString(header[:uint64Size]) != "xdebugpy" {
		return false, errors.New("invalid CPython debug cookie")
	}
	readUint64 := func(offset uint) uint64 { return npsr.Uint64(header, offset*uint64Size) }
	if version := readUint64(1); version>>16 != uint64(p.version) {
		return false, fmt.Errorf("CPython debug offsets version %#x does not match Python %d.%d",
			version, p.version>>8, p.version&0xff)
	}

	vms := &p.vmStructs
	obSize := libpf.Address(readUint64(obSizeOffset))
	asciiBytes := readUint64(asciiSizeOffset)
	if obSize < libpf.Address(vms.PyVarObject.ObSize) || asciiBytes == 0 {
		return false, errors.New("invalid CPython object offsets")
	}

	// Adjust type offsets for the object header size.
	delta := obSize - libpf.Address(vms.PyVarObject.ObSize)
	basicSize := vms.PyTypeObject.BasicSize + delta
	members := vms.PyTypeObject.Members + delta
	if basicSizeOffset != 0 {
		basicSize = libpf.Address(readUint64(basicSizeOffset))
	}
	if basicSize <= obSize || basicSize >= members {
		return false, errors.New("invalid CPython type offsets")
	}

	vms.PyTypeObject.BasicSize = basicSize
	vms.PyTypeObject.Members = members
	vms.PyThreadState.Frame = uint(readUint64(currentFrameOffset))
	// eBPF reads 128 frame bytes. f_executable may be at offset 0.
	vms.PyFrameObject.Back = uint(readUint64(frameOffset + 1))
	vms.PyFrameObject.Code = uint(readUint64(frameOffset + 2))
	vms.PyFrameObject.LastI = uint(readUint64(frameOffset + 3))
	vms.PyFrameObject.EntryMember = uint(readUint64(frameOffset + 5))
	vms.PyVarObject.ObSize = uint(obSize)
	vms.PyASCIIObject.Data = uint(asciiBytes)

	switch freeThreaded := readUint64(2); freeThreaded {
	case 0:
		return false, nil
	case 1:
		if p.version >= pythonVer(3, 14) {
			// code_object follows interpreter_frame (8 uint64 fields).
			vms.ThreadLocalBytecode.Index = uint(readUint64(frameOffset + 7))
			vms.ThreadLocalBytecode.CodeArray = uint(readUint64(frameOffset + 8 + 10))
			return true, nil
		}
	default:
		return false, fmt.Errorf("invalid CPython free_threaded flag: %d", freeThreaded)
	}
	return false, nil
}

func loader(ebpf interpreter.EbpfHandler, info *interpreter.LoaderInfo) (interpreter.Data, error) {
	mainDSO := false
	major := uint16(0)
	minor := uint16(0)
	matches := libpythonRegex.FindStringSubmatch(info.FileName())
	if matches == nil {
		mainDSO = true
		matches = pythonRegex.FindStringSubmatch(info.FileName())
	}
	if matches == nil {
		if !strings.HasPrefix(path.Base(info.FileName()), "python") {
			return nil, nil
		}
	} else {
		majorValue, _ := strconv.ParseUint(matches[1], 10, 16)
		minorValue, _ := strconv.ParseUint(matches[2], 10, 16)
		major = uint16(majorValue)
		minor = uint16(minorValue)
	}

	ef, err := info.GetELF()
	if err != nil {
		return nil, err
	}
	if major == 0 {
		majorFromSym, minorFromSym, versionErr := readPyVersionHex(ef)
		if versionErr != nil {
			return nil, nil
		}
		major = uint16(majorFromSym)
		minor = uint16(minorFromSym)
	}

	if mainDSO {
		var needed []string
		needed, err = ef.DynString(elf.DT_NEEDED)
		if err != nil {
			return nil, err
		}
		if slices.ContainsFunc(needed, libpythonRegex.MatchString) {
			// 'python' linked with 'libpython'. The beef is in the library,
			// so do not try to inspect the shim main binary.
			return nil, nil
		}
	}

	var pyruntimeAddr, autoTLSKey libpf.SymbolValue
	version := pythonVer(major, minor)

	minVer := pythonVer(3, 6)
	maxVer := pythonVer(3, 15)
	if version < minVer || version > maxVer {
		return nil, fmt.Errorf("unsupported Python %d.%d (need >= %d.%d and <= %d.%d)",
			major, minor,
			(minVer>>8)&0xff, minVer&0xff,
			(maxVer>>8)&0xff, maxVer&0xff)
	}

	if version >= pythonVer(3, 7) {
		if pyruntimeAddr, err = ef.LookupSymbolAddress("_PyRuntime"); err != nil {
			return nil, fmt.Errorf("_PyRuntime not defined: %v", err)
		}
	}

	// Python 3.15 replaced autoTSSkey with the thread-local _Py_tss_gilstate,
	// which is located below.
	if version < pythonVer(3, 15) {
		// Calls first: PyThread_tss_get(autoTSSKey)
		autoTLSKey, err = decodeStub(ef, pyruntimeAddr, gilstateAccessor)
		if autoTLSKey == libpf.SymbolValueInvalid {
			return nil, fmt.Errorf("unable to resolve autoTLSKey %v", err)
		}
	}
	if version >= pythonVer(3, 7) && version < pythonVer(3, 15) && autoTLSKey%8 == 0 {
		// On Python 3.7+, the call is to PyThread_tss_get, but can get optimized to
		// call directly pthread_getspecific. So we might be finding the address
		// for "Py_tss_t" or "pthread_key_t" depending on call target.
		// Technically it would be best to resolve the jmp/call destination, but
		// finding the jump slot name requires fairly complex plt relocation parsing.
		// Instead this assumes that the TLS key address should be addr%8==4. This
		// is because Py_tss_t consists of two "int" types and we want the latter.
		// The first "int" is guaranteed to be aligned to 8, because in struct _PyRuntime
		// it follows a pointer field.
		autoTLSKey += 4
	}

	interpRanges, err := findInterpreterRanges(info, ef)
	if err != nil {
		return nil, err
	}

	// The thread state is read from the gilstate, the thread state bound to
	// the OS thread. Unlike the attached thread state (_Py_tss_tstate on 3.13+),
	// it is not cleared when the thread releases the GIL, e.g. while running
	// native code. Python 3.15+ keeps it in a thread-local variable instead of
	// in pthread TSS.
	var tlsGilstate *tls.Var
	if version >= pythonVer(3, 15) {
		v, err := tls.ResolveAccessor(ef, gilstateAccessor)
		if err != nil {
			return nil, fmt.Errorf("failed to locate _Py_tss_gilstate: %v", err)
		}
		tlsGilstate = &v
	}

	pd := &pythonData{
		fileID:      info.FileID(),
		version:     version,
		autoTLSKey:  autoTLSKey,
		tlsGilstate: tlsGilstate,
	}
	vms := &pd.vmStructs

	if version >= pythonVer(3, 13) {
		// CPython commit 7199584ac8632eab57612f595a7162ab8d2ebbc0 makes
		// `f_executable` (referred to here as `f_code` in most places) point to
		// `Py_None` for the top level frame that's entered from the C side,
		// while before it was pointing to the trampoline, which was a valid
		// code object.
		//
		// `Py_None` obviously is not a valid code object, and if we try to
		// decode it we get bad names / lines tables, so we need to identify
		// this case, and stop unwinding on the eBPF side.
		//
		// Detecting `Py_None` is quite simple, it's the address of the exported
		// `_Py_NoneStruct` symbol, so we get that address here and pass it to
		// eBPF, so it knows when to stop.
		if pd.noneStruct, err = ef.LookupSymbolAddress("_Py_NoneStruct"); err != nil {
			return nil, fmt.Errorf("_Py_NoneStruct not defined: %v", err)
		}
	}

	// Introspection data not available for these structures
	vms.PyTypeObject.BasicSize = 32
	vms.PyTypeObject.Members = 240
	vms.PyMemberDef.Name = 0
	vms.PyMemberDef.Offset = 16
	vms.PyMemberDef.Sizeof = 40

	vms.PyASCIIObject.Data = 48
	vms.PyVarObject.ObSize = 16
	vms.PyThreadState.Frame = 24

	var hasTLBC bool
	switch version {
	case pythonVer(3, 10):
		// Python 3.10 exposes f_lasti through a getter instead of tp_members.
		vms.PyFrameObject.LastI = 96
	case pythonVer(3, 11):
		// Starting with 3.11 we no longer can extract needed information from
		// PyFrameObject. In addition PyFrameObject was replaced with _PyInterpreterFrame.
		// The following offsets come from _PyInterpreterFrame but we continue to use
		// PyFrameObject as the structure name, since the struct elements serve the same
		// function as before.
		vms.PyFrameObject.Code = 32
		vms.PyFrameObject.LastI = 56       // _Py_CODEUNIT *prev_instr
		vms.PyFrameObject.Back = 48        // struct _PyInterpreterFrame *previous
		vms.PyFrameObject.EntryMember = 68 // bool is_entry
		vms.PyFrameObject.EntryVal = 1     // true, from stdbool.h
		// frame got removed in PyThreadState but we can use cframe instead.
		vms.PyThreadState.Frame = 56
		vms.PyCFrame.CurrentFrame = 8
	case pythonVer(3, 12):
		// Entry frame detection changed due to the shim frame
		// https://github.com/python/cpython/commit/1e197e63e21f77b102ff2601a549dda4b6439455
		vms.PyFrameObject.Code = 0
		vms.PyFrameObject.LastI = 56       // _Py_CODEUNIT *prev_instr
		vms.PyFrameObject.Back = 8         // struct _PyInterpreterFrame *previous
		vms.PyFrameObject.EntryMember = 70 // char owner
		vms.PyFrameObject.EntryVal = 3     // enum _frameowner, FRAME_OWNED_BY_CSTACK
		vms.PyThreadState.Frame = 56
		vms.PyCFrame.CurrentFrame = 0
		vms.PyASCIIObject.Data = 40
	default:
		if version >= pythonVer(3, 13) {
			vms.PyFrameObject.EntryVal = 3
			hasTLBC, err = pd.parseDebugHeader(ef.GetRemoteMemory(), libpf.Address(pyruntimeAddr))
			if err != nil {
				return nil, err
			}
		}
	}

	// Read the introspection data from objects types that have it
	mem := &fileMemory{ef: ef, rm: ef.GetRemoteMemory()}
	if err := pd.readIntrospectionData(mem, "PyCode_Type", &vms.PyCodeObject); err != nil {
		return nil, err
	}
	if err := pd.readIntrospectionData(mem, "PyFrame_Type", &vms.PyFrameObject); err != nil {
		return nil, err
	}
	if err := pd.readIntrospectionData(mem, "PyBytes_Type", &vms.PyBytesObject); err != nil {
		return nil, err
	}

	if err := pd.validateVMStructs(hasTLBC); err != nil {
		return nil, err
	}

	if err := ebpf.UpdateInterpreterOffsets(support.ProgUnwindPython, info.FileID(),
		interpRanges); err != nil {
		return nil, err
	}

	return pd, nil
}

func findInterpreterRanges(info *interpreter.LoaderInfo, ef *pfelf.File,
) (interpRanges []util.Range, err error) {
	// The Python main interpreter loop history in CPython git is:
	//
	//nolint:lll
	// 87af12bff33 v3.11 2022-02-15 _PyEval_EvalFrameDefault(PyThreadState*,_PyInterpreterFrame*,int)
	// ae0a2b75625 v3.10 2021-06-25 _PyEval_EvalFrameDefault(PyThreadState*,_interpreter_frame*,int)
	// 0b72b23fb0c v3.9  2020-03-12 _PyEval_EvalFrameDefault(PyThreadState*,PyFrameObject*,int)
	// 3cebf938727 v3.6  2016-09-05 _PyEval_EvalFrameDefault(PyFrameObject*,int)
	// 49fd7fa4431 v3.0  2006-04-21 PyEval_EvalFrameEx(PyFrameObject*,int)
	var interp *libpf.Symbol
	if interp, err = ef.LookupSymbol("_PyEval_EvalFrameDefault"); err != nil {
		interp, err = ef.LookupSymbol("PyEval_EvalFrameEx")
	}
	if err != nil {
		return nil, errors.New("no _PyEval_EvalFrameDefault/PyEval_EvalFrameEx symbol found")
	}
	interpRanges = make([]util.Range, 0, 2)
	interpRanges = append(interpRanges, util.Range{
		Start: uint64(interp.Address),
		End:   uint64(interp.Address) + interp.Size,
	})
	coldRange, err := findColdRange(info, ef, interp)
	if err != nil {
		log.Debugf("failed to recover python ranges %s: %s", info.FileName(), err.Error())
	}
	if coldRange != (util.Range{}) {
		interpRanges = append(interpRanges, coldRange)
	}
	return interpRanges, nil
}

// findColdRange finds a relative jump from the _PyEval_EvalFrameDefault outside itself
// (to _PyEval_EvalFrameDefault.cold symbol) and then recovers the .cold range.
// findColdRange returns the util.Range of the `.cold` symbol or an empty util.Range
// https://github.com/open-telemetry/opentelemetry-ebpf-profiler/issues/416
func findColdRange(info *interpreter.LoaderInfo, ef *pfelf.File, interp *libpf.Symbol) (util.Range, error) {
	if ef.Machine != elf.EM_X86_64 {
		return util.Range{}, nil
	}
	const maxCodeSize = 128 * 1024 // observed ~65k in the wild
	code, err := ef.ReadSymbolData(interp, maxCodeSize)
	if err != nil {
		return util.Range{}, err
	}
	dst, err := amd.FindExternalJump(code, interp)
	if err != nil || dst == 0 {
		return util.Range{}, err
	}
	if bb := info.Intervals().Find(uint64(dst)); bb != nil {
		return util.Range{
			Start: bb.Start,
			End:   bb.End,
		}, nil
	}
	return util.Range{}, errors.New("cold range not found")
}
