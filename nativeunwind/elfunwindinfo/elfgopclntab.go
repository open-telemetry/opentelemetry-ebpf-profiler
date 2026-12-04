// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// This implements Go 1.2+ .pclntab symbol parsing as defined
// in http://golang.org/s/go12symtab. The Golang runtime implementation of
// this is in go/src/runtime/symtab.go, but unfortunately it is not exported.

package elfunwindinfo // import "go.opentelemetry.io/ebpf-profiler/nativeunwind/elfunwindinfo"

import (
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"go/version"
	"io"
	"sort"
	"strings"
	"sync"
	"unsafe"

	lru "github.com/elastic/go-freelru"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/hash"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfbufio"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfunsafe"
	sdtypes "go.opentelemetry.io/ebpf-profiler/nativeunwind/stackdeltatypes"
	"go.opentelemetry.io/ebpf-profiler/support"
)

const (
	// maximum pclntab (or rodata segment) size to inspect. The .gopclntab is
	// often huge. Host agent binaries have about 32M .rodata, so allow for more.
	maxBytesGoPclntab = 128 * 1024 * 1024

	// internally used gopclntab version
	goInvalid = 0
	go1_2     = 2
	go1_16    = 16
	go1_18    = 18
	go1_20    = 20

	// Offset of the text field in moduledata struct for Go 1.16+
	// https://github.com/golang/go/blob/release-branch.go1.16/src/runtime/symtab.go#L370
	textOffset = 22 * 8
	// section name for the module data for Go 1.26+
	moduleDataSectionName = ".go.module"

	// funcIndexStride is the number of function map entries per in-memory
	// index entry used by Symbolize (256 * 8 = 2 KiB window for Go 1.18+).
	funcIndexStride = 256

	// funcDataCacheSize bounds the per-binary LRU of decoded function
	// descriptors used by Symbolize.
	funcDataCacheSize = 1024

	// cuFileCacheSize bounds the per-binary LRU mapping CU file-table
	// indices to interned source file paths.
	cuFileCacheSize = 256
)

// errNoPclntab is returned if the file has no .gopclntab data and
// is therefore not a (or not a fully-intact) Go binary.
var errNoPclntab = errors.New("no gopclntab section found")

func goMagicToVersion(magic uint32) uint8 {
	// pclntab header magic bytes identifying Go version
	switch magic {
	case 0xfffffffb: // Go 1.2
		return go1_2
	case 0xfffffffa: // Go 1.16
		return go1_16
	case 0xfffffff0: // Go 1.18
		return go1_18
	case 0xfffffff1: // Go 1.20
		return go1_20
	default:
		return goInvalid
	}
}

// pclntabHeader is the Golang pclntab header structure
type pclntabHeader struct {
	// magic is one of the magicGo1_xx constants identifying the version
	magic uint32
	// pad is unused and is needed for alignment
	pad uint16
	// quantum is the CPU instruction size alignment (e.g. 1 for x86, 4 for arm)
	quantum uint8
	// ptrSize is the CPU pointer size in bytes
	ptrSize uint8
	// numFuncs is the number of function definitions to follow
	numFuncs uint64
}

// pclntabHeader116 is the Golang pclntab header structure starting Go 1.16
// structural definition of this is found in go/src/runtime/symtab.go as pcHeader
type pclntabHeader116 struct {
	pclntabHeader
	nfiles         uint
	funcnameOffset uintptr
	cuOffset       uintptr
	filetabOffset  uintptr
	pctabOffset    uintptr
	pclnOffset     uintptr
}

// pclntabHeader118 is the Golang pclntab header structure starting Go 1.18
// structural definition of this is found in go/src/runtime/symtab.go as pcHeader
type pclntabHeader118 struct {
	pclntabHeader
	nfiles         uint
	textStart      uintptr
	funcnameOffset uintptr
	cuOffset       uintptr
	filetabOffset  uintptr
	pctabOffset    uintptr
	pclnOffset     uintptr
}

// pclntabFunc is the common portion of the Golang function definition.
type pclntabFunc struct {
	// The actual data is preceded with the function start PC value, which is
	// a pointer (pre-Go1.18) or fixed 32-bit offset from .text start (Go1.18+).
	// startPc                   uintptr | uint32
	nameOff, argsSize, frameSize int32
	pcspOff, pcfileOff, pclnOff  int32
	nfuncData, npcData           int32
}

// pcval describes a Program Counter (pc) and a value (val) associated with it,
// as well as the source of the remaining pcval data. The meaning of the value
// depends on which table is being processed. It can signify the Stack Delta in
// bytes, the source filename index, or the source line number.
type pcval struct {
	rd io.ReaderAt
	// off and end delimit the not yet buffered table data in rd.
	off, end int64
	// buf[pos:n] is the buffered, not yet decoded table data. Indexes are
	// used instead of a sub-slice so that copying a pcval is safe.
	buf    [64]byte
	pos, n int

	pcStart uint
	pcEnd   uint
	val     int32
	quantum uint8
}

// pclntabHeaderSize returns the minimal pclntab header size.
func pclntabHeaderSize() int {
	return int(unsafe.Sizeof(pclntabHeader{}))
}

// pclntabHeaderSignature returns a byte slice that can be
// used to verify if some bytes represent a valid pclntab header.
func pclntabHeaderSignature(arch elf.Machine) []byte {
	var quantum byte

	switch arch {
	case elf.EM_X86_64:
		quantum = 0x1
	case elf.EM_AARCH64:
		quantum = 0x4
	}

	//  - the first byte is ignored and not included in this signature
	//    as it is different per Go version (see magicGo1_XX)
	//  - next three bytes are 0xff (shared on magicGo1_XX)
	//  - pad is zero (two bytes)
	//  - quantum depends on the architecture
	//  - ptrSize is 8 for 64 bit systems (arm64 and amd64)

	return []byte{0xff, 0xff, 0xff, 0x00, 0x00, quantum, 0x08}
}

// reset positions p on the first entry of the pcval table at [off, end) of rd.
// It reports false if that first entry could not be loaded, in which case val
// is still the -1 sentinel and the table must not be used.
func (p *pcval) reset(rd io.ReaderAt, off, end int64, pc uint, quantum uint8) bool {
	p.rd = rd
	p.off = off
	p.end = end
	p.pos = 0
	p.n = 0
	p.pcStart = 0
	p.pcEnd = pc
	p.val = -1
	p.quantum = quantum
	return p.step()
}

// newPcval returns the pcval table at [off, end) of rd, positioned on its first
// entry. It reports false if that first entry could not be loaded, in which
// case val is still the -1 sentinel and the table must not be used: callers of
// the parse loops below read val before their first step, so a sentinel value
// would be emitted as unwind information.
func newPcval(rd io.ReaderAt, off, end int64, pc uint, quantum uint8) (pcval, bool) {
	var p pcval
	ok := p.reset(rd, off, end, pc, quantum)
	return p, ok
}

// peekByte returns the next table byte without consuming it. It reports false
// at the end of the table or on read error.
func (p *pcval) peekByte() (byte, bool) {
	if p.pos == p.n {
		if p.off >= p.end {
			return 0, false
		}
		want := min(int64(len(p.buf)), p.end-p.off)
		n, _ := p.rd.ReadAt(p.buf[:want], p.off)
		if n <= 0 {
			return 0, false
		}
		p.off += int64(n)
		p.pos, p.n = 0, n
	}
	return p.buf[p.pos], true
}

// getInt reads one zig-zag encoded integer. It reports false if the data ends
// in the middle of the encoding: a truncated value is otherwise
// indistinguishable from a real zero, which would let a malformed table
// decode as a valid entry.
func (p *pcval) getInt() (uint32, bool) {
	var v, shift uint32
	for {
		b, ok := p.peekByte()
		if !ok {
			return 0, false
		}
		p.pos++
		v |= (uint32(b) & 0x7F) << shift
		if b&0x80 == 0 {
			break
		}
		shift += 7
	}
	return v, true
}

// step executes one line of the pcval table. Returns true on success.
func (p *pcval) step() bool {
	if b, ok := p.peekByte(); !ok || b == 0 {
		return false
	}
	p.pcStart = p.pcEnd
	d, ok := p.getInt()
	if !ok {
		return false
	}
	if d&1 != 0 {
		d = ^(d >> 1)
	} else {
		d >>= 1
	}
	// Both values are decoded before either is applied, so that a truncated
	// entry leaves val and pcEnd untouched rather than half updated.
	pcDelta, ok := p.getInt()
	if !ok {
		return false
	}
	p.val += int32(d)
	p.pcEnd += uint(pcDelta) * uint(p.quantum)
	return true
}

// searchGoPclntab uses heuristic to find the gopclntab from RO data. It
// returns the offset and size of the candidate in ef.Underlying(), or a zero
// size if none is found.
func searchGoPclntab(ef *pfelf.File) (int64, uintptr, error) {
	// The sections headers are not available for coredump testing, because they are
	// not inside any PT_LOAD segment. And in the case ofwhere they might be available
	// because of alignment they are likely not usable, e.g. the musl C-library will
	// reuse that area via malloc.
	//
	// Go does emit "runtime.pclntab" and "runtime.epclntab" symbols of the .gopclntab
	// too, but these are not dynamic, and we'd need the full symbol table from
	// the .symtab section to get them. This means that these symbols are not present
	// in the symbol hash table, nor in the .dynsym symbol table available via dynamic
	// section.
	//
	// So the only thing that works for ELF files inside core dump files is to use
	// a heuristic to find the .gopclntab from the RO data segment based on its header.

	signature := pclntabHeaderSignature(ef.Machine)
	r := ef.Underlying()
	rdr := pfbufio.Reader{}
	defer rdr.Release()

	for i := range ef.Progs {
		p := &ef.Progs[i]
		// Search for the .rodata (read-only) and .data.rel.ro (read-write which gets
		// turned into read-only after relocations handling via GNU_RELRO header).
		if p.Type != elf.PT_LOAD || p.Flags&elf.PF_X == elf.PF_X || p.Flags&elf.PF_R != elf.PF_R {
			continue
		}

		// Skip segments that are too small anyway.
		if p.Filesz < uint64(pclntabHeaderSize()) {
			continue
		}
		if p.Filesz > maxBytesGoPclntab {
			return 0, 0, fmt.Errorf("segment size %d is too large", p.Filesz)
		}

		// The signature skips the first header byte (differs on magicGo1_XXX),
		// so start searching at offset 1.
		rdr.Init(r, int64(p.Off), int64(p.Filesz))
		if _, err := rdr.Seek(1, io.SeekStart); err != nil {
			return 0, 0, err
		}
		for {
			pos, err := rdr.SearchSlice(signature)
			if err == io.EOF {
				break
			}
			if err != nil {
				return 0, 0, err
			}
			candidate := uint64(pos - 1)
			if p.Filesz-candidate < uint64(pclntabHeaderSize()) {
				break
			}

			// Check the 'magic' against supported list, and if valid, use this
			// location as the .gopclntab base. Otherwise, continue just search
			// for next candidate location.
			var magic uint32
			if _, err := r.ReadAt(pfunsafe.FromPointer(&magic),
				int64(p.Off+candidate)); err != nil {
				return 0, 0, err
			}
			if goMagicToVersion(magic) != goInvalid {
				return int64(p.Off + candidate), uintptr(p.Filesz - candidate), nil
			}
		}
	}

	return 0, 0, nil
}

// findGoPclntab locates the .gopclntab in a given pfelf.File. It returns the
// offset and size of the data in ef.Underlying(), or a zero size if not found.
func findGoPclntab(ef *pfelf.File) (offset int64, size uintptr, err error) {
	if ef.InsideCore {
		// Section tables not available. Use heuristic. Ignore errors as
		// this might not be a Go binary.
		offset, size, _ = searchGoPclntab(ef)
	} else if s := ef.Section(".gopclntab"); s != nil {
		if s.Flags&elf.SHF_COMPRESSED != 0 {
			return 0, 0, errors.New("compressed .gopclntab section not supported")
		}
		if s.FileSize > maxBytesGoPclntab {
			return 0, 0, fmt.Errorf(".gopclntab section size %d is too large", s.FileSize)
		}
		offset, size = int64(s.Offset), uintptr(s.FileSize)
	} else if s := ef.Section(".go.buildinfo"); s != nil {
		// This looks like Go binary. Lookup the runtime.pclntab symbols,
		// as the .gopclntab section is not available on PIE binaries.
		// A full symbol table read is needed as these are not dynamic symbols.
		// Consequently these symbols might be unavailable on a stripped binary.
		var start, end libpf.SymbolValue
		ef.VisitSymbols(func(sym libpf.Symbol) bool {
			switch sym.Name {
			case "runtime.pclntab":
				start = sym.Address
			case "runtime.epclntab":
				end = sym.Address
			}
			return start == 0 || end == 0
		})
		if start == 0 || end == 0 {
			// It seems the Go binary was stripped. So we use the heuristic approach
			// to get the stack deltas.
			if offset, size, err = searchGoPclntab(ef); err != nil {
				return 0, 0, fmt.Errorf("failed to search .gopclntab: %v", err)
			}
		} else {
			if start >= end {
				return 0, 0, fmt.Errorf("invalid .gopclntab symbols: %v-%v", start, end)
			}
			if end-start > maxBytesGoPclntab {
				return 0, 0, fmt.Errorf(".gopclntab size %d is too large", end-start)
			}
			p := ef.ProgByVirtualAddress(uint64(start))
			if p == nil || uint64(end) > p.Vaddr+p.Filesz {
				return 0, 0, errors.New("failed to load .gopclntab via symbols: " +
					"unmappable virtual address")
			}
			offset = int64(p.Off) + int64(start) - int64(p.Vaddr)
			size = uintptr(end - start)
		}
	}
	return offset, size, nil
}

// funcData caches the decoded symbolization metadata for one function.
type funcData struct {
	startPc   uintptr
	npcData   int32
	funcName  libpf.String
	pcfileOff int32
	pclnOff   int32
}

func hashUintptr(v uintptr) uint32 {
	return uint32(hash.Uint64(uint64(v)))
}

func hashInt32(v int32) uint32 {
	return uint32(hash.Uint64(uint64(uint32(v))))
}

// Gopclntab is the API for extracting data from .gopclntab
type Gopclntab struct {
	// dataRef keeps r open.
	dataRef io.Closer
	// r holds the .gopclntab at [headerOffset, headerOffset+size). All other
	// offsets are relative to headerOffset.
	r            libpf.ViewAtReader
	headerOffset int64
	size         uintptr

	textStart uintptr
	textEnd   uintptr
	numFuncs  int
	numFiles  uint

	version     uint8
	quantum     uint8
	ptrSize     uint8
	funSize     uint8
	funcMapSize uint8

	funcnameOffset uintptr
	cuOffset       uintptr
	filetabOffset  uintptr
	pctabOffset    uintptr
	pclnOffset     uintptr

	// mu protects the Symbolize state and reusable scratch buffers below.
	mu sync.Mutex
	// funcIndex holds the PC of every funcIndexStride-th function map entry,
	// plus the terminating sentinel entry, to locate the function map block
	// to binary search without I/O.
	funcIndex     []uintptr
	funcDataCache *lru.LRU[uintptr, *funcData]
	cuFileCache   *lru.LRU[int32, libpf.String]
	initFailed    bool
	// scratch and pcv are reused across Symbolize calls under mu so they do
	// not escape to the heap on every ReadAt interface call.
	scratch [128]byte
	pcv     pcval
}

// readAt reads len(p) bytes at offset off of the .gopclntab.
func (g *Gopclntab) readAt(p []byte, off uintptr) bool {
	if off > g.size || uintptr(len(p)) > g.size-off {
		return false
	}
	n, _ := g.r.ReadAt(p, g.headerOffset+int64(off))
	return n == len(p)
}

// internString returns the interned string at offset within the table
// [start, end), reusing g.scratch (caller must hold g.mu).
func (g *Gopclntab) internString(start, end uintptr, offset int) libpf.String {
	if offset < 0 || uintptr(offset) >= end-start {
		return libpf.NullString
	}
	s, _ := libpf.InternCString(g.r, g.headerOffset+int64(start)+int64(offset),
		g.headerOffset+int64(end), g.scratch[:])
	return s
}

// getCUFileOffset returns the filetab offset of the cutab entry at index, or
// -1 if out of bounds (caller must hold g.mu).
func (g *Gopclntab) getCUFileOffset(index int) int {
	off := 4 * index
	if off < 0 || uintptr(off)+4 > g.filetabOffset-g.cuOffset {
		return -1
	}
	if !g.readAt(g.scratch[:4], g.cuOffset+uintptr(off)) {
		return -1
	}
	return int(int32(binary.LittleEndian.Uint32(g.scratch[:4])))
}

// walkFuncMap streams the function lookup map and function descriptors through
// two independent 64 KiB pfbufio readers so sequential scans do not thrash
// the File's 4 KiB page cache.
func (g *Gopclntab) walkFuncMap(
	visitor func(pc, endPc uintptr, fun *pclntabFunc) error,
) (start, end uintptr, err error) {
	mapRdr := pfbufio.Reader{}
	mapRdr.Init(g.r, g.headerOffset+int64(g.pclnOffset),
		int64(g.numFuncs+1)*int64(g.funcMapSize))
	defer mapRdr.Release()

	descRdr := pfbufio.Reader{}
	descRdr.Init(g.r, g.headerOffset+int64(g.pclnOffset), int64(g.size-g.pclnOffset))
	defer descRdr.Release()

	pcSize := int(g.ptrSize)
	if g.version >= go1_18 {
		pcSize = 4
	}
	descSize := pcSize + int(unsafe.Sizeof(pclntabFunc{}))

	readMapEntry := func() (uintptr, uintptr, error) {
		b, err := mapRdr.ReadN(int(g.funcMapSize))
		if err != nil {
			return 0, 0, err
		}
		if g.version >= go1_18 {
			return g.textStart + uintptr(binary.LittleEndian.Uint32(b[0:4])),
				uintptr(binary.LittleEndian.Uint32(b[4:8])), nil
		}
		return uintptr(binary.LittleEndian.Uint64(b[0:8])),
			uintptr(binary.LittleEndian.Uint64(b[8:16])), nil
	}

	readSentinelPC := func() (uintptr, error) {
		b, err := mapRdr.ReadN(pcSize)
		if err != nil {
			return 0, err
		}
		if g.version >= go1_18 {
			return g.textStart + uintptr(binary.LittleEndian.Uint32(b)), nil
		}
		return uintptr(binary.LittleEndian.Uint64(b)), nil
	}

	if g.numFuncs == 0 {
		pc, err := readSentinelPC()
		return pc, pc, err
	}

	startPc, funcOff, err := readMapEntry()
	if err != nil {
		return 0, 0, fmt.Errorf("func 0 map entry is unreadable: %w", err)
	}
	pc := startPc
	for i := 0; i < g.numFuncs; i++ {
		if _, err := descRdr.Seek(int64(funcOff), io.SeekStart); err != nil {
			return 0, 0, fmt.Errorf("func %d descriptor is invalid: %w", i, err)
		}
		data, err := descRdr.ReadN(descSize)
		if err != nil {
			return 0, 0, fmt.Errorf("func %d descriptor is invalid: %w", i, err)
		}
		var funcPc uintptr
		if g.version >= go1_18 {
			funcPc = g.textStart + uintptr(binary.LittleEndian.Uint32(data[0:4]))
		} else {
			funcPc = uintptr(binary.LittleEndian.Uint64(data[0:8]))
		}
		if pc != funcPc {
			return 0, 0, fmt.Errorf("func %d descriptor is invalid (pc %x/%x)", i, pc, funcPc)
		}
		fun := (*pclntabFunc)(unsafe.Pointer(&data[pcSize]))

		var endPc, nextOff uintptr
		if i+1 < g.numFuncs {
			endPc, nextOff, err = readMapEntry()
		} else {
			endPc, err = readSentinelPC()
		}
		if err != nil {
			return 0, 0, fmt.Errorf("func %d map entry is unreadable: %w", i+1, err)
		}

		if err := visitor(pc, endPc, fun); err != nil {
			return 0, 0, err
		}
		pc = endPc
		funcOff = nextOff
	}
	return startPc, pc, nil
}

// LookupSymbols searches for the given symbols in .gopclntab, filling Address
// and Size for each symbol found. Unresolved symbols keep Address == 0.
func (g *Gopclntab) LookupSymbols(symbols []libpf.Symbol) error {
	pending := make(map[libpf.SymbolName]int, len(symbols))
	for i, sym := range symbols {
		if sym.Address == 0 && sym.Size == 0 {
			pending[sym.Name] = i
		}
	}
	if len(pending) == 0 {
		return nil
	}

	offsets := make(map[int32]int, len(pending))
	rdr := pfbufio.Reader{}
	defer rdr.Release()
	rdr.Init(g.r, g.headerOffset+int64(g.funcnameOffset), int64(g.cuOffset-g.funcnameOffset))
	err := rdr.WalkAllStrings(func(offs int64, name string) error {
		if idx, ok := pending[libpf.SymbolName(name)]; ok {
			delete(pending, libpf.SymbolName(name))
			offsets[int32(offs)] = idx
			if len(pending) == 0 {
				return io.EOF
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if len(offsets) == 0 {
		return nil
	}

	_, _, err = g.walkFuncMap(func(pc, endPc uintptr, fun *pclntabFunc) error {
		if idx, ok := offsets[fun.nameOff]; ok {
			symbols[idx].Address = libpf.SymbolValue(pc)
			symbols[idx].Size = uint64(endPc - pc)
			delete(offsets, fun.nameOff)
			if len(offsets) == 0 {
				return io.EOF
			}
		}
		return nil
	})
	if err != nil && err != io.EOF {
		return err
	}
	return nil
}

// NewGopclntab parses and returns the parsed data for further operations.
// Returns ErrNoPclntab when the file contains no gopclntab data.
func NewGopclntab(ef *pfelf.File) (*Gopclntab, error) {
	headerOffset, dataLen, err := findGoPclntab(ef)
	if err != nil {
		return nil, err
	}
	if dataLen == 0 {
		return nil, errNoPclntab
	}

	hdrSize := uintptr(pclntabHeaderSize())
	if dataLen < hdrSize {
		return nil, fmt.Errorf(".gopclntab is too short (%v)", dataLen)
	}

	// Read the largest supported header, or as much as is available.
	var hdr118 pclntabHeader118
	hdrBytes := pfunsafe.FromPointer(&hdr118)
	hdrBytes = hdrBytes[:min(uintptr(len(hdrBytes)), dataLen)]
	r := ef.Underlying()
	if _, err = r.ReadAt(hdrBytes, headerOffset); err != nil {
		return nil, fmt.Errorf("failed to read .gopclntab header: %w", err)
	}

	hdr := &hdr118.pclntabHeader
	g := &Gopclntab{
		r:            r,
		headerOffset: headerOffset,
		size:         dataLen,
		version:      goMagicToVersion(hdr.magic),
		quantum:      hdr.quantum,
		ptrSize:      hdr.ptrSize,
		funSize:      hdr.ptrSize + uint8(unsafe.Sizeof(pclntabFunc{})),
		funcMapSize:  hdr.ptrSize * 2,
		numFuncs:     int(hdr.numFuncs),
	}
	if hdr.pad != 0 || hdr.ptrSize != 8 {
		g.version = goInvalid
	}

	switch g.version {
	case go1_16:
		hdrSize = unsafe.Sizeof(pclntabHeader116{})
		if dataLen < hdrSize {
			return nil, fmt.Errorf("too short header (%v)", dataLen)
		}
		hdr116 := (*pclntabHeader116)(unsafe.Pointer(&hdr118))
		g.numFiles = hdr116.nfiles
		g.funcnameOffset = hdr116.funcnameOffset
		g.cuOffset = hdr116.cuOffset
		g.filetabOffset = hdr116.filetabOffset
		g.pctabOffset = hdr116.pctabOffset
		g.pclnOffset = hdr116.pclnOffset
	case go1_18, go1_20:
		hdrSize = unsafe.Sizeof(pclntabHeader118{})
		if dataLen < hdrSize {
			return nil, fmt.Errorf("too short header (%v)", dataLen)
		}
		g.numFiles = hdr118.nfiles
		g.funcnameOffset = hdr118.funcnameOffset
		g.cuOffset = hdr118.cuOffset
		g.filetabOffset = hdr118.filetabOffset
		g.pctabOffset = hdr118.pctabOffset
		g.pclnOffset = hdr118.pclnOffset
		g.textStart = hdr118.textStart
		if g.textStart == 0 {
			// Starting from Go 1.26, textStart address in pclntab is always set to 0.
			// Therefore we need to get it from either `runtime.text` symbol or moduledata.
			// Note that it does not always match the address of `.text` section
			// (for example with cgo binaries or when built with -linkmode=external).
			g.textStart, err = findTextStart(ef)
			if err != nil {
				return nil, fmt.Errorf("failed to find text start: %w", err)
			}
		}
		// With the change of the type of the first field of _func in Go 1.18, this
		// value is now hard coded.
		//
		//nolint:lll
		// See https://github.com/golang/go/blob/6df0957060b1315db4fd6a359eefc3ee92fcc198/src/debug/gosym/pclntab.go#L376-L382
		g.funcMapSize = 2 * 4
		g.funSize = 4 + uint8(unsafe.Sizeof(pclntabFunc{}))
	default:
		return nil, fmt.Errorf("unsupported header: %x, %x, %x", hdr.magic, hdr.pad, hdr.ptrSize)
	}

	if g.funcnameOffset >= g.cuOffset ||
		g.cuOffset >= g.filetabOffset ||
		g.filetabOffset >= g.pctabOffset ||
		g.pctabOffset >= g.pclnOffset ||
		g.pclnOffset >= dataLen ||
		uint64(g.numFuncs)+1 > uint64(dataLen-g.pclnOffset)/uint64(g.funcMapSize) {
		return nil, fmt.Errorf("corrupt header (%x < %x < %x < %x < %x)",
			g.funcnameOffset, g.cuOffset, g.filetabOffset, g.pctabOffset, g.pclnOffset)
	}

	g.dataRef = ef.Take()
	return g, nil
}

// Close releases the pfelf reader reference and symbolization caches.
func (g *Gopclntab) Close() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.funcDataCache != nil {
		g.funcDataCache.Purge()
		g.funcDataCache = nil
	}
	if g.cuFileCache != nil {
		g.cuFileCache.Purge()
		g.cuFileCache = nil
	}
	g.funcIndex = nil
	g.initFailed = false
	g.r = nil
	if g.dataRef == nil {
		return nil
	}
	ref := g.dataRef
	g.dataRef = nil
	return ref.Close()
}

// getFuncMapEntry returns the entry at 'index' from the gopclntab function
// lookup map (caller must hold g.mu).
func (g *Gopclntab) getFuncMapEntry(index int) (pc, funcOff uintptr, ok bool) {
	off := g.pclnOffset + uintptr(index)*uintptr(g.funcMapSize)
	data := g.scratch[:g.funcMapSize]
	if !g.readAt(data, off) {
		return 0, 0, false
	}
	if g.version >= go1_18 {
		//nolint:lll
		// See: https://github.com/golang/go/blob/6df0957060b1315db4fd6a359eefc3ee92fcc198/src/debug/gosym/pclntab.go#L401-L413
		return g.textStart + uintptr(binary.LittleEndian.Uint32(data[0:4])),
			uintptr(binary.LittleEndian.Uint32(data[4:8])), true
	}
	return uintptr(binary.LittleEndian.Uint64(data[0:8])),
		uintptr(binary.LittleEndian.Uint64(data[8:16])), true
}

// getFunc returns the gopclntab function data and its start address (caller
// must hold g.mu).
func (g *Gopclntab) getFunc(funcOff uintptr) (uintptr, pclntabFunc, bool) {
	// Get the function data. Compare without overflowing, making sure
	// funcOff+funSize does not wrap around.
	functabLen := g.size - g.pclnOffset
	if funcOff > functabLen || functabLen-funcOff < uintptr(g.funSize) {
		return 0, pclntabFunc{}, false
	}
	// The function data is preceded by its start PC: see pclntabFunc.
	data := g.scratch[:g.funSize]
	if !g.readAt(data, g.pclnOffset+funcOff) {
		return 0, pclntabFunc{}, false
	}
	var pc uintptr
	if g.version >= go1_18 {
		pc = g.textStart + uintptr(binary.LittleEndian.Uint32(data))
		data = data[4:]
	} else {
		pc = uintptr(binary.LittleEndian.Uint64(data))
		data = data[g.ptrSize:]
	}
	var fun pclntabFunc
	copy(pfunsafe.FromPointer(&fun), data)
	return pc, fun, true
}

// resetPcval positions p on the first entry of the pcval table at offs.
// The offset comes from the function descriptor, which is untrusted data from
// the profiled executable, so it is bounds checked here.
//
// An error is returned if the table cannot be used, either because the offset
// is out of bounds or because it does not start with a usable entry. The Go
// linker reserves a zero byte at pctab[0] so that a function without pcval
// data refers to it by offset zero, and all four call sites check for that
// before calling. A non-zero offset that yields no entry means the pclntab is
// malformed.
//
// The value of the first entry is also rejected if it is negative. This is
// what the -1 sentinel of an unpopulated pcval decodes to, and reaching it
// does not require a truncated table: a non-canonical encoding of zero, such
// as 0x80 0x00, steps successfully while leaving the sentinel in place. The
// only tables read here hold a stack pointer delta, a file index or a line
// number, none of which starts out negative, so the check costs nothing.
func (g *Gopclntab) resetPcval(p *pcval, offs int32, startPc uint) error {
	pctabLen := g.pclnOffset - g.pctabOffset
	if offs < 0 || uintptr(offs) >= pctabLen {
		return fmt.Errorf("pcval offset %d out of bounds (pctab size %d)",
			offs, pctabLen)
	}
	if !p.reset(g.r, g.headerOffset+int64(g.pctabOffset)+int64(offs),
		g.headerOffset+int64(g.pclnOffset), startPc, g.quantum) {
		return fmt.Errorf("pcval table at offset %d has no valid first entry", offs)
	}
	if p.val < 0 {
		return fmt.Errorf("pcval table at offset %d starts with negative value %d",
			offs, p.val)
	}
	return nil
}

// getPcval returns the pcval table at given offset with 'startPc' as the pc
// start value.
func (g *Gopclntab) getPcval(offs int32, startPc uint) (pcval, error) {
	var p pcval
	if err := g.resetPcval(&p, offs, startPc); err != nil {
		return pcval{}, err
	}
	return p, nil
}

// mapPcval steps the given pcval table until matching PC is found and returns
// the value, reusing g.pcv (caller must hold g.mu).
func (g *Gopclntab) mapPcval(offs int32, startPc, pc uint) (int32, bool) {
	if err := g.resetPcval(&g.pcv, offs, startPc); err != nil {
		return 0, false
	}
	for pc >= g.pcv.pcEnd {
		if ok := g.pcv.step(); !ok {
			return 0, false
		}
	}
	return g.pcv.val, true
}

// initSymbolization builds the in-memory sparse index of the function lookup
// map (including the terminating sentinel entry) and allocates the small LRU
// caches used by Symbolize (caller must hold g.mu).
func (g *Gopclntab) initSymbolization() error {
	rdr := pfbufio.Reader{}
	defer rdr.Release()
	rdr.Init(g.r, g.headerOffset+int64(g.pclnOffset),
		int64(g.numFuncs+1)*int64(g.funcMapSize))

	pcSize := int(g.ptrSize)
	if g.version >= go1_18 {
		pcSize = 4
	}
	readPCAt := func(entryIdx int) (uintptr, error) {
		if _, err := rdr.Seek(int64(entryIdx)*int64(g.funcMapSize), io.SeekStart); err != nil {
			return 0, err
		}
		b, err := rdr.ReadN(pcSize)
		if err != nil {
			return 0, err
		}
		if g.version >= go1_18 {
			return g.textStart + uintptr(binary.LittleEndian.Uint32(b)), nil
		}
		return uintptr(binary.LittleEndian.Uint64(b)), nil
	}

	index := make([]uintptr, 0, g.numFuncs/funcIndexStride+2)
	for i := 0; i < g.numFuncs; i += funcIndexStride {
		pc, err := readPCAt(i)
		if err != nil {
			return err
		}
		index = append(index, pc)
	}
	endPc, err := readPCAt(g.numFuncs)
	if err != nil {
		return err
	}
	index = append(index, endPc)

	funcDataCache, err := lru.New[uintptr, *funcData](funcDataCacheSize, hashUintptr)
	if err != nil {
		return err
	}
	cuFileCache, err := lru.New[int32, libpf.String](cuFileCacheSize, hashInt32)
	if err != nil {
		return err
	}
	g.textEnd = endPc
	g.funcIndex = index
	g.funcDataCache = funcDataCache
	g.cuFileCache = cuFileCache
	return nil
}

// findFunc returns the index of the function map entry covering pc, or -1
// (caller must hold g.mu).
func (g *Gopclntab) findFunc(pc uintptr) int {
	// Locate the block in memory, then binary search it. The search lambda
	// makes 'sort.Search' return the first entry that is larger than the pc.
	// Thus -1 is needed to get index for the first entry which is equal or
	// less than pc.
	block := sort.Search(len(g.funcIndex), func(i int) bool {
		return g.funcIndex[i] > pc
	}) - 1
	if block < 0 {
		return -1
	}
	lo := block * funcIndexStride
	n := min(funcIndexStride, g.numFuncs+1-lo)
	failed := false
	index := lo + sort.Search(n, func(i int) bool {
		funcPc, _, ok := g.getFuncMapEntry(lo + i)
		failed = failed || !ok
		return !ok || funcPc > pc
	}) - 1
	if failed || index >= g.numFuncs {
		return -1
	}
	return index
}

// getCachedFuncData returns the decoded symbolization metadata for funcOff
// (caller must hold g.mu).
func (g *Gopclntab) getCachedFuncData(funcOff uintptr) *funcData {
	if fd, ok := g.funcDataCache.Get(funcOff); ok {
		return fd
	}
	funcPc, fun, ok := g.getFunc(funcOff)
	if !ok {
		return nil
	}
	fd := &funcData{
		startPc:   funcPc,
		npcData:   fun.npcData,
		funcName:  g.internString(g.funcnameOffset, g.cuOffset, int(fun.nameOff)),
		pcfileOff: fun.pcfileOff,
		pclnOff:   fun.pclnOff,
	}
	g.funcDataCache.Add(funcOff, fd)
	return fd
}

// getCachedCUFile returns the interned source filename for cuIndex (caller
// must hold g.mu).
func (g *Gopclntab) getCachedCUFile(cuIndex int32) libpf.String {
	if s, ok := g.cuFileCache.Get(cuIndex); ok {
		return s
	}
	fileOff := g.getCUFileOffset(int(cuIndex))
	if fileOff < 0 {
		return libpf.NullString
	}
	s := g.internString(g.filetabOffset, g.pctabOffset, fileOff)
	g.cuFileCache.Add(cuIndex, s)
	return s
}

// Symbolize returns the file, line and function information for given PC.
func (g *Gopclntab) Symbolize(pc uintptr) (sourceFile libpf.String, line uint, funcName libpf.String) {
	g.mu.Lock()
	defer g.mu.Unlock()

	if g.funcIndex == nil {
		if g.r == nil || g.initFailed {
			return libpf.NullString, 0, libpf.NullString
		}
		if g.initSymbolization() != nil {
			g.initFailed = true
			return libpf.NullString, 0, libpf.NullString
		}
	}

	if pc < g.funcIndex[0] || pc >= g.textEnd {
		return libpf.NullString, 0, libpf.NullString
	}

	index := g.findFunc(pc)
	if index < 0 {
		return libpf.NullString, 0, libpf.NullString
	}

	mapPc, funcOff, ok := g.getFuncMapEntry(index)
	if !ok {
		return libpf.NullString, 0, libpf.NullString
	}
	fd := g.getCachedFuncData(funcOff)
	if fd == nil || mapPc != fd.startPc {
		return libpf.NullString, 0, libpf.NullString
	}

	funcName = fd.funcName
	if fd.pcfileOff != 0 {
		if fileIndex, ok := g.mapPcval(fd.pcfileOff, uint(fd.startPc), uint(pc)); ok {
			sourceFile = g.getCachedCUFile(fileIndex + fd.npcData)
		}
	}
	if fd.pclnOff != 0 {
		if lineNo, ok := g.mapPcval(fd.pclnOff, uint(fd.startPc), uint(pc)); ok {
			line = uint(lineNo)
		}
	}
	return sourceFile, line, funcName
}

func findTextStart(ef *pfelf.File) (uintptr, error) {
	// Get textstart from moduledata
	// Starting from Go 1.26, moduledata has its own `.go.module` section.
	// Since this function is expected to be called only for Go 1.26+ binaries,
	// we can expect that the section exists and error out if it does not.
	moduleDataSection := ef.Section(moduleDataSectionName)
	if moduleDataSection == nil || moduleDataSection.Type == elf.SHT_NOBITS {
		return 0, errors.New("could not find .go.module section or it is empty")
	}

	var textBytes [8]byte
	_, err := moduleDataSection.ReadAt(textBytes[:], textOffset)
	if err != nil {
		return 0, fmt.Errorf("could not read .go.module section at offset %v: %w", textOffset, err)
	}

	return uintptr(binary.LittleEndian.Uint64(textBytes[:])), nil
}

type strategy uint8

const (
	strategyUnknown strategy = iota
	strategyFramePointer
	strategyDeltasWithFrame
	strategyDeltasWithoutFrame
)

// noFPSourceSuffixes lists the go runtime source files that call assembly code
// which trashes RBP. These source files need to use explicit SP delta so that
// RBP can be recovered, and be then further used for frame pointer based unwinding.
// This lists the most notable problem cases from Go runtime.
// TODO(tteras) Go Runtime files calling internal.bytealg.Index* may need to be added here.
var noFPSourceSuffixes = []string{
	"/src/crypto/sha1/sha1.go",
	"/src/crypto/sha256/sha256.go",
	"/src/crypto/sha512/sha512.go",
	"/src/crypto/elliptic/p256_asm.go",
	"/src/internal/cpu/cpu_arm64.go",
	"/src/internal/cpu/cpu_x86.go",
	"golang.org/x/crypto/curve25519/curve25519_amd64.go",
	"golang.org/x/crypto/chacha20poly1305/chacha20poly1305_amd64.go",
}

// getSourceFileStrategyX86 categorizes sourceFile's unwinding strategy based on its name for amd64
// strategyUnknown is returned if normal strategy resolution should be used.
func getSourceFileStrategyX86(sourceFile string) strategy {
	// Most of the assembly code needs explicit SP delta as they do not
	// create stack frame. Do not recover RBP as it is not modified.
	if strings.HasSuffix(sourceFile, ".s") {
		return strategyDeltasWithoutFrame
	}
	// Check for the Go source files needing SP delta unwinding to recover RBP
	for _, suffix := range noFPSourceSuffixes {
		if strings.HasSuffix(sourceFile, suffix) {
			return strategyDeltasWithFrame
		}
	}
	return strategyUnknown
}

// getFunctionDelta determines the special unwind opcode if needed
func getFunctionUnwindInfo(sourceFile string, arch elf.Machine, useFP bool) *sdtypes.UnwindInfo {
	unwindInfoFramePointerOrStop := &sdtypes.UnwindInfoStop
	unwindInfoGoAsmcgocallOrStop := &sdtypes.UnwindInfoStop
	unwindInfoGoMorestackOrStop := &sdtypes.UnwindInfoStop
	if useFP {
		unwindInfoFramePointerOrStop = &sdtypes.UnwindInfoFramePointer
		unwindInfoGoAsmcgocallOrStop = &sdtypes.UnwindInfoGoAsmcgocall
		unwindInfoGoMorestackOrStop = &sdtypes.UnwindInfoGoMorestack
	}

	switch sourceFile {
	case "runtime.goexit", "runtime.mstart":
		// goexit - return address in all goroutine stacks
		// mstart - topmost for the go runtime main stacks
		return &sdtypes.UnwindInfoStop
	case "runtime.mcall": // unsupported at this time
		return &sdtypes.UnwindInfoStop
	case "runtime.asmcgocall":
		if arch == elf.EM_AARCH64 {
			// On arm64 r29 is overwritten with g0's frame pointer, so the FP chain
			// is broken across the stack switch. Recover the user goroutine's saved
			// context and continue FP unwinding there.
			return unwindInfoGoAsmcgocallOrStop
		}
		// asmcgocall FP is valid only on x86-64
		return unwindInfoFramePointerOrStop
	case "runtime.morestack":
		// morestack clears the frame pointer before calling newstack, but first
		// saves the caller's sp/pc/bp into the goroutine's gobuf, so the caller
		// frame is recovered from there.
		// Note that runtime.morestack_noctxt is deliberately not handled: it only
		// clears the context register and jumps to morestack, so at that point
		// nothing has been saved yet.
		return unwindInfoGoMorestackOrStop
	case "runtime.systemstack", "runtime.nanotime1", "time.now", "runtime.walltime":
		// functions which preserve the frame pointer chain across the g0/user stack boundary
		// so that the standard FP unwinding traverses it naturally.
		return unwindInfoFramePointerOrStop
	case "runtime.sigreturn", "runtime.sigreturn__sigaction":
		// signal frame restorers
		return &sdtypes.UnwindInfoSignal
	}
	return nil
}

// parseX86pclntabFunc extracts interval information from x86_64 based pclntabFunc.
func parseX86pclntabFunc(bb *sdtypes.BasicBlock, p *pcval, s strategy) error {
	for ok := true; ok; ok = p.step() {
		info := sdtypes.UnwindInfo{
			BaseReg: support.UnwindRegSp,
			Param:   p.val + 8,
		}
		if s == strategyDeltasWithFrame && info.Param >= 16 {
			info.AuxBaseReg = support.UnwindRegCfa
			info.AuxParam = -16
		}
		bb.Deltas.Add(uint32(p.pcStart), info)
	}
	return nil
}

// parseArm64pclntabFunc extracts interval information from ARM64 based pclntabFunc.
func parseArm64pclntabFunc(bb *sdtypes.BasicBlock, p *pcval, s strategy) error {
	for ok := true; ok; ok = p.step() {
		var info sdtypes.UnwindInfo
		if p.val == 0 {
			// Return instruction, function prologue or leaf function body: unwind via LR.
			info = sdtypes.UnwindInfoLR
		} else {
			// Regular basic block in the function body: unwind via SP.
			info = sdtypes.UnwindInfo{
				// Unwind via SP offset.
				BaseReg: support.UnwindRegSp,
				Param:   p.val,
			}
			if s == strategyDeltasWithFrame {
				// On ARM64, the previous LR value is stored to top-of-stack.
				info.AuxBaseReg = support.UnwindRegSp
				info.AuxParam = 0
			}
		}
		bb.Deltas.Add(uint32(p.pcStart), info)
	}

	return nil
}

func resolveCUStrategies(r libpf.ViewAtReader, g *Gopclntab,
	getSourceFileStrategy func(sourceFile string) strategy) (map[int]strategy, error) {
	rdr := pfbufio.Reader{}
	defer rdr.Release()

	// Walk all filenames and record the ones needing a strategy
	offsetStrategy := make(map[int]strategy)
	rdr.InitFromView(r, g.headerOffset+int64(g.filetabOffset), int64(g.pctabOffset-g.filetabOffset))
	err := rdr.WalkStrings(int(g.numFiles), func(offs int64, filename string) error {
		if s := getSourceFileStrategy(filename); s != strategyUnknown {
			offsetStrategy[int(offs)] = s
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	// Walk cutab indexes and map them to strategy
	cuStrategy := make(map[int]strategy)
	rdr.InitFromView(r, g.headerOffset+int64(g.cuOffset), int64(g.filetabOffset-g.cuOffset))
	var offset uint32
	for idx := 0; ; idx++ {
		if _, err = rdr.Read(pfunsafe.FromPointer(&offset)); err != nil {
			if err != io.EOF {
				return nil, err
			}
			break
		}
		if s, ok := offsetStrategy[int(offset)]; ok {
			cuStrategy[idx] = s
		}
	}

	return cuStrategy, nil
}

func resolveFunctionUnwindInfo(r libpf.ViewAtReader, g *Gopclntab, arch elf.Machine, useFP bool) (map[int32]*sdtypes.UnwindInfo, error) {
	rdr := pfbufio.Reader{}
	defer rdr.Release()

	functionInfo := make(map[int32]*sdtypes.UnwindInfo)
	rdr.InitFromView(r, g.headerOffset+int64(g.funcnameOffset), int64(g.cuOffset-g.funcnameOffset))
	err := rdr.WalkAllStrings(func(offs int64, funcName string) error {
		if info := getFunctionUnwindInfo(funcName, arch, useFP); info != nil {
			functionInfo[int32(offs)] = info
		}
		return nil
	})
	return functionInfo, err
}

// Parse Golang .gopclntab spdelta tables and try to produce minified intervals
// by using large frame pointer ranges when possible
func (ee *elfExtractor) parseGoPclntab() error {
	g, err := NewGopclntab(ee.file)
	if errors.Is(err, errNoPclntab) {
		return nil
	}
	if err != nil {
		return err
	}
	defer g.Close()

	// Get target machine architecture for the ELF file
	arch := ee.file.Machine
	defaultStrategy := strategyFramePointer
	useFP := true
	var parsePclntab func(bb *sdtypes.BasicBlock, p *pcval, s strategy) error
	var cuStrategy map[int]strategy

	switch arch {
	case elf.EM_X86_64:
		parsePclntab = parseX86pclntabFunc
		// Go uses frame-pointers by default since Go 1.7, but unfortunately
		// it is not necessarily available when in code from non-Golang source
		// files, such as the assembly, of the Go runtime.
		// Since Golang binaries are huge statically compiled executables and
		// would fill up our precious kernel delta maps fast, the strategy is to
		// create deltastack maps for non-Go source files only, and otherwise
		// cover the vast majority with "use frame pointer" stack delta.
		cuStrategy, err = resolveCUStrategies(ee.file.Underlying(), g, getSourceFileStrategyX86)
		if err != nil {
			return fmt.Errorf("cutab: %v", err)
		}
	case elf.EM_AARCH64:
		parsePclntab = parseArm64pclntabFunc
		// Go 1.20 and earlier did not maintain frame pointers properly on arm64.
		// This was fixed for Go 1.21 and later in:
		// https://github.com/golang/go/commit/a41a29ad19c25c3475a65b7265fcad870d954c2a
		switch g.version {
		case go1_16, go1_18:
			// Magic indicates old Go with broken arm64 frame pointers
			defaultStrategy = strategyDeltasWithFrame
			useFP = false
		case go1_20:
			// Ambiguous regarding if frame pointer is kept correctly.
			// Take the slow path of resolving Go version.
			goVer := ee.file.GoVersion()
			if goVer == "" || version.Compare(goVer, "go1.21rc1") < 0 {
				defaultStrategy = strategyDeltasWithFrame
				useFP = false
			}
		}
	default:
		return fmt.Errorf("unsupported ELF architecture (%x)", arch)
	}

	funcUnwindInfo, err := resolveFunctionUnwindInfo(ee.file.Underlying(), g, arch, useFP)
	if err != nil {
		return fmt.Errorf("funcnametab: %v", err)
	}

	var pcv pcval
	maxPcfileOff := int32(0)
	var firstFileIndex map[int32]int32
	if len(cuStrategy) > 0 {
		firstFileIndex = make(map[int32]int32)
	}

	start, end, err := g.walkFuncMap(func(pc, endPc uintptr, fun *pclntabFunc) error {
		bb := sdtypes.BasicBlock{
			Start: uint64(pc),
			End:   uint64(endPc),
		}

		// First, check for functions with special handling.
		if info, ok := funcUnwindInfo[int32(fun.nameOff)]; ok {
			bb.Deltas.Add(0, *info)
			ee.intervals.Add(bb)
			return nil
		}

		// Use source file to determine strategy if possible, and default
		// to using frame pointers in the unlikely case of no file info.
		// Skip reading pcfileOff when cuStrategy is empty (e.g. arm64).
		fileStrategy := defaultStrategy
		if len(cuStrategy) > 0 && fun.pcfileOff != 0 {
			val, ok := firstFileIndex[fun.pcfileOff]
			if !ok {
				if err := g.resetPcval(&pcv, fun.pcfileOff, uint(pc)); err != nil {
					return fmt.Errorf("func %x pcfileOff: %w", pc, err)
				}
				val = pcv.val
				if fun.pcfileOff < maxPcfileOff {
					firstFileIndex[fun.pcfileOff] = val
				} else {
					maxPcfileOff = fun.pcfileOff
				}
			}
			cuIndex := int(val) + int(fun.npcData)
			if s, ok := cuStrategy[cuIndex]; ok {
				fileStrategy = s
			}
		}

		if fileStrategy == strategyFramePointer {
			// Use stack frame-pointer delta
			bb.Deltas.Add(0, sdtypes.UnwindInfoFramePointer)
			ee.intervals.Add(bb)
			return nil
		}

		if fun.pcspOff == 0 {
			// Some functions don't have PCSP info: skip them.
			return nil
		}

		// Generate stack deltas as the information is available
		if err := g.resetPcval(&pcv, fun.pcspOff, 0); err != nil {
			return fmt.Errorf("func %x pcspOff: %w", pc, err)
		}
		if err := parsePclntab(&bb, &pcv, fileStrategy); err != nil {
			return err
		}
		ee.intervals.Add(bb)
		return nil
	})
	if err != nil {
		return err
	}

	// Filter out .gopclntab info from other sources
	ee.hooks.golangHook(start, end)

	return nil
}
