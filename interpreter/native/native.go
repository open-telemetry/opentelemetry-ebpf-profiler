// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package native names native frames from the on-disk ELF symbol tables. It reads only
// .dynsym unless debug symbols are enabled, as those cost more memory.
package native // import "go.opentelemetry.io/ebpf-profiler/interpreter/native"

import (
	"cmp"
	"debug/elf"
	"fmt"
	"io"
	"io/fs"
	"math"
	"slices"
	"sort"
	"strings"
	"sync/atomic"

	lru "github.com/elastic/go-freelru"
	"github.com/ianlancetaylor/demangle"

	"go.opentelemetry.io/ebpf-profiler/host"
	"go.opentelemetry.io/ebpf-profiler/interpreter"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/hash"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	"go.opentelemetry.io/ebpf-profiler/metrics"
	"go.opentelemetry.io/ebpf-profiler/remotememory"
	"go.opentelemetry.io/ebpf-profiler/successfailurecounter"
)

var (
	_ interpreter.Data     = &nativeData{}
	_ interpreter.Instance = &nativeInstance{}
)

const maxNesting = 8 // nested symbols checked per lookup

type symbolEntry struct {
	address uint32
	size    uint32
	nameOff uint32
}

// rankedSymbol carries what picks one name among the aliases of a function.
type rankedSymbol struct {
	nameOff uint32
	local   bool
}

// symbolKey identifies a function; its aliases share it.
type symbolKey struct {
	address uint64
	size    uint64
}

// stringTable reads names from an ELF string table on disk.
type stringTable struct {
	r        libpf.ViewAtReader
	off, end int64
}

// name returns the name at nameOff without its symbol version.
func (t stringTable) name(nameOff uint32) string {
	name, err := libpf.StringFromView(t.r, t.off+int64(nameOff), t.end)
	if err != nil {
		return ""
	}
	name, _, _ = strings.Cut(name, "@")
	return name
}

type nativeData struct {
	fileID host.FileID
	// Keyed by the top 32 bits of the address, each bucket sorted by the rest.
	symbols   map[uint32][]symbolEntry
	strtab    stringTable
	nameCache *lru.SyncedLRU[uint32, libpf.String]
	fileRef   io.Closer
	refs      atomic.Int32
}

type nativeInstance struct {
	interpreter.InstanceStubs

	successCount atomic.Uint64
	failCount    atomic.Uint64

	d *nativeData
}

// GetLoader returns the interpreter.Loader for native symbol resolution.
func GetLoader(cfg Config) interpreter.Loader {
	return interpreter.NewLoader(
		func(_ interpreter.EbpfHandler, info *interpreter.LoaderInfo) (interpreter.Data, error) {
			return load(cfg, info)
		}, nil)
}

func load(cfg Config, info *interpreter.LoaderInfo) (interpreter.Data, error) {
	ef, err := info.GetELF()
	if err != nil {
		return nil, err
	}

	// Go has its own symbolizer. This misses CGO functions for now.
	if ef.IsGolang() {
		return nil, nil
	}

	symbols, strtab, fileRef := loadSymbols(ef, info.FileName(), info.FS(), cfg.DebugSymbols)
	if len(symbols) == 0 {
		return nil, nil
	}

	nameCache, err := lru.NewSynced[uint32, libpf.String](cfg.nameCacheSize(), hash.Uint32)
	if err != nil {
		_ = fileRef.Close()
		return nil, fmt.Errorf("failed to create name cache: %w", err)
	}

	d := &nativeData{
		fileID:    info.FileID(),
		symbols:   symbols,
		strtab:    strtab,
		nameCache: nameCache,
		fileRef:   fileRef,
	}
	d.refs.Store(1)
	return d, nil
}

// loadSymbols tries .dynsym last. With debugSymbols it first tries .symtab,
// then the debug ELF's .symtab.
func loadSymbols(ef *pfelf.File, elfPath string, fsys fs.FS, debugSymbols bool) (
	map[uint32][]symbolEntry, stringTable, io.Closer) {
	if debugSymbols {
		if syms, strtab := collectSymbols(ef, ".symtab"); len(syms) > 0 {
			return syms, strtab, ef.Take()
		}

		if debugELF, _ := ef.OpenDebugLink(elfPath, fsys); debugELF != nil {
			if syms, strtab := collectSymbols(debugELF, ".symtab"); len(syms) > 0 {
				return syms, strtab, debugELF
			}
			_ = debugELF.Close()
		}
	}

	if syms, strtab := collectSymbols(ef, ".dynsym"); len(syms) > 0 {
		return syms, strtab, ef.Take()
	}
	return nil, stringTable{}, nil
}

// collectSymbols keeps the best ranked name of each function in the named
// symbol table, bucketed and sorted for lookupSymbol.
func collectSymbols(ef *pfelf.File, sectionName string) (map[uint32][]symbolEntry, stringTable) {
	symTab := ef.Section(sectionName)
	if symTab == nil || symTab.Link == 0 || symTab.Link >= uint32(len(ef.Sections)) {
		return nil, stringTable{}
	}
	strSec := &ef.Sections[symTab.Link]
	if strSec.Type != elf.SHT_STRTAB || strSec.Flags&elf.SHF_COMPRESSED != 0 {
		return nil, stringTable{}
	}
	strtab := stringTable{
		r:   ef.Underlying(),
		off: int64(strSec.Offset),
		end: int64(strSec.Offset + strSec.FileSize),
	}

	set := symbolSet{}
	err := ef.VisitSymbolOffsets(sectionName, func(sym *elf.Sym64) bool {
		t := elf.ST_TYPE(sym.Info)
		if t != elf.STT_FUNC && t != elf.STT_GNU_IFUNC || sym.Value == 0 || sym.Size == 0 ||
			sym.Size > math.MaxUint32 || sym.Name == 0 || uint64(sym.Name) >= strSec.FileSize {
			return true
		}
		set.add(strtab, symbolKey{address: sym.Value, size: sym.Size},
			rankedSymbol{nameOff: sym.Name, local: elf.ST_BIND(sym.Info) == elf.STB_LOCAL})
		return true
	})
	if err != nil || len(set) == 0 {
		return nil, stringTable{}
	}
	return set.buckets(), strtab
}

// symbolSet keeps the best ranked name of each function.
type symbolSet map[symbolKey]rankedSymbol

func (set symbolSet) add(strtab stringTable, key symbolKey, s rankedSymbol) {
	if old, ok := set[key]; !ok || compareAliases(strtab, s, old) < 0 {
		set[key] = s
	}
}

// buckets groups the symbols by the top 32 bits of their address, each bucket
// sorted by address with an enclosing symbol before the ones it nests.
func (set symbolSet) buckets() map[uint32][]symbolEntry {
	symbols := make(map[uint32][]symbolEntry)
	for key, s := range set {
		high := uint32(key.address >> 32)
		symbols[high] = append(symbols[high], symbolEntry{
			address: uint32(key.address),
			size:    uint32(key.size),
			nameOff: s.nameOff,
		})
	}
	for _, syms := range symbols {
		slices.SortFunc(syms, func(a, b symbolEntry) int {
			return cmp.Or(cmp.Compare(a.address, b.address), cmp.Compare(b.size, a.size))
		})
	}
	return symbols
}

// compareAliases ranks named before unnamed, exported before local, then
// fewer leading underscores, then the shorter name.
func compareAliases(strtab stringTable, a, b rankedSymbol) int {
	an, bn := strtab.name(a.nameOff), strtab.name(b.nameOff)
	if (an == "") != (bn == "") {
		if an == "" {
			return 1
		}
		return -1
	}
	if a.local != b.local {
		if b.local {
			return -1
		}
		return 1
	}
	return cmp.Or(
		cmp.Compare(len(an)-len(strings.TrimLeft(an, "_")), len(bn)-len(strings.TrimLeft(bn, "_"))),
		cmp.Compare(len(an), len(bn)),
		strings.Compare(an, bn),
		cmp.Compare(a.nameOff, b.nameOff),
	)
}

func demangleSymbol(name string) string {
	if strings.HasPrefix(name, "_Z") || strings.HasPrefix(name, "_R") {
		if demangled, err := demangle.ToString(name); err == nil {
			return demangled
		}
	}
	return name
}

func (d *nativeData) symbolName(nameOff uint32) libpf.String {
	if name, ok := d.nameCache.Get(nameOff); ok {
		return name
	}
	raw := d.strtab.name(nameOff)
	if raw == "" {
		return libpf.NullString
	}
	name := libpf.Intern(demangleSymbol(raw))
	d.nameCache.Add(nameOff, name)
	return name
}

func (d *nativeData) lookupSymbol(addr uint64) (symbolEntry, bool) {
	symbols := d.symbols[uint32(addr>>32)]
	lowAddr := uint32(addr)
	i := sort.Search(len(symbols), func(i int) bool {
		return symbols[i].address > lowAddr
	}) - 1

	for j := i; j >= 0 && j > i-maxNesting; j-- {
		if sym := symbols[j]; lowAddr-sym.address < sym.size {
			return sym, true
		}
	}
	return symbolEntry{}, false
}

func (d *nativeData) String() string {
	return "Native symbolizer"
}

func (d *nativeData) unref() {
	if d.refs.Add(-1) == 0 {
		_ = d.fileRef.Close()
	}
}

func (d *nativeData) Attach(_ interpreter.EbpfHandler, _ libpf.PID,
	_ libpf.Address, _ remotememory.RemoteMemory) (interpreter.Instance, error) {
	d.refs.Add(1)
	return &nativeInstance{d: d}, nil
}

func (d *nativeData) Unload(_ interpreter.EbpfHandler) {
	d.unref()
}

func (inst *nativeInstance) GetAndResetMetrics() ([]metrics.Metric, error) {
	return []metrics.Metric{
		{
			ID:    metrics.IDNativeSymbolizationSuccess,
			Value: metrics.MetricValue(inst.successCount.Swap(0)),
		},
		{
			ID:    metrics.IDNativeSymbolizationFailure,
			Value: metrics.MetricValue(inst.failCount.Swap(0)),
		},
	}, nil
}

func (inst *nativeInstance) Detach(_ interpreter.EbpfHandler, _ libpf.PID) error {
	inst.d.unref()
	return nil
}

func (inst *nativeInstance) Symbolize(ef libpf.EbpfFrame, frames *libpf.Frames,
	mapping libpf.FrameMapping) error {
	if !ef.Type().IsInterpType(libpf.Native) {
		return interpreter.ErrMismatchInterpreterType
	}
	if host.FileID(ef.Variable(0)) != inst.d.fileID {
		return interpreter.ErrMismatchInterpreterType
	}

	sfCounter := successfailurecounter.New(&inst.successCount, &inst.failCount)
	defer sfCounter.DefaultToFailure()

	address := ef.Data()
	// See comment about return address handling in ProcessManager.convertFrame
	if ef.Flags().ReturnAddress() {
		address--
	}
	// Best effort: without a name the frame is reported as a plain native frame.
	sym, ok := inst.d.lookupSymbol(address)
	if !ok {
		return interpreter.ErrMismatchInterpreterType
	}
	name := inst.d.symbolName(sym.nameOff)
	if name == libpf.NullString {
		return interpreter.ErrMismatchInterpreterType
	}
	frames.Append(&libpf.Frame{
		Type:            ef.Type(),
		AddressOrLineno: libpf.AddressOrLineno(address),
		Mapping:         mapping,
		FunctionName:    name,
		FunctionOffset:  uint32(address) - sym.address,
	})
	sfCounter.ReportSuccess()
	return nil
}
