// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package native

import (
	"debug/elf"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"

	lru "github.com/elastic/go-freelru"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/host"
	"go.opentelemetry.io/ebpf-profiler/interpreter"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/hash"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	"go.opentelemetry.io/ebpf-profiler/remotememory"
	"go.opentelemetry.io/ebpf-profiler/testsupport"
)

func requireNativeTestBin(t *testing.T, path string) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("native ELF test binary is only built on Linux")
	}
	testsupport.RequireGeneratedTestFile(t, path)
}

func TestSymbolSetDedupesAliases(t *testing.T) {
	strtab := []byte{0}
	type sym struct {
		key symbolKey
		s   rankedSymbol
	}
	mk := func(name string, address, size uint64, local bool) sym {
		nameOff := uint32(len(strtab))
		strtab = append(append(strtab, name...), 0)
		return sym{symbolKey{address, size}, rankedSymbol{nameOff, local}}
	}
	syms := []sym{
		mk("__GI___clone", 0x1000, 0x10, true),
		mk("__clone", 0x1000, 0x10, false),
		mk("clone", 0x1000, 0x10, false),
		mk("___pthread_cond_wait", 0x2000, 0x10, true),
		mk("pthread_cond_wait@GLIBC_2.17", 0x2000, 0x10, false),
		mk("pthread_cond_wait@@GLIBC_2.34", 0x2000, 0x10, false),
		mk("__libc_start_main_impl", 0x3000, 0x10, true),
		mk("__libc_start_main@@GLIBC_2.34", 0x3000, 0x10, false),
		mk("Py_RunMain.localalias", 0x4000, 0x10, true),
		mk("Py_RunMain", 0x4000, 0x10, false),
		mk("a_local", 0x5000, 0x10, true),
		mk("the_exported", 0x5000, 0x10, false),
		mk("", 0x5000, 0x10, false),
		mk("inner", 0x6000, 0x10, false),
		mk("outer", 0x6000, 0x20, false),
	}
	table := stringTable{r: libpf.NewBytesView(strtab), end: int64(len(strtab))}

	want := []string{"clone", "pthread_cond_wait", "__libc_start_main", "Py_RunMain",
		"the_exported", "outer", "inner"}
	for _, reversed := range []bool{false, true} {
		in := slices.Clone(syms)
		if reversed {
			slices.Reverse(in)
		}
		set := symbolSet{}
		for _, s := range in {
			set.add(table, s.key, s.s)
		}
		var got []string
		for _, s := range set.buckets()[0] {
			got = append(got, table.name(s.nameOff))
		}
		assert.Equal(t, want, got, "reversed input: %v", reversed)
	}
}

func TestDebugSymbolsOptIn(t *testing.T) {
	requireNativeTestBin(t, "testdata/testbin-symtab")

	tests := []struct {
		name       string
		cfg        Config
		wantSymtab bool
	}{
		{"dynsym only by default", Config{}, false},
		{"symtab with debug symbols", Config{DebugSymbols: true}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			elfRef := pfelf.NewReference("testbin-symtab", os.DirFS("testdata"))
			data, err := load(tt.cfg, interpreter.NewLoaderInfo(host.FileID(1), elfRef, nil))
			require.NoError(t, err)
			require.NotNil(t, data)
			defer data.Unload(nil)
			ef, err := pfelf.Open("testdata/testbin-symtab")
			require.NoError(t, err)
			defer ef.Close()
			dynstr := int64(ef.Section(".dynstr").Offset)
			assert.Equal(t, tt.wantSymtab, data.(*nativeData).strtab.off != dynstr)
		})
	}
}

func TestLoaderSkipsGoBinary(t *testing.T) {
	exec, err := os.Executable()
	require.NoError(t, err)

	elfRef := pfelf.NewReference(exec, os.DirFS("/"))

	hostFileID, err := host.FileIDFromBytes(
		[]byte{0xAA, 0x55, 0xAA, 0x55, 0xAA, 0x55, 0xAA, 0x55})
	require.NoError(t, err)

	loaderInfo := interpreter.NewLoaderInfo(hostFileID, elfRef, nil)
	data, err := load(Config{}, loaderInfo)
	if err != nil && strings.Contains(err.Error(), "not an ELF file") {
		t.Skip("test executable is not an ELF binary")
	}
	require.NoError(t, err)
	assert.Nil(t, data, "Loader should skip Go binaries")
}

func TestLookupSymbol(t *testing.T) {
	strtab := []byte("\x00func_a\x00func_b@@V_1\x00func_c@V_2\x00") // offsets 1, 8, 20

	syncedCache, err := lru.NewSynced[uint32, libpf.String](64, hash.Uint32)
	require.NoError(t, err)

	d := &nativeData{
		symbols: map[uint32][]symbolEntry{
			0: {
				{address: 0x1000, size: 0x100, nameOff: 1},
				{address: 0x1100, size: 0x100, nameOff: 8},
				{address: 0x2000, size: 0x50, nameOff: 20},
				{address: 0x3000, size: 0x200, nameOff: 1},
				{address: 0x3010, size: 0x10, nameOff: 8},
			},
		},
		strtab:    stringTable{r: libpf.NewBytesView(strtab), end: int64(len(strtab))},
		nameCache: syncedCache,
	}

	tests := []struct {
		addr       uint64
		wantName   string
		wantOffset uint32
		wantOK     bool
	}{
		{0x1000, "func_a", 0, true},
		{0x10FF, "func_a", 0xFF, true},
		{0x1100, "func_b", 0, true},
		{0x1200, "", 0, false},
		{0x2000, "func_c", 0, true},
		{0x2049, "func_c", 0x49, true},
		{0x2050, "", 0, false},
		{0x0FFF, "", 0, false},
		{0x3000, "func_a", 0, true},
		{0x3015, "func_b", 0x5, true},
		{0x3050, "func_a", 0x50, true}, // after the nested one
		{0x3200, "", 0, false},
	}

	for _, tt := range tests {
		sym, ok := d.lookupSymbol(tt.addr)
		assert.Equal(t, tt.wantOK, ok, "addr 0x%x", tt.addr)
		if ok {
			assert.Equal(t, tt.wantName, d.symbolName(sym.nameOff).String(), "addr 0x%x", tt.addr)
			assert.Equal(t, tt.wantOffset, uint32(tt.addr)-sym.address, "addr 0x%x", tt.addr)
		}
	}
}

func TestDemangleSymbol(t *testing.T) {
	tests := []struct {
		input     string
		demangled bool
	}{
		{"_ZN3foo3barEv", true},
		{"_ZNSt6vectorIiSaIiEE9push_backEOi", true},
		{"_ZN4core3fmt5write17h01234567890abcdeE", true},
		{"main", false},
		{"printf", false},
		{"_start", false},
		{"_Z", false},
	}

	for _, tt := range tests {
		got := demangleSymbol(tt.input)
		if tt.demangled {
			assert.NotEqual(t, tt.input, got,
				"expected demangling for %q, got %q", tt.input, got)
		} else {
			assert.Equal(t, tt.input, got,
				"expected no demangling for %q", tt.input)
		}
	}
}

func TestSymbolizeDynsym(t *testing.T) {
	requireNativeTestBin(t, "testdata/testbin-dynsym")

	f, err := os.Open("testdata/testbin-dynsym")
	require.NoError(t, err)
	defer f.Close()
	stdELF, err := elf.NewFile(f)
	require.NoError(t, err)
	_, err = stdELF.Symbols()
	require.ErrorIs(t, err, elf.ErrNoSymbols, "fixture must be stripped of .symtab")
	dynsyms, err := stdELF.DynamicSymbols()
	require.NoError(t, err)

	hostFileID, err := host.FileIDFromBytes(
		[]byte{0xAA, 0x55, 0xAA, 0x55, 0xAA, 0x55, 0xAA, 0x55})
	require.NoError(t, err)
	elfRef := pfelf.NewReference("testbin-dynsym", os.DirFS("testdata"))
	data, err := load(Config{}, interpreter.NewLoaderInfo(hostFileID, elfRef, nil))
	require.NoError(t, err)
	require.NotNil(t, data)
	defer data.Unload(nil)

	// Names come from the file, so no process memory is needed.
	instance, err := data.Attach(nil, 0, 0, remotememory.RemoteMemory{})
	require.NoError(t, err)
	defer func() { require.NoError(t, instance.Detach(nil, 0)) }()

	var alpha uint64

	for _, want := range []string{"func_alpha", "func_beta", "func_gamma"} {
		t.Run(want, func(t *testing.T) {
			var addr uint64
			for _, sym := range dynsyms {
				if sym.Name == want {
					addr = sym.Value
				}
			}
			require.NotZero(t, addr, "%s missing from .dynsym", want)
			if want == "func_alpha" {
				alpha = addr
			}

			ef := libpf.NewEbpfFrame(libpf.NativeFrame, 0, 2, addr+1)
			ef[1] = uint64(hostFileID)
			var frames libpf.Frames
			require.NoError(t, instance.Symbolize(ef, &frames, libpf.FrameMapping{}))
			require.Len(t, frames, 1)
			assert.Equal(t, want, frames[0].Value().FunctionName.String())
			assert.Equal(t, uint32(1), frames[0].Value().FunctionOffset)
		})
	}

	fallbacks := []struct {
		name   string
		fileID host.FileID
		addr   uint64
	}{
		{"other file", hostFileID + 1, alpha},
		{"no symbol", hostFileID, 1},
	}
	for _, tt := range fallbacks {
		t.Run(tt.name, func(t *testing.T) {
			ef := libpf.NewEbpfFrame(libpf.NativeFrame, 0, 2, tt.addr)
			ef[1] = uint64(tt.fileID)
			var frames libpf.Frames
			err := instance.Symbolize(ef, &frames, libpf.FrameMapping{})
			require.ErrorIs(t, err, interpreter.ErrMismatchInterpreterType)
			assert.Empty(t, frames)
		})
	}
}
