// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package elfunwindinfo

import (
	"bytes"
	"debug/gosym"
	"fmt"
	"math"
	"testing"
	"unsafe"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	sdtypes "go.opentelemetry.io/ebpf-profiler/nativeunwind/stackdeltatypes"
	"go.opentelemetry.io/ebpf-profiler/testsupport"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Go 1.2 spec Appendix: PC-Value Table Encoding example
func TestPcval(t *testing.T) {
	res := []struct {
		val int32
		pc  uint
	}{
		{0, 0x2019},
		{32, 0x206b},
		{40, 0x206d},
		{48, 0x2073},
		{40, 0x2074},
		{32, 0x209b},
		{0, 0x209c},
	}
	data := []byte{
		0x02, 0x19, 0x40, 0x52, 0x10, 0x02, 0x10, 0x06,
		0x0f, 0x01, 0x0f, 0x27, 0x3f, 0x01, 0x00}
	p, ok := newPcval(bytes.NewReader(data), 0, int64(len(data)), 0x2000, 1)
	require.True(t, ok)
	i := 0
	for ; ok; ok = p.step() {
		t.Logf("Pcval %d, %x", p.val, p.pcEnd)
		// Guard the indexing below: a regression that makes the table step
		// further than expected should fail here, not panic.
		require.Less(t, i, len(res))
		assert.Equal(t, res[i].val, p.val)
		assert.Equal(t, res[i].pc, p.pcEnd)
		i++
	}
	assert.Equal(t, len(res), i)
}

// Pcval with sequence that would result in out-of-bound read. The truncated
// varint must be rejected rather than decoded as a zero delta: doing so would
// leave val at its -1 sentinel while reporting success.
func TestPcvalInvalid(t *testing.T) {
	data := []byte{0x81}
	p, ok := newPcval(bytes.NewReader(data), 0, int64(len(data)), 0x2000, 1)
	assert.False(t, ok)
	assert.Equal(t, int32(-1), p.val)
	assert.False(t, p.step())
}

// TestNewPcvalEmpty verifies that newPcval reports failure when the table has
// no decodable first entry, so that callers never see the -1 sentinel in val.
// The parse loops read val before their first step, so a sentinel would be
// emitted as unwind information: 7 on x86 (val+8) and -1 on arm64.
func TestNewPcvalEmpty(t *testing.T) {
	for _, test := range []struct {
		name string
		data []byte
	}{
		{"nil", nil},
		{"empty", []byte{}},
		{"terminator", []byte{0x00}},
		{"terminatorThenData", []byte{0x00, 0x02, 0x19}},
		{"truncatedFirstVarint", []byte{0x81}},
		{"truncatedSecondVarint", []byte{0x02}},
		{"truncatedContinuation", []byte{0x02, 0x81}},
	} {
		t.Run(test.name, func(t *testing.T) {
			p, ok := newPcval(bytes.NewReader(test.data), 0, int64(len(test.data)), 0x2000, 1)
			assert.False(t, ok)
			assert.Equal(t, int32(-1), p.val)
		})
	}
}

// Some strategy tests
func TestGoStrategy(t *testing.T) {
	res := []struct {
		file   string
		result strategy
	}{
		{"foo.go", strategyUnknown},
		{"foo.s", strategyDeltasWithoutFrame},
		{"go/src/crypto/elliptic/p256_asm.go", strategyDeltasWithFrame},
	}
	for _, x := range res {
		s := getSourceFileStrategyX86(x.file)
		assert.Equal(t, x.result, s)
	}
}

func TestParseGoPclntab(t *testing.T) {
	tests := map[string]struct {
		elfFile string
	}{
		// helloworld is a very basic Go binary without special build flags.
		"regular Go binary":       {elfFile: "testdata/helloworld"},
		"regular ARM64 Go binary": {elfFile: "testdata/helloworld.arm64"},
		// helloworld.pie is a Go binary that is build with PIE enabled.
		"PIE Go binary": {elfFile: "testdata/helloworld.pie"},
		// helloworld.stripped.pie is a Go binary that is build with PIE enabled and all debug
		// information stripped.
		"stripped PIE Go binary": {elfFile: "testdata/helloworld.stripped.pie"},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			testsupport.RequireGeneratedTestFile(t, test.elfFile)
			ef, err := pfelf.Open(test.elfFile)
			require.NoError(t, err)

			ee := elfExtractor{
				file:      ef,
				hooks:     &extractionFilter{},
				intervals: &sdtypes.IntervalData{},
			}
			err = ee.parseGoPclntab()
			require.NoError(t, err)
			assert.NotEmpty(t, ee.intervals.Blocks)
		})
	}
}

func TestTextStart(t *testing.T) {
	testsupport.RequireGeneratedTestFile(t, "testdata/helloworld.linkexternal")
	ef, err := pfelf.Open("testdata/helloworld.linkexternal")
	require.NoError(t, err)
	defer ef.Close()

	var runtimeTextAddr uintptr
	ef.VisitSymbols(func(sym libpf.Symbol) bool {
		if sym.Name == "runtime.text" {
			runtimeTextAddr = uintptr(sym.Address)
			return false
		}
		return true
	})
	require.NotZero(t, runtimeTextAddr)

	g, err := NewGopclntab(ef)
	require.NoError(t, err)
	require.NotNil(t, g)
	defer g.Close()

	require.Equal(t, runtimeTextAddr, g.textStart)

	// stripped binary should have the same text start
	testsupport.RequireGeneratedTestFile(t, "testdata/helloworld.linkexternal.stripped")
	efStripped, err := pfelf.Open("testdata/helloworld.linkexternal.stripped")
	require.NoError(t, err)
	defer efStripped.Close()
	gStripped, err := NewGopclntab(efStripped)
	require.NoError(t, err)
	require.NotNil(t, gStripped)
	defer gStripped.Close()

	require.Equal(t, runtimeTextAddr, gStripped.textStart)
}

// TestGetPcvalBounds verifies that an out-of-range pcval offset, which is
// untrusted data from the pclntab function descriptor, is rejected rather than
// slicing out of bounds. The negative cases must not panic with "slice bounds
// out of range".
func TestGetPcvalBounds(t *testing.T) {
	pctab := []byte{0x02, 0x19, 0x00}
	g := newTestPctab(pctab)
	for _, test := range []struct {
		name    string
		offs    int32
		wantErr string
	}{
		{"negative", -1, "out of bounds"},
		{"minInt32", math.MinInt32, "out of bounds"},
		{"pastEnd", int32(len(pctab) + 1), "out of bounds"},
		{"maxInt32", math.MaxInt32, "out of bounds"},
		// An offset of exactly len(pctab) yields an empty table rather than an
		// out of range slice, so it has to be caught by the bounds check and
		// not by the empty table check further down.
		{"atEnd", int32(len(pctab)), "out of bounds"},
		// In bounds, but pointing at the end-of-table marker.
		{"terminator", 2, "has no valid first entry"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := g.getPcval(test.offs, 0x2000)
			require.ErrorContains(t, err, test.wantErr)
		})
	}

	// A valid offset still decodes the table.
	p, err := g.getPcval(0, 0x2000)
	require.NoError(t, err)
	assert.Equal(t, int32(0), p.val)
	assert.Equal(t, uint(0x2019), p.pcEnd)
}

// TestGetPcvalSentinel verifies that a table whose first entry steps
// successfully, but leaves val negative, is rejected. Rejecting truncated
// varints is not enough on its own: a non-canonical encoding of zero decodes
// fine, so the -1 sentinel survives a successful step and would be emitted as
// unwind information, as Param 7 on x86 (val+8) or -1 on arm64.
//
// The expected reason is asserted, not just that some error is returned, so
// that a case cannot silently start being caught by an earlier check and stop
// testing what its name says.
func TestGetPcvalSentinel(t *testing.T) {
	for _, test := range []struct {
		name    string
		pctab   []byte
		wantErr string
	}{
		// 0x80 0x00 is a non-canonical encoding of 0, then a pc delta of 2.
		// The value is unchanged, so val is still the sentinel, but unlike a
		// truncated table this steps successfully.
		{"nonCanonicalZero", []byte{0x80, 0x00, 0x02, 0x00},
			"starts with negative value -1"},
		// The same value, with the maximum padding getInt will consume before
		// the shift stops contributing.
		{"nonCanonicalZeroLong", []byte{0x80, 0x80, 0x80, 0x00, 0x02, 0x00},
			"starts with negative value -1"},
		// A negative delta, taking val below the sentinel rather than leaving
		// it there. Rejected by value, not by being the sentinel.
		{"negativeDelta", []byte{0x03, 0x02, 0x00},
			"starts with negative value -3"},
		// A canonical zero cannot be encoded as a leading 0x00, because that
		// byte is the end-of-table marker. That is precisely why the
		// non-canonical encoding above is the interesting case. Kept to pin
		// that behavior: this is rejected as an empty table, not by value.
		{"leadingTerminator", []byte{0x00, 0x02, 0x00},
			"has no valid first entry"},
	} {
		t.Run(test.name, func(t *testing.T) {
			g := newTestPctab(test.pctab)
			_, err := g.getPcval(0, 0x2000)
			require.ErrorContains(t, err, test.wantErr)
		})
	}
}

// TestGetFuncOverflow verifies that a function offset near the top of the
// address space does not wrap around the bounds check in getFunc. funcOff is
// read verbatim from the file as a 64-bit value for pre-Go1.18 pclntab.
//
// go1_2 is not covered because NewGopclntab rejects it as an unsupported
// header, so getFunc is unreachable for it.
func TestGetFuncOverflow(t *testing.T) {
	// getFunc skips over the function start PC, whose width depends on the
	// pclntab version, before returning the pclntabFunc that follows it.
	// funSize has to account for both parts. This mirrors how NewGopclntab
	// sets funSize; the test builds the struct directly, so it covers getFunc
	// rather than that assignment, which real binaries exercise.
	const functabLen = 128
	for _, version := range []uint8{go1_16, go1_18, go1_20} {
		t.Run(fmt.Sprintf("version%d", version), func(t *testing.T) {
			g := &Gopclntab{
				r:       libpf.NewBytesView(make([]byte, functabLen)),
				size:    functabLen,
				version: version,
				ptrSize: 8,
			}
			if version >= go1_18 {
				g.funSize = 4 + uint8(unsafe.Sizeof(pclntabFunc{}))
			} else {
				g.funSize = g.ptrSize + uint8(unsafe.Sizeof(pclntabFunc{}))
			}

			for _, test := range []struct {
				name    string
				funcOff uintptr
			}{
				{"maxUintptr", ^uintptr(0)},
				{"wrapsToZero", ^uintptr(0) - uintptr(g.funSize) + 1},
				{"justPastEnd", functabLen},
				{"lastByte", functabLen - 1},
				{"oneTooFar", functabLen - uintptr(g.funSize) + 1},
			} {
				t.Run(test.name, func(t *testing.T) {
					_, _, ok := g.getFunc(test.funcOff)
					assert.False(t, ok)
				})
			}

			// The bound is tight: the last offset that still fits a full
			// function descriptor is accepted.
			_, _, ok := g.getFunc(functabLen - uintptr(g.funSize))
			assert.True(t, ok)
			_, _, ok = g.getFunc(0)
			assert.True(t, ok)
		})
	}
}

// newTestPctab returns a Gopclntab holding only the given pctab.
func newTestPctab(pctab []byte) *Gopclntab {
	return &Gopclntab{
		r:          libpf.NewBytesView(pctab),
		size:       uintptr(len(pctab)),
		pclnOffset: uintptr(len(pctab)),
		quantum:    1,
	}
}

// TestSymbolize checks every function against debug/gosym, also after the
// pfelf.File is closed.
func TestSymbolize(t *testing.T) {
	for _, elfFile := range []string{"testdata/helloworld", "testdata/helloworld.arm64"} {
		t.Run(elfFile, func(t *testing.T) {
			testsupport.RequireGeneratedTestFile(t, elfFile)
			ef, err := pfelf.Open(elfFile)
			require.NoError(t, err)
			g, err := NewGopclntab(ef)
			require.NoError(t, err)
			defer g.Close()

			s := ef.Section(".gopclntab")
			require.NotNil(t, s)
			data, err := s.Data(maxBytesGoPclntab)
			require.NoError(t, err)
			table, err := gosym.NewTable(nil, gosym.NewLineTable(data, uint64(g.textStart)))
			require.NoError(t, err)
			require.NoError(t, ef.Close())
			// Cover several function index blocks.
			require.Greater(t, len(table.Funcs), 2*funcIndexStride)

			for i, fn := range table.Funcs {
				file, line, name := g.Symbolize(uintptr(fn.Entry))
				wantFile, wantLine, _ := table.PCToLine(fn.Entry)
				// gosym reports a missing line table as -1.
				wantLine = max(wantLine, 0)
				require.Equal(t, fn.Name, name.String(), "func %d", i)
				require.Equal(t, wantFile, file.String(), "func %d", i)
				require.Equal(t, uint(wantLine), line, "func %d", i)
			}
			_, _, name := g.Symbolize(uintptr(table.Funcs[0].Entry) - 1)
			assert.Equal(t, libpf.NullString, name)
			_, _, name = g.Symbolize(uintptr(table.Funcs[len(table.Funcs)-1].End))
			assert.Equal(t, libpf.NullString, name)
		})
	}
}
