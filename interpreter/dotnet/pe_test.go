// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package dotnet

import (
	"bytes"
	"encoding/binary"
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/remotememory"
)

// nestedClassTable encodes rows as an ECMA-335 II.22.32 NestedClass table using
// 2-byte TypeDef indexes. Each pair is (NestedClass, EnclosingClass).
func nestedClassTable(rows ...[2]uint16) *io.SectionReader {
	var buf bytes.Buffer
	for _, row := range rows {
		_ = binary.Write(&buf, binary.LittleEndian, row[0])
		_ = binary.Write(&buf, binary.LittleEndian, row[1])
	}
	return io.NewSectionReader(bytes.NewReader(buf.Bytes()), 0, int64(buf.Len()))
}

// TestParseNestedClass covers the validation of the ECMA-335 II.22.32
// NestedClass table, which is parsed from the profiled process' PE file and is
// therefore untrusted. Rows that violate the II.22 ordering rule ("the
// definition of an enclosing class shall precede the definition of all classes
// it encloses") are rejected, which keeps the enclosing-class chains walked by
// resolveMethodName acyclic by construction.
func TestParseNestedClass(t *testing.T) {
	const numTypeDefs = 4

	testCases := map[string]struct {
		rows [][2]uint16
		// enclosing is the expected enclosingClass of each typeSpec on success.
		enclosing []uint32
		err       string
	}{
		"valid nesting chain": {
			// TypeDef 1 encloses 2, which encloses 3.
			rows:      [][2]uint16{{2, 1}, {3, 2}},
			enclosing: []uint32{0, 1, 2, 0},
		},
		"self reference": {
			rows: [][2]uint16{{2, 2}},
			err:  "enclosing class 2 does not precede nested class 2",
		},
		"enclosing class defined after nested class": {
			// A single row that would make resolveMethodName walk forward, and
			// in combination with {2, 3} would form a cycle.
			rows: [][2]uint16{{2, 3}},
			err:  "enclosing class 3 does not precede nested class 2",
		},
		"mutual cycle": {
			// The first row is already invalid; the walk never sees the pair.
			rows: [][2]uint16{{2, 3}, {3, 2}},
			err:  "enclosing class 3 does not precede nested class 2",
		},
		"index out of range": {
			rows: [][2]uint16{{numTypeDefs + 1, 1}},
			err:  "indexes (5/1) vs. 4 typedefs",
		},
		"zero index": {
			rows: [][2]uint16{{2, 0}},
			err:  "indexes (2/0) vs. 4 typedefs",
		},
	}

	for name, test := range testCases {
		t.Run(name, func(t *testing.T) {
			pp := &peParser{
				info:         &peInfo{typeSpecs: make([]peTypeSpec, numTypeDefs)},
				dotnetTables: nestedClassTable(test.rows...),
			}
			pp.indexSizes[indexTypeDef] = 2
			pp.tableRows[tableNestedClass] = uint32(len(test.rows))

			pp.parseNestedClass()

			if test.err != "" {
				require.Error(t, pp.err)
				assert.Contains(t, pp.err.Error(), test.err)
				return
			}
			require.NoError(t, pp.err)

			enclosing := make([]uint32, len(pp.info.typeSpecs))
			for i, spec := range pp.info.typeSpecs {
				enclosing[i] = spec.enclosingClass
			}
			assert.Equal(t, test.enclosing, enclosing)
		})
	}
}

// TestResolveMethodNameNesting checks that resolveMethodName walks a nesting
// chain that satisfies the invariant enforced by parseNestedClass. The chain is
// deeper than any realistic source-level nesting to show that the walk is
// bounded by the number of TypeDefs rather than by the data.
func TestResolveMethodNameNesting(t *testing.T) {
	const depth = 64

	// typeSpecs[depth-1] is the innermost type and owns method index 1; each
	// type is enclosed by the one before it, so every enclosingClass is
	// strictly lower than its own index, as parseNestedClass requires.
	typeSpecs := make([]peTypeSpec, depth)
	for i := range typeSpecs {
		if i > 0 {
			typeSpecs[i].enclosingClass = uint32(i)
		}
		// methodIdx must be ascending for the binary search in
		// resolveMethodName. Only the innermost type owns method index 1.
		if i == depth-1 {
			typeSpecs[i].methodIdx = 1
		}
	}

	pi := &peInfo{
		typeSpecs:   typeSpecs,
		methodSpecs: []peMethodSpec{{}},
	}

	// All string offsets are zero, so lookupString returns libpf.NullString
	// without touching the strings cache or remote memory, which makes the
	// zero-value RemoteMemory{} safe here.
	res := pi.resolveMethodName(1, remotememory.RemoteMemory{}, 0)

	// depth type names joined by "/", then ".<method name>".
	assert.Equal(t, depth-1, strings.Count(res.String(), "/"))
}

// tablesStream encodes an ECMA-335 II.24.2.6 #~ stream with 2-byte heap indexes. The
// header announces rows for the tables, and data has the content of the tables.
func tablesStream(rows map[int]uint32, data []uint16) []byte {
	var valid uint64
	for table := range rows {
		valid |= 1 << table
	}

	var buf bytes.Buffer
	// Reserved, MajorVersion, MinorVersion, HeapSizes and Reserved are all zeroes.
	_ = binary.Write(&buf, binary.LittleEndian, uint64(0))
	_ = binary.Write(&buf, binary.LittleEndian, valid)
	_ = binary.Write(&buf, binary.LittleEndian, uint64(0)) // Sorted
	for table := range 64 {
		if valid&(1<<table) != 0 {
			_ = binary.Write(&buf, binary.LittleEndian, rows[table])
		}
	}
	_ = binary.Write(&buf, binary.LittleEndian, data)
	return buf.Bytes()
}

// TestParseTables checks that a stream which ends at the last table row is parsed in full.
func TestParseTables(t *testing.T) {
	stream := tablesStream(
		map[int]uint32{tableModule: 1, tableTypeDef: 2, tableMethodDef: 3, tableModuleRef: 100},
		[]uint16{
			// Module: Generation, Name, Mvid, EncID, EncBaseID
			0, 0, 0, 0, 0,
			// TypeDef: Flags (4 bytes), TypeName, TypeNamespace, Extends, FieldList, MethodList
			0, 0, 10, 20, 0, 0, 1,
			0, 0, 11, 21, 0, 0, 3,
			// MethodDef: RVA (4 bytes), ImplFlags, Flags, Name, Signature, ParamList
			0, 0, 0, 0, 30, 0, 0,
			0, 0, 0, 0, 31, 0, 0,
			0, 0, 0, 0, 32, 0, 0,
			// ModuleRef: Name. The 100 rows have the minimum size of 2 bytes.
			139: 0,
		})
	pp := &peParser{
		info:         &peInfo{},
		dotnetTables: io.NewSectionReader(bytes.NewReader(stream), 0, int64(len(stream))),
	}

	require.NoError(t, pp.parseTables())
	assert.Equal(t, []peTypeSpec{
		{typeNameIdx: 10, namespaceIdx: 20, methodIdx: 1},
		{typeNameIdx: 11, namespaceIdx: 21, methodIdx: 3},
	}, pp.info.typeSpecs)
	assert.Equal(t, []peMethodSpec{
		{methodNameIdx: 30},
		{methodNameIdx: 31},
		{methodNameIdx: 32},
	}, pp.info.methodSpecs)
}

// TestParseTablesInvalidRowCount checks that a row count the file has no data for is
// rejected before it is used to allocate memory.
func TestParseTablesInvalidRowCount(t *testing.T) {
	testCases := map[string]struct {
		table int
		rows  uint32
		// streamSize is the size in the stream header, if it is not the size of the data.
		streamSize int64
		err        string
	}{
		"more rows than a token can address": {
			table: tableTypeDef,
			rows:  1 << 24,
			err:   "metadata table 2 has too many rows (16777216)",
		},
		"TypeDef rows without data": {
			table: tableTypeDef,
			rows:  1 << 22,
			err:   "not enough data for 4194305 metadata table rows",
		},
		"MethodDef rows without data": {
			table: tableMethodDef,
			rows:  1 << 22,
			err:   "not enough data for 4194305 metadata table rows",
		},
		"stream size larger than the file": {
			table:      tableTypeDef,
			rows:       1 << 22,
			streamSize: 1 << 30,
			err:        "not enough data for 4194305 metadata table rows",
		},
	}

	for name, test := range testCases {
		t.Run(name, func(t *testing.T) {
			stream := tablesStream(
				map[int]uint32{tableModule: 1, test.table: test.rows}, make([]uint16, 32))
			streamSize := test.streamSize
			if streamSize == 0 {
				streamSize = int64(len(stream))
			}
			pp := &peParser{
				info:         &peInfo{},
				dotnetTables: io.NewSectionReader(bytes.NewReader(stream), 0, streamSize),
			}

			err := pp.parseTables()
			assert.Zero(t, cap(pp.info.typeSpecs))
			assert.Zero(t, cap(pp.info.methodSpecs))
			require.ErrorContains(t, err, test.err)
		})
	}
}
