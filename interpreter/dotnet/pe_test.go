// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package dotnet

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"io"
	"math"
	"slices"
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

// metadataStream is a stream of an ECMA-335 II.24.2.1 metadata root.
type metadataStream struct {
	name string
	data []byte
}

// paddedName returns the name of a stream, padded with zeroes to a multiple of 4 bytes.
func paddedName(name string) []byte {
	return append([]byte(name), make([]byte, 4-len(name)%4)...)
}

// newTestPE returns a PE file with a CLI header and the given metadata streams. The file ends
// with the last stream.
func newTestPE(streams ...metadataStream) []byte {
	encode := func(values ...any) []byte {
		var buf bytes.Buffer
		for _, value := range values {
			_ = binary.Write(&buf, binary.LittleEndian, value)
		}
		return buf.Bytes()
	}

	// ECMA-335 II.24.2.1 metadata root, II.24.2.2 stream headers, and the streams
	metadata := encode(MetadataRoot{Signature: 0x424A5342}, uint16(0), uint16(len(streams)))
	offset := len(metadata)
	for _, stream := range streams {
		offset += binary.Size(StreamHeader{}) + len(paddedName(stream.name))
	}
	for _, stream := range streams {
		header := StreamHeader{Offset: uint32(offset), Size: uint32(len(stream.data))}
		metadata = append(metadata, encode(header, paddedName(stream.name))...)
		offset += len(stream.data)
	}
	for _, stream := range streams {
		metadata = append(metadata, stream.data...)
	}

	// ECMA-335 II.25.2 PE headers, with one section that has the CLI header and the metadata
	cliSize, metadataSize := uint32(binary.Size(CLIHeader{})), uint32(len(metadata))
	headers := encode(
		[0x3c]byte{'M', 'Z'},
		uint32(0x40), // Offset of the PE signature
		[]byte("PE\x00\x00"),
		pe.FileHeader{Machine: pe.IMAGE_FILE_MACHINE_I386, NumberOfSections: 1},
		uint16(0x10b), // PE32
		OptionalHeader32{NumberOfRvaAndSizes: 16},
		[16]pe.DataDirectory{14: {Size: cliSize}},
		pe.SectionHeader32{VirtualSize: cliSize + metadataSize, PointerToRawData: 4096},
	)
	// The parser reads 4096 bytes for the headers.
	headers = append(headers, make([]byte, 4096-len(headers))...)
	cliHeader := encode(CLIHeader{
		MetaData: pe.DataDirectory{VirtualAddress: cliSize, Size: metadataSize},
	})
	return slices.Concat(headers, cliHeader, metadata)
}

// TestParsePE checks that a file is parsed only if it has all the data that its headers announce.
func TestParsePE(t *testing.T) {
	// setSize changes the size in the header of a stream. It is stored before the name.
	setSize := func(name string, size uint32) func([]byte) []byte {
		return func(file []byte) []byte {
			offset := bytes.Index(file, paddedName(name)) - 4
			binary.LittleEndian.PutUint32(file[offset:], size)
			return file
		}
	}

	testCases := map[string]struct {
		modify func(file []byte) []byte
		err    string
	}{
		"complete file": {modify: func(file []byte) []byte { return file }},
		"truncated file": {
			modify: func(file []byte) []byte { return file[:len(file)-1] },
			err:    "past the end of the file",
		},
		"stream past the end": {
			modify: setSize("#Strings", 11),
			err:    `metadata stream "#Strings" is not within the metadata`,
		},
		"huge stream": {
			modify: setSize("#Strings", math.MaxUint32),
			err:    `metadata stream "#Strings" is not within the metadata`,
		},
		"stream too small for the tables": {
			modify: setSize("#~", 133),
			err:    "metadata tables need 134 bytes, but their stream has 133",
		},
	}

	for name, test := range testCases {
		t.Run(name, func(t *testing.T) {
			file := test.modify(newTestPE(
				metadataStream{"#~", tablesStream(
					map[int]uint32{tableModule: 1, tableTypeDef: 2, tableField: 1,
						tableMethodDef: 3, tableNestedClass: 1},
					[]uint16{
						// Module: Generation, Name, Mvid, EncID, EncBaseID
						0, 1, 1, 0, 0,
						// TypeDef: Flags (4 bytes), TypeName, TypeNamespace, Extends,
						// FieldList, MethodList
						0, 0, 10, 20, 0, 0, 1,
						0, 0, 11, 21, 0, 0, 3,
						// Field: Flags, Name, Signature
						0, 0, 0,
						// MethodDef: RVA (4 bytes), ImplFlags, Flags, Name, Signature,
						// ParamList
						0, 0, 0, 0, 30, 0, 0,
						0, 0, 0, 0, 31, 0, 0,
						0, 0, 0, 0, 32, 0, 0,
						// NestedClass: NestedClass, EnclosingClass
						2, 1,
					})},
				metadataStream{"#GUID", make([]byte, 16)},
				metadataStream{"#Strings", []byte("\x00test.dll\x00")},
			))

			info := &peInfo{}
			err := info.parse(bytes.NewReader(file), int64(len(file)))
			if test.err != "" {
				require.ErrorContains(t, err, test.err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, "test.dll", info.simpleName.String())
			assert.Equal(t, "00000000-0000-0000-0000-000000000000", info.guid)
			assert.Equal(t, []peTypeSpec{
				{typeNameIdx: 10, namespaceIdx: 20, methodIdx: 1},
				{typeNameIdx: 11, namespaceIdx: 21, methodIdx: 3, enclosingClass: 1},
			}, info.typeSpecs)
			assert.Equal(t, []peMethodSpec{
				{methodNameIdx: 30},
				{methodNameIdx: 31},
				{methodNameIdx: 32},
			}, info.methodSpecs)
		})
	}
}

// TestParseTablesInvalidRowCount checks that a wrong row count is rejected before it is used
// to allocate memory.
func TestParseTablesInvalidRowCount(t *testing.T) {
	testCases := map[string]struct {
		table int
		rows  uint32
		err   string
	}{
		"too many TypeDef rows": {
			table: tableTypeDef,
			rows:  1<<21 + 1,
			err:   "metadata table 2 has too many rows (2097153)",
		},
		"too many MethodDef rows": {
			table: tableMethodDef,
			rows:  1<<21 + 1,
			err:   "metadata table 6 has too many rows (2097153)",
		},
		"too many NestedClass rows": {
			table: tableNestedClass,
			rows:  1<<21 + 1,
			err:   "metadata table 29 has too many rows (2097153)",
		},
		"TypeDef rows without data": {
			table: tableTypeDef,
			rows:  30,
			err:   "metadata tables need",
		},
		"MethodDef rows without data": {
			table: tableMethodDef,
			rows:  30,
			err:   "metadata tables need",
		},
		"skipped rows without data": {
			table: tableCustomAttribute,
			rows:  math.MaxUint32,
			err:   "metadata tables need",
		},
		"unsupported table": {
			table: tableAssemblyOS,
			rows:  1,
			err:   "metadata table 22 should not be in PE",
		},
	}

	for name, test := range testCases {
		t.Run(name, func(t *testing.T) {
			stream := tablesStream(map[int]uint32{tableModule: 1, test.table: test.rows},
				make([]uint16, 32))
			pp := &peParser{
				info:         &peInfo{},
				dotnetTables: io.NewSectionReader(bytes.NewReader(stream), 0, int64(len(stream))),
			}

			err := pp.parseTables()
			assert.Zero(t, cap(pp.info.typeSpecs))
			assert.Zero(t, cap(pp.info.methodSpecs))
			require.ErrorContains(t, err, test.err)
		})
	}
}

// TestGetTableSize checks that the size of a parsed table is what its parser reads.
func TestGetTableSize(t *testing.T) {
	parsers := map[int]func(*peParser){
		tableModule:      (*peParser).parseModuleTable,
		tableTypeDef:     (*peParser).parseTypeDef,
		tableMethodDef:   (*peParser).parseMethodDef,
		tableNestedClass: (*peParser).parseNestedClass,
	}

	for table, parse := range parsers {
		for largeIndex := range indexCount {
			pp := &peParser{
				info:         &peInfo{},
				dotnetTables: io.NewSectionReader(bytes.NewReader(make([]byte, 64)), 0, 64),
			}
			for i := range pp.indexSizes {
				pp.indexSizes[i] = 2
			}
			pp.indexSizes[largeIndex] = 4
			pp.tableRows[table] = 1

			parse(pp)
			size, err := pp.dotnetTables.Seek(0, io.SeekCurrent)
			require.NoError(t, err)
			assert.EqualValues(t, size, pp.getTableSize(table),
				"table %x with 4 bytes for index %d", table, largeIndex)
		}
	}
}
