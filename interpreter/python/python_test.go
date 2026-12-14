// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package python

import (
	"bytes"
	"encoding/binary"
	"reflect"
	"regexp"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/remotememory"
)

func TestWalkLineTable(t *testing.T) {
	// Python 3.10 stores byte lengths and signed line deltas.
	m := &pythonCodeObject{lineTable: []byte{4, 1, 2, 0, 2, 0x80, 4, 2, 2, 0xff}}
	for index, want := range []uint32{1, 1, 1, 0, 3, 3, 2, 0} {
		assert.Equal(t, want, walkLineTable(m, uint32(index)), "code unit %d", index)
	}
}

func TestIsFreeThreadedPython(t *testing.T) {
	const regular = "xdebugpy\xf0\x0b\x0e\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
	tests := []struct {
		name   string
		header string
		want   bool
	}{
		{"regular", regular, false},
		{"free-threaded", regular[:16] + "\x01" + regular[17:], true},
		{"unknown cookie", "xxxxxxxx" + regular[8:16] + "\x01" + regular[17:], false},
		{"truncated", regular[:16] + "\x01", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			const runtimeAddress = 8
			rm := remotememory.RemoteMemory{
				ReaderAt: bytes.NewReader(append(make([]byte, runtimeAddress), tt.header...)),
			}
			assert.Equal(t, tt.want, isFreeThreadedPython(rm, runtimeAddress))
		})
	}
}

func TestReadTLBCOffsets(t *testing.T) {
	const runtimeAddress = 16
	tests := []struct {
		minor              uint16
		owner, index, code int
	}{
		{14, 288, 304, 392},
		{15, 352, 368, 456},
	}
	for _, tt := range tests {
		t.Run("3."+strconv.Itoa(int(tt.minor)), func(t *testing.T) {
			memory := make([]byte, runtimeAddress+tt.code+8)
			version := pythonVer(3, tt.minor)
			versionHex := uint64(version)<<16 | 0xf0
			binary.LittleEndian.PutUint64(memory[runtimeAddress+8:], versionHex)
			binary.LittleEndian.PutUint64(memory[runtimeAddress+tt.owner:], 79)
			binary.LittleEndian.PutUint64(memory[runtimeAddress+tt.index:], 76)
			binary.LittleEndian.PutUint64(memory[runtimeAddress+tt.code:], 232)
			rm := remotememory.RemoteMemory{ReaderAt: bytes.NewReader(memory)}
			index, code, owner, err := readTLBCOffsets(rm, runtimeAddress, version)
			require.NoError(t, err)
			assert.Equal(t, uint8(76), index)
			assert.Equal(t, uint8(232), code)
			assert.Equal(t, uint8(79), owner)

			binary.LittleEndian.PutUint64(memory[runtimeAddress+8:], versionHex-1<<16)
			_, _, _, err = readTLBCOffsets(rm, runtimeAddress, version)
			require.ErrorContains(t, err, "does not match")
			binary.LittleEndian.PutUint64(memory[runtimeAddress+8:], versionHex)

			rm.ReaderAt = bytes.NewReader(memory[:len(memory)-1])
			_, _, _, err = readTLBCOffsets(rm, runtimeAddress, version)
			require.Error(t, err)

			binary.LittleEndian.PutUint64(memory[runtimeAddress+tt.code:], 256)
			rm.ReaderAt = bytes.NewReader(memory)
			_, _, _, err = readTLBCOffsets(rm, runtimeAddress, version)
			require.Error(t, err)
		})
	}
}

func TestThreadLocalBytecodeIndex(t *testing.T) {
	const code, array, base = 8, 256, 512
	memory := make([]byte, array+24)
	binary.LittleEndian.PutUint64(memory[code+32:], 8)
	binary.LittleEndian.PutUint64(memory[code+224:], array)
	binary.LittleEndian.PutUint64(memory[array:], 2)
	binary.LittleEndian.PutUint64(memory[array+16:], base)

	instance := pythonInstance{
		d:  &pythonData{},
		rm: remotememory.RemoteMemory{ReaderAt: bytes.NewReader(memory)},
	}
	instance.d.vmStructs.PyVarObject.ObSize = 32
	instance.d.vmStructs.ThreadLocalBytecode.CodeArray = 224

	tests := []struct {
		name  string
		instr libpf.Address
		index uint64
		want  uint32
	}{
		{"bytecode offset", base + 6, 1, 3},
		{"index out of bounds", base + 6, 2, unknownBytecodeIndex},
		{"instruction before bytecode", base - 2, 1, unknownBytecodeIndex},
		{"instruction beyond bytecode", base + 16, 1, unknownBytecodeIndex},
		{"unaligned instruction", base + 3, 1, unknownBytecodeIndex},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := instance.threadLocalBytecodeIndex(code, tt.instr, tt.index)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestValidateMaxValue(t *testing.T) {
	type testStruct struct {
		Sizeof uint `maxValue:"4096"`
		Plain  uint
	}
	structType := reflect.TypeFor[testStruct]()

	cases := []struct {
		name      string
		fieldName string
		value     uint64
		wantSizeE bool
	}{
		{"oversized 1GiB", "Sizeof", 1 << 30, true},
		{"zero", "Sizeof", 0, true},
		{"just over cap", "Sizeof", 4096 + 1, true},
		{"at cap", "Sizeof", 4096, false},
		{"nominal", "Sizeof", 224, false},
		{"untagged", "Plain", 1 << 40, false},
		{"missing field", "Nope", 123, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateMaxValue(structType, tc.fieldName, tc.value)
			assert.Equal(t, tc.wantSizeE, err != nil, "err: %v", err)
		})
	}
}

func TestFrozenNameToFileName(t *testing.T) {
	tests := map[string]struct {
		frozen    string
		expect    string
		expectErr bool
	}{
		"Frozen": {
			frozen: "<frozen _bootstrap>",
			expect: "_bootstrap.py",
		},
		"Frozen subdir": {
			frozen: "<frozen importlib._bootstrap>",
			expect: "_bootstrap.py",
		},
		"Frozen broken": {
			frozen:    "<frozen _bootstrap",
			expectErr: true,
		},
		"Frozen empty": {
			frozen:    "<frozen >",
			expectErr: true,
		},
		"empty": {
			frozen: "",
			expect: "",
		},
	}

	for name, testcase := range tests {
		t.Run(name, func(t *testing.T) {
			out, err := frozenNameToFileName(testcase.frozen)

			if (err != nil) != testcase.expectErr {
				t.Fatalf("Unexpected error return")
			}

			if out != testcase.expect {
				t.Fatalf("'%s' does not match expected output '%s'", out, testcase.expect)
			}
		})
	}
}

func TestPythonRegexs(t *testing.T) {
	shouldMatch := map[*regexp.Regexp][]string{
		pythonRegex: {
			"python3.6", "./python3.6", "/foo/bar/python3.6", "./foo/bar/python3.6",
			"python3.7", "./python3.7", "/foo/bar/python3.7", "./foo/bar/python3.7"},
		libpythonRegex: {
			"libpython3.6", "./libpython3.6", "/foo/bar/libpython3.6",
			"./foo/bar/libpython3.6", "/foo/bar/libpython3.6.so.1",
			"/usr/lib64/libpython3.6m.so.1.0",
			"libpython3.7", "./libpython3.7", "/foo/bar/libpython3.7",
			"./foo/bar/libpython3.7", "/foo/bar/libpython3.7.so.1",
			"/foo/bar/libpython3.7m.so.1"},
	}

	for regex, strings := range shouldMatch {
		for _, s := range strings {
			assert.Truef(t, regex.MatchString(s),
				"%s should match: %v", regex.String(), s)
		}
	}

	shouldNotMatch := map[*regexp.Regexp][]string{
		pythonRegex: {
			"foopython3.6", "pyt hon3.6", "pyth/on3.6", "python",
			"foopython3.7", "pyt hon3.7", "pyth/on3.7", "python"},
		libpythonRegex: {
			"foolibpython3.6", "lib python3.6", "lib/python3.6",
			"foolibpython3.7", "lib python3.7", "lib/python3.7"},
	}

	for regex, strings := range shouldNotMatch {
		for _, s := range strings {
			assert.Falsef(t, regex.MatchString(s),
				"%v should not match: %v", regex.String(), s)
		}
	}
}
