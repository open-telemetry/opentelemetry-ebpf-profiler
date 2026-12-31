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

func TestParseDebugHeader(t *testing.T) {
	const runtimeAddress = 16
	tests := []struct {
		minor                                  uint16
		currentFrame, frame, obSize, asciiSize int
	}{
		{13, 184, 224, 520, 560},
		{14, 208, 248, 600, 640},
		{15, 208, 312, 696, 736},
	}
	for _, tt := range tests {
		t.Run("3."+strconv.Itoa(int(tt.minor)), func(t *testing.T) {
			memory := make([]byte, runtimeAddress+tt.asciiSize+8)
			header := memory[runtimeAddress:]
			put := func(offset int, value uint64) { binary.LittleEndian.PutUint64(header[offset:], value) }
			version := pythonVer(3, tt.minor)
			versionHex := uint64(version)<<16 | 0xf0
			copy(header, "xdebugpy")
			put(8, versionHex)
			put(tt.currentFrame, 80)
			put(tt.frame+8, 16)
			put(tt.frame+24, 64)
			put(tt.frame+40, 72)
			put(tt.obSize, 16)
			put(tt.asciiSize, 40)
			rm := remotememory.RemoteMemory{ReaderAt: bytes.NewReader(memory)}
			parseAndValidate := func(p *pythonData) error {
				hasTLBC, err := p.parseDebugHeader(rm, runtimeAddress)
				if err != nil {
					return err
				}
				return p.validateVMStructs(hasTLBC)
			}
			p := pythonData{version: version}
			vms := &p.vmStructs
			vms.PyCodeObject.Sizeof = 200
			vms.PyVarObject.ObSize = 16
			vms.PyTypeObject.BasicSize = 32
			vms.PyTypeObject.Members = 240
			if tt.minor == 15 {
				put(512, 32)
			}
			require.NoError(t, parseAndValidate(&p))
			assert.Equal(t, libpf.Address(32), vms.PyTypeObject.BasicSize)
			assert.Equal(t, libpf.Address(240), vms.PyTypeObject.Members)
			assert.Equal(t, uint(80), vms.PyThreadState.Frame)
			assert.Equal(t, uint(16), vms.PyFrameObject.Back)
			assert.Zero(t, vms.PyFrameObject.Code)
			assert.Equal(t, uint(64), vms.PyFrameObject.LastI)
			assert.Equal(t, uint(72), vms.PyFrameObject.EntryMember)
			assert.Zero(t, vms.ThreadLocalBytecode)

			put(16, 2)
			require.ErrorContains(t, parseAndValidate(&p), "free_threaded")
			put(16, 1)
			put(tt.obSize, 8)
			require.ErrorContains(t, parseAndValidate(&p), "object offsets")
			if tt.minor == 15 {
				put(512, 48)
			}
			put(tt.asciiSize, 56)
			if tt.minor >= 14 {
				put(tt.frame+56, 76)
				put(tt.frame+144, 232)
			}

			// Simulate a smaller header shift to distinguish derived and explicit offsets.
			shifted := p
			put(tt.obSize, 24)
			require.NoError(t, parseAndValidate(&shifted))
			assert.Equal(t, libpf.Address(248), shifted.vmStructs.PyTypeObject.Members)
			if tt.minor == 15 {
				assert.Equal(t, libpf.Address(48), shifted.vmStructs.PyTypeObject.BasicSize)
			} else {
				assert.Equal(t, libpf.Address(40), shifted.vmStructs.PyTypeObject.BasicSize)
			}

			put(tt.obSize, 32)
			require.NoError(t, parseAndValidate(&p))
			assert.Equal(t, libpf.Address(48), vms.PyTypeObject.BasicSize)
			assert.Equal(t, libpf.Address(256), vms.PyTypeObject.Members)
			assert.Equal(t, uint(32), vms.PyVarObject.ObSize)
			assert.Equal(t, uint(56), vms.PyASCIIObject.Data)
			if tt.minor >= 14 {
				assert.Equal(t, uint(76), vms.ThreadLocalBytecode.Index)
				assert.Equal(t, uint(232), vms.ThreadLocalBytecode.CodeArray)
				put(tt.frame+56, 0)
				put(tt.frame+144, 0)
				require.Error(t, parseAndValidate(&p))
				put(tt.frame+144, 232)
				put(tt.frame+56, 125)
				require.ErrorContains(t, parseAndValidate(&p), "Index")
				put(tt.frame+56, 76)
				put(tt.frame+144, 257)
				require.ErrorContains(t, parseAndValidate(&p), "CodeArray")
				put(tt.frame+144, 232)
			} else {
				assert.Zero(t, vms.ThreadLocalBytecode)
			}

			put(tt.currentFrame, 256)
			require.ErrorContains(t, parseAndValidate(&p), "Frame")
			put(tt.currentFrame, 80)
			put(8, versionHex-1<<16)
			require.ErrorContains(t, parseAndValidate(&p), "does not match")
			put(0, 0)
			require.ErrorContains(t, parseAndValidate(&p), "cookie")
			rm.ReaderAt = bytes.NewReader(memory[:len(memory)-1])
			require.ErrorContains(t, parseAndValidate(&p), "read CPython")
		})
	}
}

func TestValidateLegacyVMStructs(t *testing.T) {
	p := pythonData{version: pythonVer(3, 10)}
	vms := &p.vmStructs
	vms.PyCodeObject.Sizeof = 200
	vms.PyThreadState.Frame = 24
	vms.PyFrameObject.Back = 24
	vms.PyFrameObject.Code = 32
	vms.PyFrameObject.LastI = 96
	require.NoError(t, p.validateVMStructs(false))

	vms.PyFrameObject.Back = 121
	require.ErrorContains(t, p.validateVMStructs(false), "Back")
	vms.PyFrameObject.Back = 48
	p.version = pythonVer(3, 11)
	require.ErrorContains(t, p.validateVMStructs(false), "EntryMember")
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

func TestSymbolizeMissingThreadLocalBytecode(t *testing.T) {
	const code, array, base = 8, 256, 512
	memory := make([]byte, array+24)
	binary.LittleEndian.PutUint64(memory[code+32:], 8)
	binary.LittleEndian.PutUint64(memory[code+224:], array)
	binary.LittleEndian.PutUint64(memory[array:], 2)

	d := &pythonData{version: pythonVer(3, 15)}
	d.vmStructs.PyVarObject.ObSize = 32
	d.vmStructs.ThreadLocalBytecode.CodeArray = 224
	inst, err := d.Attach(nil, 0, 0, remotememory.RemoteMemory{ReaderAt: bytes.NewReader(memory)})
	require.NoError(t, err)
	p := inst.(*pythonInstance)
	p.addrToCodeObject.Add(code, &pythonCodeObject{
		ebpfChecksum: 1, firstLineNo: 100, lineTable: []byte{0xd8, 0, 0},
	})
	frame := libpf.NewEbpfFrame(libpf.PythonFrame, 0, 3, base)
	frame[1], frame[2] = code, 1<<32|1
	var frames libpf.Frames
	require.Error(t, p.Symbolize(frame, &frames, libpf.FrameMapping{}))
	require.Empty(t, frames)
	assert.Equal(t, uint64(1), p.failCount.Load())
	assert.Zero(t, p.successCount.Load())

	binary.LittleEndian.PutUint64(memory[array+16:], base)
	// The bytecode index mask must not truncate a TLBC copy index.
	frame[2] = 0x10000001<<32 | 1
	require.Error(t, p.Symbolize(frame, &frames, libpf.FrameMapping{}))
	require.Empty(t, frames)

	// Retry the original frame with the bytecode copy available.
	frame[2] = 1<<32 | 1
	require.NoError(t, p.Symbolize(frame, &frames, libpf.FrameMapping{}))
	require.Len(t, frames, 1)
	assert.Equal(t, libpf.SourceLineno(101), frames[0].Value().SourceLine)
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
			field, _ := structType.FieldByName(tc.fieldName)
			err := validateMaxValue(field, tc.value)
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
