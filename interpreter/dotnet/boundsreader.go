// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package dotnet // import "go.opentelemetry.io/ebpf-profiler/interpreter/dotnet"

import (
	"bytes"
	"errors"
)

// bound is one native to IL offset mapping entry.
type bound struct {
	nativeOffset uint32
	// ilOffset is the IL offset, or a negative mappingType* value.
	ilOffset    int32
	sourceFlags uint32
}

// boundsReader decodes the bounds portion of DebugInfo. The entries are nibble encoded
// up to dotnet9, and bit packed starting dotnet10.
// https://github.com/dotnet/runtime/blob/v9.0.0/src/coreclr/vm/debuginfostore.cpp#L273
// https://github.com/dotnet/runtime/blob/v11.0.1/src/coreclr/vm/debuginfostore.cpp#L1103
type boundsReader struct {
	nr         nibbleReader
	numEntries uint32

	nativeOffset uint32

	// Field widths of the bit packed entries. sourceBits is zero if nibble encoded.
	sourceBits, nativeBits, ilBits uint

	// bitBuf holds the numBits bits read from nr, but not yet consumed.
	bitBuf  uint64
	numBits uint
}

func newBoundsReader(data []byte, sourceBits uint) *boundsReader {
	br := &boundsReader{
		nr:         nibbleReader{ByteReader: bytes.NewReader(data)},
		sourceBits: sourceBits,
	}
	br.numEntries = br.nr.Uint32()
	if sourceBits != 0 {
		br.nativeBits = uint(br.nr.Uint32()) + 1
		br.ilBits = uint(br.nr.Uint32()) + 1
		br.nr.AlignToBytes()
		if br.nr.err == nil && (br.nativeBits > 32 || br.ilBits > 32) {
			br.nr.err = errors.New("invalid bounds field width")
		}
	}
	return br
}

// bits reads an n-bit value (at most 32 bits), least significant bit first.
func (br *boundsReader) bits(n uint) uint32 {
	for br.numBits < n && br.nr.err == nil {
		b, err := br.nr.ReadByte()
		if err != nil {
			br.nr.err = err
			return 0
		}
		br.bitBuf |= uint64(b) << br.numBits
		br.numBits += 8
	}
	if br.nr.err != nil {
		return 0
	}
	val := uint32(br.bitBuf & (1<<n - 1))
	br.bitBuf >>= n
	br.numBits -= n
	return val
}

// next returns the next entry.
func (br *boundsReader) next() (bound, error) {
	var delta, il, flags uint32
	if br.sourceBits == 0 {
		delta = br.nr.Uint32()
		il = br.nr.Uint32()
		flags = br.nr.Uint32()
	} else {
		source := br.bits(br.sourceBits)
		delta = br.bits(br.nativeBits)
		il = br.bits(br.ilBits)
		if source&1 != 0 {
			flags |= sourceTypeCallInstruction
		}
		if source&2 != 0 {
			flags |= sourceTypeStackEmpty
		}
		if source&4 != 0 {
			flags |= sourceTypeAsync
		}
	}
	if err := br.nr.Error(); err != nil {
		return bound{}, err
	}
	br.nativeOffset += delta
	return bound{
		nativeOffset: br.nativeOffset,
		ilOffset:     int32(il) + mappingTypeMaxValue,
		sourceFlags:  flags,
	}, nil
}
