// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package libpf // import "go.opentelemetry.io/ebpf-profiler/libpf"

import (
	"bytes"
	"io"

	"go.opentelemetry.io/ebpf-profiler/libpf/pfunsafe"
)

// maxCStringLen bounds C string reads so corrupt tables without a NUL
// terminator cannot trigger unbounded reads or allocations.
const maxCStringLen = 4 * 1024

// readCStringBuf reads a NUL-terminated string at off in r, which must be
// terminated before limit (and within maxCStringLen bytes). scratch is used
// for single-chunk reads to avoid heap allocations; the returned slice may
// alias scratch.
func readCStringBuf(r io.ReaderAt, off, limit int64, scratch []byte) ([]byte, bool) {
	if off < 0 || off >= limit {
		return nil, false
	}
	if maxEnd := off + maxCStringLen; maxEnd < limit {
		limit = maxEnd
	}
	var s []byte
	for off < limit {
		want := min(int64(len(scratch)), limit-off)
		n, _ := r.ReadAt(scratch[:want], off)
		if n <= 0 {
			return nil, false
		}
		if i := bytes.IndexByte(scratch[:n], 0); i >= 0 {
			if len(s) == 0 {
				return scratch[:i], true
			}
			return append(s, scratch[:i]...), true
		}
		s = append(s, scratch[:n]...)
		off += int64(n)
	}
	return nil, false
}

// ReadCString reads a NUL-terminated string at off in r, which must be
// terminated before limit. It reports false if no terminator is found or on
// read error.
func ReadCString(r io.ReaderAt, off, limit int64) (string, bool) {
	var scratch [128]byte
	b, ok := readCStringBuf(r, off, limit, scratch[:])
	if !ok {
		return "", false
	}
	return string(b), true
}

// InternCString reads a NUL-terminated string at off in r using scratch and
// returns it interned. It reports false if no terminator is found or on read
// error. Callers can reuse scratch across calls to avoid heap escapes.
func InternCString(r io.ReaderAt, off, limit int64, scratch []byte) (String, bool) {
	b, ok := readCStringBuf(r, off, limit, scratch)
	if !ok {
		return NullString, false
	}
	return Intern(pfunsafe.ToString(b)), true
}
