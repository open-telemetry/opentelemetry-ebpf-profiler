// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package libpf_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/libpf"
)

// fakeViewReader is a simple libpf.ViewAtReader with a fixed contiguous
// region size, backed by an in-memory buffer. Views are only available
// within one region; entries in fails inject read errors by offset.
type fakeViewReader struct {
	data    []byte
	region  uint
	lastOff int64
	fails   map[int64]error
}

func (f *fakeViewReader) ReadAt(p []byte, off int64) (int, error) {
	n := copy(p, f.data[off:])
	return n, nil
}

func (f *fakeViewReader) ViewAt(offs int64, minLen int) ([]byte, error) {
	f.lastOff = offs
	if err, ok := f.fails[offs]; ok {
		return nil, err
	}
	if offs < 0 || uint64(offs) >= uint64(len(f.data)) {
		return nil, fmt.Errorf("offset out of range: %d", offs)
	}
	skip := uint64(offs) % uint64(f.region)
	if minLen <= 0 {
		minLen = 1
	}
	if skip+uint64(minLen) > uint64(f.region) {
		return nil, libpf.ErrNotContiguous
	}
	end := min(uint64(len(f.data)), uint64(offs)-skip+uint64(f.region))
	return f.data[offs:end], nil
}

func (f *fakeViewReader) PinAt(offs int64, minLen int) ([]byte, libpf.PinHandle, error) {
	view, err := f.ViewAt(offs, minLen)
	return view, 0, err
}

func (f *fakeViewReader) Unpin(h libpf.PinHandle) {}

func TestInternFromView(t *testing.T) {
	data := []byte("hello world\000not part of the string\000and more data")
	// The NUL after 'more data' is at the end of the buffer.
	data = append(data, 0)

	v := &fakeViewReader{data: data, region: 8}
	check := func(offs, endOff int64, want string) {
		t.Helper()
		s, err := libpf.InternFromView(v, offs, endOff)
		require.NoError(t, err)
		require.Equal(t, want, s.String())
	}
	checkErr := func(offs, endOff int64) {
		t.Helper()
		s, err := libpf.InternFromView(v, offs, endOff)
		require.ErrorIs(t, err, libpf.ErrNoString)
		require.Equal(t, libpf.NullString, s)
	}

	check(0, min(int64(len(data)), int64(0)+4096), "hello world")
	check(12, min(int64(len(data)), int64(12)+4096), "not part of the string")

	// Bounded by endOff right after the terminator.
	check(0, 12, "hello world")
	// Bounded by endOff before the terminator.
	checkErr(0, 5)

	// endOff capped to a plausible string length (the former maxLen).
	checkErr(0, min(int64(len(data)), int64(0)+5))

	// String spanning multiple regions (region size 8, string starts at 12).
	check(12, min(int64(len(data)), int64(12)+4096), "not part of the string")

	// Invalid bounds.
	checkErr(-1, int64(len(data)))
	checkErr(5, 5)
	checkErr(5, 4)
	// endOff before any data (the former maxLen=0 case).
	checkErr(0, 0)

	// Unterminated string within bounds.
	checkErr(0, 11)

	// An empty string at a NUL terminator is valid: only the error
	// reports absence (e.g. the null section of an ELF).
	check(11, int64(len(data)), "")
	check(34, int64(len(data)), "")
	check(48, int64(len(data)), "")
}

func TestInternFromViewMultiRegion(t *testing.T) {
	// Build data with a string crossing many region boundaries.
	s := "this string definitely crosses several region boundaries"
	data := append([]byte(s), 0)
	v := &fakeViewReader{data: data, region: 8}
	check := func(offs, endOff int64, want string) {
		t.Helper()
		s, err := libpf.InternFromView(v, offs, endOff)
		require.NoError(t, err)
		require.Equal(t, want, s.String())
	}
	checkErr := func(offs, endOff int64) {
		t.Helper()
		_, err := libpf.InternFromView(v, offs, endOff)
		require.ErrorIs(t, err, libpf.ErrNoString)
	}

	check(0, int64(len(data)), s)

	// Same, but the string ends exactly at endOff with no NUL terminator.
	v = &fakeViewReader{data: data, region: 8}
	checkErr(0, int64(len(data))-1)

	// endOff capped exactly at the terminator position (the former
	// maxLen == string length case).
	v = &fakeViewReader{data: data, region: 8}
	check(0, int64(len(s))+1, s)
}

func TestUnsafeStringFromView(t *testing.T) {
	data := []byte("hello world\000not part of the string\000tail")
	v := &fakeViewReader{data: data, region: 8}

	// Single-view string: content matches, and it aliases the view.
	s, err := libpf.UnsafeStringFromView(v, 0, int64(len(data)))
	require.NoError(t, err)
	require.Equal(t, "hello world", s)

	// Multi-region string: spans views, and owns its memory.
	s, err = libpf.UnsafeStringFromView(v, 12, int64(len(data)))
	require.NoError(t, err)
	require.Equal(t, "not part of the string", s)

	// Bounds behave like StringFromView.
	_, err = libpf.UnsafeStringFromView(v, 5, 5)
	require.ErrorIs(t, err, libpf.ErrNoString)
	_, err = libpf.UnsafeStringFromView(v, 0, min(int64(len(data)), int64(0)+5))
	require.ErrorIs(t, err, libpf.ErrNoString)
	_, err = libpf.UnsafeStringFromView(v, 0, 11)
	require.ErrorIs(t, err, libpf.ErrNoString)

	// The unsafe and safe variants agree on all names in the data.
	for offs := range data {
		unsafeStr, unsafeErr := libpf.UnsafeStringFromView(v, int64(offs),
			min(int64(len(data)), int64(offs)+4096))
		safeStr, safeErr := libpf.StringFromView(v, int64(offs),
			min(int64(len(data)), int64(offs)+4096))
		require.Equal(t, safeErr, unsafeErr)
		if safeErr == nil {
			require.Equal(t, safeStr, unsafeStr)
		}
	}
}

func TestStringFromViewAssemblyCap(t *testing.T) {
	// Multi-view strings are assembled up to 64 KiB, including the sizes
	// around the small and the large assembly buffer.
	for _, size := range []int{4095, 4096, 4097, 5000, 65535, 65536} {
		want := strings.Repeat("y", size)
		data := append([]byte(want), 0)
		v := &fakeViewReader{data: data, region: 512}
		s, err := libpf.StringFromView(v, 0, int64(len(data)))
		require.NoError(t, err, "size %d", size)
		require.Equal(t, want, s)

		is, err := libpf.InternFromView(v, 0, int64(len(data)))
		require.NoError(t, err, "size %d", size)
		require.Equal(t, want, is.String())
	}

	// Longer strings are reported as missing.
	for _, size := range []int{65537, 70000} {
		data := append([]byte(strings.Repeat("x", size)), 0)
		v := &fakeViewReader{data: data, region: 512}
		_, err := libpf.StringFromView(v, 0, int64(len(data)))
		require.ErrorIs(t, err, libpf.ErrNoString, "size %d", size)
	}
}

func TestStringFromViewLargeViews(t *testing.T) {
	// The reader may serve views larger than the small assembly buffer:
	// the string must be assembled without dropping any of the view data.
	var sb strings.Builder
	for i := 0; sb.Len() < 12000; i++ {
		fmt.Fprintf(&sb, "%d,", i)
	}
	want := sb.String()
	data := append([]byte(want), 0)
	for _, region := range []uint{4097, 5000, 8192, 11999} {
		v := &fakeViewReader{data: data, region: region}
		s, err := libpf.StringFromView(v, 0, int64(len(data)))
		require.NoError(t, err, "region %d", region)
		require.Equal(t, want, s, "region %d", region)

		is, err := libpf.InternFromView(v, 0, int64(len(data)))
		require.NoError(t, err, "region %d", region)
		require.Equal(t, want, is.String(), "region %d", region)
	}

	// A first view exceeding the maximum string length is reported as a
	// missing string.
	data = append([]byte(strings.Repeat("x", 80000)), 0)
	v := &fakeViewReader{data: data, region: 70000}
	_, err := libpf.StringFromView(v, 0, int64(len(data)))
	require.ErrorIs(t, err, libpf.ErrNoString)
}

func TestStringFromViewErrorPropagation(t *testing.T) {
	// A read failure is not masked as ErrNoString: it is returned wrapped,
	// both on the first request and in the multi-view assembly path.
	data := append([]byte(strings.Repeat("x", 5000)), 0)
	for _, failAt := range []int64{0, 512} {
		v := &fakeViewReader{data: data, region: 512, fails: map[int64]error{
			failAt: errors.New("disk unavailable"),
		}}
		_, err := libpf.StringFromView(v, 0, int64(len(data)))
		require.ErrorContains(t, err, "disk unavailable")
		require.NotErrorIs(t, err, libpf.ErrNoString)
	}
}
