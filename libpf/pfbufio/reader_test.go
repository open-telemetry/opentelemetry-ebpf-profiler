// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package pfbufio // import "go.opentelemetry.io/ebpf-profiler/libpf/pfbufio"

import (
	"bytes"
	"io"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/readatbuf"
)

func TestReader_BasicRead(t *testing.T) {
	data := []byte("0123456789abcdefghij")
	source := libpf.NewBytesView(data)

	r := NewReader(source, 0, int64(len(data)))
	defer r.Release()

	buf := make([]byte, 5)
	n, err := r.Read(buf)

	// Assertions
	require.NoError(t, err)
	assert.Equal(t, 5, n)
	assert.Equal(t, data[:5], buf)
	assert.Equal(t, int64(5), r.Tell())
}

func TestReader_SearchSlice(t *testing.T) {
	data := make([]byte, 10000)
	pattern := []byte("TARGET_DATA_HERE")
	copy(data[5000:], pattern)
	source := libpf.NewBytesView(data)

	r := NewReader(source, 0, int64(len(data)))
	defer r.Release()

	offset, err := r.SearchSlice(pattern)

	require.NoError(t, err)
	assert.Equal(t, int64(5000), offset)
	// Verify cursor is moved past the pattern
	assert.Equal(t, int64(5000+len(pattern)), r.Tell())
}

func TestReader_ReadByteAndDiscard(t *testing.T) {
	data := []byte("Hello World")
	source := libpf.NewBytesView(data)

	r := NewReader(source, 0, int64(len(data)))
	defer r.Release()

	// Read 'H'
	b, err := r.ReadByte()
	require.NoError(t, err)
	assert.Equal(t, byte('H'), b)

	// Discard "ello "
	discarded, err := r.Discard(5)
	require.NoError(t, err)
	assert.Equal(t, 5, discarded)

	// Should be at 'W'
	b, err = r.ReadByte()
	require.NoError(t, err)
	assert.Equal(t, byte('W'), b)
}

func TestReader_EOF(t *testing.T) {
	data := []byte("Short")
	source := libpf.NewBytesView(data)

	r := NewReader(source, 0, int64(len(data)))
	defer r.Release()

	_, err := r.Discard(5)
	require.NoError(t, err)

	_, err = r.ReadByte()
	assert.ErrorIs(t, err, io.EOF)
}

func TestReader_ReadString(t *testing.T) {
	data := []byte("part1,part2,part3")
	source := libpf.NewBytesView(data)

	r := NewReader(source, 0, int64(len(data)))
	defer r.Release()

	str, err := r.ReadString(',')
	require.NoError(t, err)
	assert.Equal(t, "part1", str)
}

func TestReadSlice_CrossBoundary(t *testing.T) {
	const bufferSize = 256
	a := bytes.Repeat([]byte("a"), bufferSize-10)
	b := bytes.Repeat([]byte("b"), 100)
	comma := []byte(",")
	data := slices.Concat(a, comma, b, comma)
	source := libpf.NewBytesView(data)

	r := NewReader(source, 0, int64(len(data)))
	defer r.Release()
	r.SetBufferSize(bufferSize)

	slice, err := r.ReadSlice(',')
	require.NoError(t, err)
	assert.Equal(t, a, slice)

	slice, err = r.ReadSlice(',')
	require.NoError(t, err)
	assert.Equal(t, b, slice)
}

func TestReader_InitFromView(t *testing.T) {
	data := make([]byte, 4096)
	for i := range data {
		data[i] = byte(i % 251)
	}

	cached, err := readatbuf.New(bytes.NewReader(data), 64, 4)
	require.NoError(t, err)

	readAll := func(t *testing.T, r *Reader) []byte {
		t.Helper()
		var out []byte
		buf := make([]byte, 7) // odd size to cross buffer boundaries
		for {
			n, err := r.Read(buf)
			out = append(out, buf[:n]...)
			if err == io.EOF {
				break
			}
			require.NoError(t, err)
		}
		return out
	}

	t.Run("WholeAreaInOnePage", func(t *testing.T) {
		r := Reader{}
		r.InitFromView(cached, 0, 64)
		defer r.Release()
		require.True(t, r.zeroCopy)
		require.Equal(t, data[:64], readAll(t, &r))
	})

	t.Run("UnalignedStartInOnePage", func(t *testing.T) {
		r := Reader{}
		r.InitFromView(cached, 10, 54)
		defer r.Release()
		require.True(t, r.zeroCopy)
		require.Equal(t, data[10:64], readAll(t, &r))
	})

	t.Run("StraddlingAreaFallsBack", func(t *testing.T) {
		r := Reader{}
		r.InitFromView(cached, 10, 55)
		defer r.Release()
		require.False(t, r.zeroCopy)
		require.Equal(t, data[10:65], readAll(t, &r))
	})

	t.Run("AreaLargerThanPageFallsBack", func(t *testing.T) {
		r := Reader{}
		r.InitFromView(cached, 0, 200)
		defer r.Release()
		require.False(t, r.zeroCopy)
		require.Equal(t, data[:200], readAll(t, &r))
	})

	t.Run("SeekBackOnBorrowedView", func(t *testing.T) {
		r := Reader{}
		r.InitFromView(cached, 0, 64)
		defer r.Release()
		require.True(t, r.zeroCopy)

		_, err := r.Seek(10, io.SeekStart)
		require.NoError(t, err)
		require.Equal(t, data[10:64], readAll(t, &r))
	})

	t.Run("StartEndSectionOnBorrowedView", func(t *testing.T) {
		r := Reader{}
		r.InitFromView(cached, 0, 64)
		defer r.Release()
		require.True(t, r.zeroCopy)

		require.NoError(t, r.StartSection(20))
		require.Equal(t, int64(20), r.Remaining())
		require.Equal(t, data[:20], readAll(t, &r))
		r.EndSection()
		require.Equal(t, int64(44), r.Remaining())
		require.Equal(t, data[20:64], readAll(t, &r))
	})

	t.Run("SeekPastSectionEndOnBorrowedView", func(t *testing.T) {
		// A seek past the section end must not leave the read position
		// beyond it: ReadSlice and SearchSlice slice the buffer as
		// [pos:nlim] and would panic.
		r := Reader{}
		r.InitFromView(cached, 0, 64)
		defer r.Release()

		require.NoError(t, r.StartSection(32))

		// Seeking within the section keeps the borrowed view.
		_, err := r.Seek(16, io.SeekStart)
		require.NoError(t, err)
		require.True(t, r.zeroCopy)

		_, err = r.Seek(48, io.SeekStart)
		require.NoError(t, err)
		s, err := r.ReadString(0)
		require.ErrorIs(t, err, io.EOF)
		require.Empty(t, s)

		r.EndSection()
		require.Equal(t, data[48:64], readAll(t, &r))
	})

	t.Run("PlainInitDropsView", func(t *testing.T) {
		r := Reader{}
		r.InitFromView(cached, 0, 64)
		require.True(t, r.zeroCopy)

		r.Init(cached, 100, 64)
		require.False(t, r.zeroCopy)
		require.Equal(t, data[100:164], readAll(t, &r))
	})

	t.Run("ReleaseThenReuse", func(t *testing.T) {
		r := Reader{}
		r.InitFromView(cached, 64, 64)
		require.True(t, r.zeroCopy)

		r.Release()
		require.Nil(t, r.buf)

		r.InitFromView(cached, 64, 64)
		defer r.Release()
		require.True(t, r.zeroCopy)
		require.Equal(t, data[64:128], readAll(t, &r))
	})
}

func TestReader_SeekWithinBufferedData(t *testing.T) {
	data := make([]byte, 256)
	for i := range data {
		data[i] = byte(i)
	}
	cached, err := readatbuf.New(bytes.NewReader(data), 64, 4)
	require.NoError(t, err)

	t.Run("OwnedBuffer", func(t *testing.T) {
		r := Reader{}
		r.Init(cached, 0, int64(len(data)))
		defer r.Release()

		buf := make([]byte, 8)
		_, err := r.Read(buf)
		require.NoError(t, err)
		require.False(t, r.zeroCopy)
		require.Equal(t, data[:8], buf)

		// Seek backwards within the buffered data.
		_, err = r.Seek(3, io.SeekStart)
		require.NoError(t, err)
		buf = make([]byte, 5)
		_, err = r.Read(buf)
		require.NoError(t, err)
		require.Equal(t, data[3:8], buf)
	})

	t.Run("AfterDirectRead", func(t *testing.T) {
		large := make([]byte, 1024*1024)
		for i := range large {
			large[i] = byte(i ^ i>>8 ^ i>>16)
		}
		r := Reader{}
		r.Init(libpf.NewBytesView(large), 0, int64(len(large)))
		defer r.Release()

		_, err := r.ReadByte()
		require.NoError(t, err)
		_, err = r.Discard(r.nlim - r.pos)
		require.NoError(t, err)

		buf := make([]byte, 200*1024)
		start := r.Tell()
		n, err := r.Read(buf)
		require.NoError(t, err)
		require.Equal(t, len(buf), n)
		require.Equal(t, large[start:start+int64(n)], buf)

		pos := r.Tell() - 100
		require.Equal(t, start+int64(n)-100, pos)
		_, err = r.Seek(pos, io.SeekStart)
		require.NoError(t, err)
		require.Equal(t, pos, r.Tell())
		b, err := r.ReadN(100)
		require.NoError(t, err)
		require.Equal(t, large[pos:pos+100], b)
	})

	t.Run("SectionLimitsBufferedData", func(t *testing.T) {
		r := Reader{}
		r.Init(cached, 0, int64(len(data)))
		defer r.Release()

		buf := make([]byte, 8)
		_, err := r.Read(buf)
		require.NoError(t, err)

		// A section shorter than the buffered data: nlim < nbuf.
		require.NoError(t, r.StartSection(16))
		require.Less(t, r.nlim, r.nbuf)

		// Seeking within the section is served from the buffer.
		_, err = r.Seek(8, io.SeekStart)
		require.NoError(t, err)
		b, err := r.ReadByte()
		require.NoError(t, err)
		require.Equal(t, data[8], b)

		// Seeking to the section end is valid; reads return EOF.
		_, err = r.Seek(24, io.SeekStart)
		require.NoError(t, err)
		s, err := r.ReadString(0)
		require.ErrorIs(t, err, io.EOF)
		require.Empty(t, s)

		// Seeking into the section overhang must not leave the read
		// position beyond nlim: ReadSlice and SearchSlice slice the
		// buffer as [pos:nlim] and would panic.
		_, err = r.Seek(100, io.SeekStart)
		require.NoError(t, err)
		s, err = r.ReadString(0)
		require.ErrorIs(t, err, io.EOF)
		require.Empty(t, s)

		// EndSection recovers the outer section.
		r.EndSection()
		out := make([]byte, 0, len(data))
		buf = make([]byte, 7)
		for {
			n, err := r.Read(buf)
			out = append(out, buf[:n]...)
			if err == io.EOF {
				break
			}
			require.NoError(t, err)
		}
		require.Equal(t, data[100:256], out)
	})
}

func TestReader_LargeReadInSection(t *testing.T) {
	data := make([]byte, 1024*1024)
	for i := range data {
		data[i] = byte(i ^ i>>8 ^ i>>16)
	}
	const sectionLen = 100 * 1024

	t.Run("EOFAtSectionEnd", func(t *testing.T) {
		r := Reader{}
		r.Init(libpf.NewBytesView(data), 0, int64(len(data)))
		defer r.Release()
		require.NoError(t, r.StartSection(sectionLen))

		out, err := io.ReadAll(io.Reader(&r))
		require.NoError(t, err)
		require.Equal(t, data[:sectionLen], out)

		buf := make([]byte, maxBufferSize)
		n, err := r.Read(buf)
		require.Zero(t, n)
		require.ErrorIs(t, err, io.EOF)

		r.EndSection()
		n, err = r.Read(buf)
		require.NoError(t, err)
		require.Equal(t, data[sectionLen:sectionLen+n], buf[:n])
	})

	t.Run("SeekPastSectionEnd", func(t *testing.T) {
		r := Reader{}
		r.Init(libpf.NewBytesView(data), 0, int64(len(data)))
		defer r.Release()
		require.NoError(t, r.StartSection(1000))

		_, err := r.Seek(5000, io.SeekStart)
		require.NoError(t, err)
		n, err := r.Read(make([]byte, 2*maxBufferSize))
		require.Zero(t, n)
		require.ErrorIs(t, err, io.EOF)
	})
}

func TestReader_InitSlideView(t *testing.T) {
	data := make([]byte, 4096)
	for i := range data {
		data[i] = byte(i % 251)
	}
	cached, err := readatbuf.New(bytes.NewReader(data), 64, 4)
	require.NoError(t, err)

	readAll := func(t *testing.T, r *Reader) []byte {
		t.Helper()
		var out []byte
		buf := make([]byte, 7)
		for {
			n, err := r.Read(buf)
			out = append(out, buf[:n]...)
			if err == io.EOF {
				break
			}
			require.NoError(t, err)
		}
		return out
	}

	t.Run("SlidingWindowOverPages", func(t *testing.T) {
		r := Reader{}
		r.InitSlideView(cached, 0, 200)
		defer r.Release()
		require.Equal(t, data[:200], readAll(t, &r))
	})

	t.Run("SeekBackWithinAndAcrossViews", func(t *testing.T) {
		r := Reader{}
		r.InitSlideView(cached, 0, 4096)
		defer r.Release()

		_, err := r.Seek(130, io.SeekStart)
		require.NoError(t, err)
		require.Equal(t, data[130:4096], readAll(t, &r))

		_, err = r.Seek(64, io.SeekStart)
		require.NoError(t, err)
		require.Equal(t, data[64:4096], readAll(t, &r))
	})

	t.Run("SearchSliceAcrossViews", func(t *testing.T) {
		r := Reader{}
		patternStart := 200
		r.InitSlideView(cached, 0, 4096)
		defer r.Release()

		offs, err := r.SearchSlice(data[patternStart : patternStart+20])
		require.NoError(t, err)
		require.Equal(t, int64(patternStart), offs)
	})

	t.Run("ReadSliceAcrossViews", func(t *testing.T) {
		r := Reader{}
		r.InitSlideView(cached, 0, 4096)
		defer r.Release()

		slice, err := r.ReadSlice(byte(42))
		require.NoError(t, err)
		require.Equal(t, data[:42], slice)
	})

	t.Run("WholeAreaBorrowStillPreferred", func(t *testing.T) {
		r := Reader{}
		r.InitSlideView(cached, 0, 64)
		defer r.Release()
		require.True(t, r.zeroCopy)
		require.True(t, r.slideView)
		require.Equal(t, data[:64], readAll(t, &r))
	})
}

func TestReader_InitSubReader(t *testing.T) {
	data := make([]byte, 4096)
	for i := range data {
		data[i] = byte(i % 251)
	}
	cached, err := readatbuf.New(bytes.NewReader(data), 128, 4)
	require.NoError(t, err)

	readN := func(t *testing.T, r *Reader, n int) []byte {
		t.Helper()
		out := make([]byte, n)
		_, err := io.ReadFull(r, out)
		require.NoError(t, err)
		return out
	}

	t.Run("LendFromFullyLoadedParent", func(t *testing.T) {
		parent := Reader{}
		parent.InitFromView(cached, 0, 128)
		defer parent.Release()

		var sub Reader
		require.NoError(t, parent.InitSubReader(&sub, 32))
		defer sub.Release()
		require.True(t, sub.zeroCopy)
		require.Equal(t, int64(96), sub.Remaining())
		require.Equal(t, data[32:96], readN(t, &sub, 64))

		// The parent is suspended while the sub-reader is active, and
		// stays valid after Release.
		require.Equal(t, data[0:64], readN(t, &parent, 64))
	})

	t.Run("OwnBufferFromSlidingParent", func(t *testing.T) {
		parent := Reader{}
		parent.InitSlideView(cached, 0, 4096)
		defer parent.Release()

		// Advance the parent so it is not fully loaded.
		require.Equal(t, data[0:100], readN(t, &parent, 100))

		var sub Reader
		require.NoError(t, parent.InitSubReader(&sub, 10))
		defer sub.Release()
		require.False(t, sub.zeroCopy)
		require.Equal(t, data[10:74], readN(t, &sub, 64))
	})

	t.Run("ReusedSubReader", func(t *testing.T) {
		parent := Reader{}
		parent.InitSlideView(cached, 0, 4096)
		defer parent.Release()

		// First use leaves the sub-reader with an own buffer mid-stream.
		var sub Reader
		require.NoError(t, parent.InitSubReader(&sub, 10))
		require.Equal(t, data[10:74], readN(t, &sub, 64))
		sub.Release()

		// Re-initialization must reset the old state and buffer.
		require.NoError(t, parent.InitSubReader(&sub, 20))
		defer sub.Release()
		require.False(t, sub.zeroCopy)
		require.Equal(t, int64(20), sub.Tell())
		require.Equal(t, data[20:84], readN(t, &sub, 64))
	})

	t.Run("ReusedLentSubReaderWithoutRelease", func(t *testing.T) {
		parent := Reader{}
		parent.InitFromView(cached, 0, 128)
		defer parent.Release()

		// First use consumes part of the lent view.
		var sub Reader
		require.NoError(t, parent.InitSubReader(&sub, 32))
		require.Equal(t, data[32:96], readN(t, &sub, 64))

		// Re-initialization must reset the state without a Release.
		require.NoError(t, parent.InitSubReader(&sub, 8))
		defer sub.Release()
		require.True(t, sub.zeroCopy)
		require.Equal(t, int64(8), sub.Tell())
		require.Equal(t, data[8:72], readN(t, &sub, 64))
	})

	t.Run("ReusedSubReaderDropsSectionState", func(t *testing.T) {
		parent := Reader{}
		parent.InitSlideView(cached, 0, 4096)
		defer parent.Release()

		// A stale slide view, buffered data and an open section must not
		// leak into the reused reader.
		var sub Reader
		sub.InitSlideView(cached, 0, 4096)
		require.NoError(t, sub.StartSection(100))
		require.Equal(t, data[0:50], readN(t, &sub, 50))

		require.NoError(t, parent.InitSubReader(&sub, 200))
		defer sub.Release()
		require.Empty(t, sub.sectionEnds)
		require.Equal(t, int64(200), sub.Tell())
		require.Equal(t, data[200:264], readN(t, &sub, 64))
	})

	t.Run("NestedSubReader", func(t *testing.T) {
		parent := Reader{}
		parent.InitFromView(cached, 0, 128)
		defer parent.Release()

		var sub Reader
		require.NoError(t, parent.InitSubReader(&sub, 16))
		defer sub.Release()

		// The sub-reader's view covers [32, 128): a nested sub-reader at
		// offset 32 is fully covered and lends from it.
		var subsub Reader
		require.NoError(t, sub.InitSubReader(&subsub, 32))
		defer subsub.Release()
		require.True(t, subsub.zeroCopy)
		require.Equal(t, data[32:96], readN(t, &subsub, 64))
	})

	t.Run("OutOfRangeOffset", func(t *testing.T) {
		parent := Reader{}
		parent.InitFromView(cached, 0, 128)
		defer parent.Release()

		var sub Reader
		require.Error(t, parent.InitSubReader(&sub, -1))
		require.Error(t, parent.InitSubReader(&sub, 129))
	})

	t.Run("PositionAndTell", func(t *testing.T) {
		parent := Reader{}
		parent.InitSlideView(cached, 0, 4096)
		defer parent.Release()

		var sub Reader
		require.NoError(t, parent.InitSubReader(&sub, 100))
		defer sub.Release()
		require.Equal(t, int64(100), sub.Tell())

		readN(t, &sub, 30)
		require.Equal(t, int64(130), sub.Tell())
	})
}

func TestReader_PinnedWindowSurvivesSourceLookups(t *testing.T) {
	// The stream window is pinned: interleaved ViewAt lookups through the
	// same source (e.g. InternFromView-style strtab lookups) must not
	// invalidate it, even when they cause evictions.
	data := make([]byte, 4096)
	for i := range data {
		data[i] = byte(i % 251)
	}
	cached, err := readatbuf.New(bytes.NewReader(data), 64, 4)
	require.NoError(t, err)

	r := Reader{}
	r.InitSlideView(cached, 0, 4096)
	defer r.Release()

	readN := func(n int) []byte {
		out := make([]byte, n)
		_, err := io.ReadFull(&r, out)
		require.NoError(t, err)
		return out
	}

	// Consume part of the first window, then do lookups that evict pages.
	require.Equal(t, data[0:30], readN(30))
	lookup := make([]byte, 16)
	for page := int64(10); page < 50; page++ {
		view, err := cached.ViewAt(page*64, 1)
		require.NoError(t, err)
		copy(lookup, view[:16])
	}

	// The stream window must have stayed valid.
	require.Equal(t, data[30:94], readN(64))
}

func TestReader_InitFromViewUnpinsOnRelease(t *testing.T) {
	// Release must unpin the borrowed view: the source tracks a fixed
	// number of pins, so leaked pins would eventually exhaust it, and
	// InitFromView would silently fall back to an owned buffer.
	data := make([]byte, 4096)
	for i := range data {
		data[i] = byte(i % 251)
	}
	cached, err := readatbuf.New(bytes.NewReader(data), 128, 4)
	require.NoError(t, err)

	for range 5 {
		r := Reader{}
		r.InitFromView(cached, 0, 128)
		require.True(t, r.zeroCopy)
		r.Release()
	}
}

func TestReader_StraddleReadAfterZeroCopySeek(t *testing.T) {
	// A read that straddles the end of a borrowed zero-copy view must
	// preserve the unconsumed bytes: fill() drains them into an owned
	// buffer, and continues reading from the source after the view.
	data := make([]byte, 4096+128)
	for i := range data {
		data[i] = byte(i % 251)
	}
	cached, err := readatbuf.New(bytes.NewReader(data), 4096, 4)
	require.NoError(t, err)

	r := Reader{}
	r.InitSlideView(cached, 0, int64(len(data)))
	defer r.Release()

	readN := func(n int) []byte {
		out, err := r.ReadN(n)
		require.NoError(t, err)
		require.Len(t, out, n)
		return out
	}

	// Fill the first view and seek within it.
	require.Equal(t, data[0:16], readN(16))
	seekPos, err := r.Seek(4000, io.SeekStart)
	require.NoError(t, err)
	require.Equal(t, int64(4000), seekPos)

	// The remaining 96 bytes in the view are unconsumed when the straddle
	// read of 120 bytes triggers the rewind.
	require.Equal(t, data[4000:4120], readN(120))
}

// regionReader serves views bounded to fixed-size regions, like a page
// cache with huge pages: a view never straddles a region boundary, and
// views can be longer than the reader's read-ahead buffer.
type regionReader struct {
	data   []byte
	region int64
}

func (f *regionReader) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 || off >= int64(len(f.data)) {
		return 0, io.EOF
	}
	n := copy(p, f.data[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (f *regionReader) ViewAt(offs int64, minLen int) ([]byte, error) {
	if offs < 0 || offs >= int64(len(f.data)) {
		return nil, io.EOF
	}
	if minLen <= 0 {
		minLen = 1
	}
	regionStart := offs - offs%f.region
	if offs-regionStart+int64(minLen) > f.region {
		return nil, libpf.ErrNotContiguous
	}
	if int64(len(f.data))-offs < int64(minLen) {
		return nil, io.EOF
	}
	end := min(int64(len(f.data)), regionStart+f.region)
	return f.data[offs:end], nil
}

func (f *regionReader) PinAt(offs int64, minLen int) ([]byte, libpf.PinHandle, error) {
	view, err := f.ViewAt(offs, minLen)
	return view, 0, err
}

func (f *regionReader) Unpin(h libpf.PinHandle) {}

func TestReader_LongViewReadSliceLimit(t *testing.T) {
	// A source serving views larger than the read-ahead buffer: the whole
	// borrowed view is kept uncapped, but ReadSlice caps the fill it
	// requests: when the unconsumed data already fills the read-ahead
	// buffer without the delimiter, it gives up with ErrBufferTooSmall
	// instead of requesting a fill that could not carry the tail.
	data := make([]byte, 300000)
	for i := range data {
		data[i] = byte(i%251 + 1) // no zero bytes
	}
	source := &regionReader{data: data, region: 128 * 1024}

	r := Reader{}
	r.InitSlideView(source, 0, int64(len(data)))
	defer r.Release()

	readN := func(n int) []byte {
		out := make([]byte, n)
		_, err := io.ReadFull(&r, out)
		require.NoError(t, err)
		return out
	}

	// Fill the first (uncapped, 128KiB) view and consume a part of it.
	require.Equal(t, data[0:16], readN(16))
	require.True(t, r.zeroCopy)
	require.Equal(t, 128*1024, r.nbuf)

	// A read without the delimiter in the rest of the view: the whole
	// unconsumed window is reported with ErrBufferTooSmall, without
	// requesting a fill that could not carry it.
	s, err := r.ReadString(0)
	require.ErrorIs(t, err, ErrBufferTooSmall)
	require.Equal(t, string(data[16:128*1024]), s)

	// The stream continues seamlessly after the limit.
	require.Equal(t, data[128*1024:128*1024+100], readN(100))
}

func TestReader_FillRefusesOverrun(t *testing.T) {
	// fill() must refuse to serve when the unconsumed buffered data does
	// not leave room to read in the owned buffer: the callers (Peek,
	// ReadSlice, SearchSlice) are required to limit their fills. Fills
	// that fit accumulate read-ahead in chunks of the configured buffer
	// size, regardless of how small it is.
	data := make([]byte, 300000)
	for i := range data {
		data[i] = byte(i%251 + 1)
	}
	source := &regionReader{data: data, region: 128 * 1024}

	r := Reader{}
	r.InitSlideView(source, 0, int64(len(data)))
	defer r.Release()

	// Borrow the uncapped 128KiB view and consume a bit of it.
	out := make([]byte, 16)
	_, err := io.ReadFull(&r, out)
	require.NoError(t, err)
	require.True(t, r.zeroCopy)

	// A fill now would have to carry 131056 unconsumed bytes: they do not
	// leave room to read in the owned buffer, and are refused.
	err = r.fill()
	require.ErrorIs(t, err, ErrBufferTooSmall)

	// With the unconsumed bytes reduced below the owned buffer size, a
	// fill succeeds and accumulates one read-ahead chunk, even with a
	// buffer size shrunk mid-stream.
	_, err = r.Discard(100 * 1024)
	require.NoError(t, err)
	r.SetBufferSize(1024)
	require.NoError(t, r.fill())
	require.Equal(t, data[102416:132096], r.buf[:29680])

	// Peek assembles reads larger than the configured buffer size from
	// the accumulated owned buffer.
	out, err = r.Peek(40000)
	require.NoError(t, err)
	require.Equal(t, data[102416:142416], out)

	// Requests beyond the owned buffer capacity are refused.
	_, err = r.Peek(100 * 1024)
	require.ErrorIs(t, err, ErrBufferTooSmall)
}

func TestReader_PeekSmallViewAccumulates(t *testing.T) {
	// A ViewAt window at a page boundary can be just a few bytes: Peek
	// must assemble reads larger than the configured buffer size by
	// draining the small views into the owned buffer.
	data := make([]byte, 16384)
	for i := range data {
		data[i] = byte(i % 251)
	}
	cached, err := readatbuf.New(bytes.NewReader(data), 4096, 4)
	require.NoError(t, err)

	r := Reader{}
	r.InitSlideView(cached, 0, int64(len(data)))
	defer r.Release()
	r.SetBufferSize(1024)

	// Seek 96 bytes before the first page boundary: the borrowed window
	// covers only those bytes, and Peek(2000) has to accumulate across
	// views into the owned buffer.
	_, err = r.Seek(4000, io.SeekStart)
	require.NoError(t, err)
	out, err := r.Peek(2000)
	require.NoError(t, err)
	require.Equal(t, data[4000:6000], out)

	// The stream continues seamlessly after the peek.
	out2 := make([]byte, 100)
	_, err = io.ReadFull(&r, out2)
	require.NoError(t, err)
	require.Equal(t, data[4000:4100], out2)
}

func TestReader_SearchSliceLongPattern(t *testing.T) {
	// A pattern longer than the read-ahead buffer cannot be found across
	// buffer boundaries: SearchSlice refuses it up front with
	// ErrBufferTooSmall instead of silently missing matches.
	data := make([]byte, 400*1024)
	for i := range data {
		data[i] = byte(i%251 + 1) // no 0xfc bytes
	}
	source := &regionReader{data: data, region: 128 * 1024}

	r := Reader{}
	r.InitSlideView(source, 0, int64(len(data)))
	defer r.Release()

	pattern := bytes.Repeat([]byte{0xfc}, 100*1024)
	_, err := r.SearchSlice(pattern)
	require.ErrorIs(t, err, ErrBufferTooSmall)

	// A pattern of exactly the read-ahead size is still accepted, and is
	// found when it is fully within one borrowed view.
	pattern = bytes.Repeat([]byte{0xfc}, 64*1024)
	copy(data[60000:], pattern)
	offs, err := r.SearchSlice(pattern)
	require.NoError(t, err)
	require.Equal(t, int64(60000), offs)
}

func TestReader_ShortSlideViewAtPageBoundary(t *testing.T) {
	// A sliding zero-copy view never straddles pages: when the read
	// position is near a page boundary, fill() borrows a short view up to
	// the page end. Peek must keep filling to combine such a short view
	// with the data from the next page instead of failing with io.EOF.
	data := make([]byte, 16384)
	for i := range data {
		data[i] = byte(i % 251)
	}
	cached, err := readatbuf.New(bytes.NewReader(data), 4096, 4)
	require.NoError(t, err)

	r := Reader{}
	r.InitSlideView(cached, 0, int64(len(data)))
	defer r.Release()

	// The seek target sits 32 bytes before the second page boundary, so
	// the borrowed view covers only those 32 bytes and the read of 48
	// bytes has to continue into the next page.
	_, err = r.Seek(8160, io.SeekStart)
	require.NoError(t, err)
	out, err := r.ReadN(48)
	require.NoError(t, err)
	require.Equal(t, data[8160:8208], out)
}
