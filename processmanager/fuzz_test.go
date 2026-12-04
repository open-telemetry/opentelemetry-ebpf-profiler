// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package processmanager // import "go.opentelemetry.io/ebpf-profiler/processmanager"

import (
	"encoding/binary"
	"testing"
	"time"
	"unsafe"

	lru "github.com/elastic/go-freelru"

	"go.opentelemetry.io/ebpf-profiler/host"
	"go.opentelemetry.io/ebpf-profiler/interpreter"
	"go.opentelemetry.io/ebpf-profiler/interpreter/interpreterconfig"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
	"go.opentelemetry.io/ebpf-profiler/support"
	"go.opentelemetry.io/ebpf-profiler/util"
)

type variableReadingInstance struct {
	interpreter.InstanceStubs
}

func (*variableReadingInstance) Detach(interpreter.EbpfHandler, libpf.PID) error {
	return nil
}

func (*variableReadingInstance) Symbolize(ef libpf.EbpfFrame, frames *libpf.Frames,
	_ libpf.FrameMapping) error {
	var sum uint64
	for i := range 16 {
		sum += ef.Variable(i)
	}
	frames.Append(&libpf.Frame{
		Type:            ef.Type(),
		AddressOrLineno: libpf.AddressOrLineno(ef.Data() + sum),
	})
	return nil
}

type discardReporter struct{}

func (discardReporter) ReportTraceEvent(*libpf.Trace, *samples.TraceEventMeta) error {
	return nil
}

func frameWords(words ...[]uint64) []byte {
	var out []byte
	for _, w := range words {
		for _, v := range w {
			out = binary.LittleEndian.AppendUint64(out, v)
		}
	}
	return out
}

func bytesToWords(data []byte) []uint64 {
	words := make([]uint64, len(data)/8)
	for i := range words {
		words[i] = binary.LittleEndian.Uint64(data[i*8:])
	}
	return words
}

func FuzzHandleDecodedTrace(f *testing.F) {
	const pid = libpf.PID(1000)
	fileID, err := host.FileIDFromBytes([]byte{0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE})
	if err != nil {
		f.Fatal(err)
	}

	native := libpf.NewEbpfFrame(libpf.NativeFrame, 0, 2, 0x222a0)
	native[1] = uint64(fileID)
	python := libpf.NewEbpfFrame(libpf.PythonFrame, 0, 3, 0x10)
	python[1], python[2] = 0x7f0000001000, 0x0000002a00000007
	errFrame := libpf.NewEbpfFrame(libpf.NativeFrame, libpf.FrameFlags(support.FrameFlagError), 1, 4)
	kernel := []uint64{0xffffffff81000010, 0xffffffff81000020}

	f.Add(frameWords(native, python, errFrame), frameWords(kernel), false)
	f.Add(frameWords(native, python), []byte(nil), true)
	f.Add(frameWords([]uint64{libpf.NewEbpfFrameHeader(libpf.PythonFrame, 0, 0, 1)}),
		[]byte(nil), false)
	f.Add(frameWords([]uint64{libpf.NewEbpfFrameHeader(libpf.RubyFrame, 0, 15, 1)}),
		[]byte(nil), false)
	f.Add(frameWords([]uint64{libpf.NewEbpfFrameHeader(libpf.NativeFrame, 0, 1, 1)}),
		[]byte(nil), false)

	f.Fuzz(func(t *testing.T, frameData, kernelFrames []byte, filterErrors bool) {
		frameCache, err := lru.New[frameCacheKey, libpf.Frames](64, hashFrameCacheKey)
		if err != nil {
			t.Fatal(err)
		}
		pm := &ProcessManager{
			pidToProcessInfo: map[libpf.PID]*processInfo{
				pid: {mappings: []Mapping{{FrameMapping: libpf.NewFrameMapping(
					libpf.FrameMappingData{
						File: libpf.NewFrameMappingFile(libpf.FrameMappingFileData{
							FileID:   libpf.NewFileID(uint64(fileID), 0),
							FileName: libpf.Intern("libc.so.6"),
						}),
						Start: 0,
						End:   0xFFFFFFF,
					})}}},
			},
			interpreters: map[libpf.PID]map[util.OnDiskFileIdentifier]interpreter.Instance{
				pid: {{}: &variableReadingInstance{}},
			},
			frameCache:        frameCache,
			kernelSymbols:     fakeKernelSymbols{},
			traceReporter:     discardReporter{},
			filterErrorFrames: filterErrors,
		}

		for range 2 {
			if pm.handleDecodedTrace(&traceEvent{
				PID:          pid,
				TID:          pid,
				KernelFrames: bytesToWords(kernelFrames),
				FrameData:    bytesToWords(frameData),
			}, nil) == nil {
				t.Fatal("handleDecodedTrace returned nil")
			}
		}
	})
}

func FuzzHandleTraceRecord(f *testing.F) {
	pm, err := New(Config{
		InterpretersConfig:    interpreterconfig.NoInterpreters(),
		MonitorInterval:       time.Hour,
		ExecutableUnloadDelay: time.Hour,
		EbpfHandler:           &testEbpfHandler{},
		IncludeEnvVars:        libpf.Set[string]{},
		TraceReporter:         discardReporter{},
	})
	if err != nil {
		f.Fatal(err)
	}
	pm.kernelSymbols = fakeKernelSymbols{}
	f.Cleanup(pm.Close)
	origin, err := pm.origins.Register(&OriginEntry{
		Meta: &samples.TypeMetadata{
			SampleTypes:  []samples.SampleType{{Type: "samples", Unit: "count"}},
			AppendValues: samples.AppendFirstContextValue,
		},
	})
	if err != nil {
		f.Fatal(err)
	}

	header := func(mod func(*support.Trace)) []byte {
		hdr := &support.Trace{Pid: 1000, Tid: 1000, Origin: origin, Cpu_id: 1}
		copy(hdr.Comm[:], "fuzz")
		if mod != nil {
			mod(hdr)
		}
		return unsafe.Slice((*byte)(unsafe.Pointer(hdr)), support.Sizeof_TraceHeader)
	}
	native := libpf.NewEbpfFrame(libpf.NativeFrame, 0, 2, 0x222a0)
	native[1] = 0xdeadbeefcafebabe
	kernel := []uint64{0xffffffff81000010}

	f.Add(append(header(func(h *support.Trace) {
		h.Num_frames = 1
		h.Kernel_frame_end = 8
		h.Frame_data_end = 24
		h.Variable_data_end = 24
	}), frameWords(kernel, native)...), uint8(0))
	f.Add(header(nil), uint8(4))
	f.Add(header(nil)[:support.Sizeof_TraceHeader-1], uint8(0))
	f.Add(append(header(func(h *support.Trace) {
		h.Frame_data_end = 16
		h.Variable_data_end = 16
	}), frameWords([]uint64{libpf.NewEbpfFrameHeader(libpf.PythonFrame, 0, 0, 1), 0})...), uint8(0))
	f.Add(header(func(h *support.Trace) { h.Variable_data_end = 0xffff }), uint8(0))
	f.Add(header(func(h *support.Trace) { h.Origin = origin + 1 }), uint8(0))

	f.Fuzz(func(_ *testing.T, raw []byte, misalign uint8) {
		buf := make([]byte, int(misalign%8)+len(raw))
		copy(buf[misalign%8:], raw)
		_ = pm.HandleTraceSync(buf[misalign%8:])
	})
}
