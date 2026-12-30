// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package threadcontext locates the thread context an instrumented process
// publishes through a thread-local, so eBPF can read its trace context and
// labels at unwind time.
package threadcontext // import "go.opentelemetry.io/ebpf-profiler/interpreter/threadcontext"

import (
	"debug/elf"
	"errors"
	"fmt"
	"sync/atomic"
	"unsafe"

	"go.opentelemetry.io/ebpf-profiler/internal/log"
	"go.opentelemetry.io/ebpf-profiler/interpreter"
	"go.opentelemetry.io/ebpf-profiler/libc"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	"go.opentelemetry.io/ebpf-profiler/libpf/xsync"
	"go.opentelemetry.io/ebpf-profiler/metrics"
	"go.opentelemetry.io/ebpf-profiler/remotememory"
	"go.opentelemetry.io/ebpf-profiler/support"
	"go.opentelemetry.io/ebpf-profiler/tls"
)

// tlsExport is a thread-local an instrumented process publishes its thread
// context through.
type tlsExport struct {
	name   libpf.SymbolName
	size   uint64
	schema uint8
}

var tlsExports = [...]tlsExport{
	// OTEP 4947 pointer to the thread context record.
	{name: "otel_thread_ctx_v1", size: 8, schema: support.ThreadCtxSchemaTLSDesc},
	// Node.js discovery struct, per design-docs/01861-nodejs-thread-context.
	{name: "otel_thread_ctx_nodejs_v1", size: support.Sizeof_NodeThreadCtx, schema: support.ThreadCtxSchemaNodeJS},
}

var (
	// exportAmbiguous counts ELF files rejected for defining several exports.
	exportAmbiguous atomic.Int64
	// exportConflict counts attaches that replaced another ELF's entry for a PID.
	exportConflict atomic.Int64
)

// GetAndResetMetrics returns the thread context counters and resets them to zero.
func GetAndResetMetrics() []metrics.Metric {
	return []metrics.Metric{
		{
			ID:    metrics.IDThreadContextExportAmbiguous,
			Value: metrics.MetricValue(exportAmbiguous.Swap(0)),
		},
		{
			ID:    metrics.IDThreadContextExportConflict,
			Value: metrics.MetricValue(exportConflict.Swap(0)),
		},
	}
}

func GetLoader(_ Config) interpreter.Loader {
	// Each ProcessManager has its own eBPF maps, so each loader has its own registry.
	attached := xsync.NewRWMutex(map[libpf.PID]*Instance{})
	return interpreter.NewLoader(
		func(_ interpreter.EbpfHandler, info *interpreter.LoaderInfo) (interpreter.Data, error) {
			return loader(info, &attached)
		},
		[]interpreter.InterpreterResource{{MapName: BPFMapName}},
	)
}

func loader(info *interpreter.LoaderInfo, attached *xsync.RWMutex[map[libpf.PID]*Instance]) (
	interpreter.Data, error,
) {
	ef, err := info.GetELF()
	if err != nil {
		return nil, err
	}

	// No TLS segment, no thread-local: skip the symbol lookup.
	if ef.ProgByType(elf.PT_TLS) == nil {
		return nil, nil
	}

	// The exported symbol selects the walk, not threadlocal.schema_version, as
	// the symbol name pins the layout. An ELF defining two exports is ambiguous.
	var found *threadcontextData
	for _, export := range tlsExports {
		data, err := loadExport(ef, export)
		if err != nil {
			return nil, err
		}
		if data == nil {
			continue
		}
		if found != nil {
			exportAmbiguous.Add(1)
			return nil, fmt.Errorf("both %s and %s are defined",
				found.export.name, export.name)
		}
		found = data
	}
	if found == nil {
		return nil, nil
	}
	found.attached = attached
	found.fileName = info.FileName()
	log.Debugf("%s: %s is %v", info.FileName(), found.export.name, found.tlsVar)
	return found, nil
}

// loadExport resolves export in ef, or returns nil when ef does not define it.
func loadExport(ef *pfelf.File, export tlsExport) (*threadcontextData, error) {
	// The publisher must export the variable for the profiler to find it.
	sym, err := ef.LookupSymbol(export.name)
	if err != nil {
		if errors.Is(err, libpf.ErrSymbolNotFound) || errors.Is(err, pfelf.ErrNoSymbolHash) {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to look up %s: %w", export.name, err)
	}
	// A reference to the variable another module defines, which only a DT_HASH
	// lookup returns.
	if sym.Shndx == uint16(elf.SHN_UNDEF) {
		return nil, nil
	}
	tlsVar, err := tls.Resolve(ef, sym)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve %s: %w", export.name, err)
	}
	if sym.Size != export.size {
		return nil, fmt.Errorf("%s has wrong size %d", export.name, sym.Size)
	}
	return &threadcontextData{tlsVar: tlsVar, export: export}, nil
}

type threadcontextData struct {
	// attached holds the Instance that owns the thread_context_procs entry of each PID.
	attached *xsync.RWMutex[map[libpf.PID]*Instance]
	fileName string
	tlsVar   tls.Var
	export   tlsExport
}

var _ interpreter.Data = &threadcontextData{}

func (d *threadcontextData) String() string {
	return fmt.Sprintf("Thread context %s (%v)", d.export.name, d.tlsVar)
}

func (d *threadcontextData) Attach(ebpf interpreter.EbpfHandler, pid libpf.PID,
	bias libpf.Address, rm remotememory.RemoteMemory,
) (interpreter.Instance, error) {
	// Dynamic TLS remains pending until UpdateLibcInfo supplies the DTV layout.
	tlsInfo, pendingTLS, err := d.tlsVar.Locate(rm, bias)
	if err != nil {
		return nil, fmt.Errorf("failed to locate %s: %w", d.export.name, err)
	}
	i, err := d.attach(ebpf, pid, tlsInfo, pendingTLS)
	if err != nil {
		return nil, err
	}
	return i, nil
}

// attach publishes the located thread-local for pid and takes its entry over.
func (d *threadcontextData) attach(ebpf interpreter.EbpfHandler, pid libpf.PID,
	tlsInfo support.TLSVarInfo, pendingTLS *tls.VarLocation,
) (*Instance, error) {
	i := &Instance{data: d, pendingTLS: pendingTLS}

	attached := d.attached.WLock()
	defer d.attached.WUnlock(&attached)
	if err := i.update(ebpf, pid, tlsInfo); err != nil {
		return nil, err
	}
	// The eBPF map holds one entry per PID, so the last ELF attached wins.
	if prev := (*attached)[pid]; prev != nil {
		exportConflict.Add(1)
		log.Warnf("PID %d: thread context %s in %s replaces %s in %s",
			pid, d.export.name, d.fileName, prev.data.export.name, prev.data.fileName)
	}
	(*attached)[pid] = i

	log.Debugf("PID %d: thread context TLS %+v, pending %v", pid, tlsInfo, pendingTLS)
	return i, nil
}

func (d *threadcontextData) Unload(_ interpreter.EbpfHandler) {}

type Instance struct {
	interpreter.InstanceStubs

	data *threadcontextData
	// pendingTLS is non-nil while the DTV layout is awaited.
	pendingTLS *tls.VarLocation
}

var _ interpreter.Instance = &Instance{}

// UpdateLibcInfo completes a dynamic TLS location once the DTV layout is known.
func (i *Instance) UpdateLibcInfo(ebpf interpreter.EbpfHandler, pid libpf.PID,
	libcInfo libc.LibcInfo,
) error {
	if i.pendingTLS == nil {
		return nil
	}
	if !libcInfo.HasDTVInfo() {
		// May still arrive from a different DSO.
		return nil
	}

	tlsInfo, err := i.pendingTLS.VarInfo(libcInfo.DTVInfo)
	if err != nil {
		return err
	}

	attached := i.data.attached.RLock()
	defer i.data.attached.RUnlock(&attached)
	// Another ELF took the entry over, which this location must not overwrite.
	if (*attached)[pid] != i {
		i.pendingTLS = nil
		return nil
	}
	if err = i.update(ebpf, pid, tlsInfo); err != nil {
		return err
	}
	i.pendingTLS = nil
	log.Debugf("PID %d: located the thread context pointer via the DTV", pid)
	return nil
}

// update writes the thread_context_procs entry for pid.
func (i *Instance) update(ebpf interpreter.EbpfHandler, pid libpf.PID,
	tlsInfo support.TLSVarInfo,
) error {
	procInfo := support.ThreadContextProcInfo{Tls: tlsInfo, Schema: i.data.export.schema}
	return ebpf.UpdateProcData(libpf.ThreadContext, pid, unsafe.Pointer(&procInfo))
}

func (i *Instance) Detach(ebpf interpreter.EbpfHandler, pid libpf.PID) error {
	attached := i.data.attached.WLock()
	defer i.data.attached.WUnlock(&attached)
	// The entry belongs to the ELF that took it over.
	if (*attached)[pid] != i {
		return nil
	}
	delete(*attached, pid)
	return ebpf.DeleteProcData(libpf.ThreadContext, pid)
}
