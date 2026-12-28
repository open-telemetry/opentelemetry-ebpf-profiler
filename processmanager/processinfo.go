// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package processmanager // import "go.opentelemetry.io/ebpf-profiler/processmanager"

// This file is the only place that should modify pidToProcessInfo and the
// per-process state. The map is used to synchronize state between eBPF maps
// and process manager. The modifications need to stay here so the interaction
// between these two components can be audited to be consistent. Other files
// only read the attached interpreters with pm.mu held.

// The public functions in this file are restricted to be used from the
// HA/tracer and tools/coredump modules only.

import (
	"errors"
	"fmt"
	"os"
	"path"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/ebpf-profiler/internal/log"

	"go.opentelemetry.io/ebpf-profiler/host"
	"go.opentelemetry.io/ebpf-profiler/interpreter"
	"go.opentelemetry.io/ebpf-profiler/libc"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	"go.opentelemetry.io/ebpf-profiler/lpm"
	"go.opentelemetry.io/ebpf-profiler/process"
	"go.opentelemetry.io/ebpf-profiler/process/processcontext"
	"go.opentelemetry.io/ebpf-profiler/processmanager/execinfomanager"
	"go.opentelemetry.io/ebpf-profiler/reporter"
	"go.opentelemetry.io/ebpf-profiler/support"
	"go.opentelemetry.io/ebpf-profiler/times"
	"go.opentelemetry.io/ebpf-profiler/util"
)

// isPIDLive checks if a PID belongs to a live process. It will never produce a false negative but
// may produce a false positive (e.g. due to permissions) in which case an error will also be
// returned.
func isPIDLive(pid libpf.PID) (bool, error) {
	// Check first with the kill syscall which is the fastest route.
	// A kill syscall with a 0 signal is documented to still do the check
	// whether the process exists: https://linux.die.net/man/2/kill
	err := unix.Kill(int(pid), 0)
	if err == nil {
		return true, nil
	}

	if errno, ok := errors.AsType[unix.Errno](err); ok {
		switch errno {
		case unix.ESRCH:
			return false, nil
		case unix.EPERM:
			// It seems that in some rare cases this check can fail with
			// a permission error. Fallback to a procfs check.
		default:
			return true, err
		}
	}

	path := fmt.Sprintf("/proc/%d/maps", pid)
	_, err = os.Stat(path)
	if err != nil && os.IsNotExist(err) {
		return false, nil
	}

	return true, err
}

// assignLibcInfo updates the LibcInfo for the Interpreters on given PID.
// Caller must hold pm.mu write lock.
func (pm *ProcessManager) assignLibcInfo(pid libpf.PID, libcInfo *libc.LibcInfo) {
	if libcInfo == nil {
		return
	}

	var newLibcInfo = *libcInfo
	info, ok := pm.pidToProcessInfo[pid]
	if !ok {
		// This is guaranteed not to happen since assignLibcInfo is always called after
		// pm.updatePidInformation - but to avoid a possible panic we just return here.
		return
	} else if info.libcInfo != nil {
		if info.libcInfo.IsEqual(newLibcInfo) {
			return
		} else {
			info.libcInfo.Merge(newLibcInfo)
			newLibcInfo = *info.libcInfo
		}
	}

	info.libcInfo = &newLibcInfo

	// Update the tsdInfo to interpreters that are already attached
	for _, ai := range info.attachedInterpreters() {
		if err := ai.instance.UpdateLibcInfo(pm.ebpf, pid, newLibcInfo); err != nil {
			log.Errorf("Failed to update PID %v LibcInfo: %v",
				pid, err)
		}
	}
}

// getOrCreateProcessInfo returns the processInfo for a PID.
// If the PID is not yet known, the processInfo is created and the process
// metadata is gathered (including configured process MetaEnrichers) without
// the processmanager lock held.
//
// Returns nil on failure.
// Caller must not hold the pm.mu lock.
func (pm *ProcessManager) getOrCreateProcessInfo(pid libpf.PID,
	pr process.Process) *processInfo {
	pm.mu.RLock()
	info, ok := pm.pidToProcessInfo[pid]
	pm.mu.RUnlock()
	if ok {
		return info
	}

	// Gather metadata without holding the processmanager lock:
	// This reads /proc and may invoke arbitrary enricher callbacks.
	meta := pr.GetProcessMeta(pm.metaEnrichers)

	pm.mu.Lock()
	defer pm.mu.Unlock()

	// Check if another goroutine registered the PID in-between.
	if info, ok = pm.pidToProcessInfo[pid]; ok {
		return info
	}

	return pm.installProcessInfo(pid, meta)
}

// installProcessInfo registers a new processInfo for pid with the given metadata.
// Caller must hold pm.mu for writing.
func (pm *ProcessManager) installProcessInfo(pid libpf.PID, meta process.Meta) *processInfo {
	if err := pm.ebpf.UpdatePidPageMappingInfo(pid, dummyPrefix, 0, 0); err != nil {
		return nil
	}

	pm.pidPageToMappingInfoSize++
	pm.nextImageGen++
	info := &processInfo{
		generation: pm.nextImageGen,
		meta:       meta,
		libcInfo:   nil,
	}
	pm.pidToProcessInfo[pid] = info

	return info
}

// updatePIDAnonymousMappingInterest rewrites the dummy pid_page_to_mapping_info entry
// to indicate whether anonymous executable mappings are relevant for the PID.
func (pm *ProcessManager) updatePIDAnonymousMappingInterest(pid libpf.PID, enabled bool) error {
	fileID := uint64(0)
	if enabled {
		fileID = support.PIDPageMappingInfoFlagUsesAnonymousMappings
	}
	if err := pm.ebpf.UpdatePidPageMappingInfo(pid, dummyPrefix, fileID, 0); err != nil {
		return fmt.Errorf("failed to update PID marker for PID %d: %w", pid, err)
	}
	return nil
}

// handleNewInterpreter is called to process new executable memory mappings. It uses the
// process manager to attach to the process/memory mapping if it is discovered that the
// memory mapping corresponds with an interpreter.
//
// It is important to note that this function may spawn a new goroutine in order to retry
// attaching to the interpreter, if the first attach attempt fails. In this case, `nil` will still
// be returned and thus a `nil` return value does not mean the attach was successful. It means
// that the attach was successful OR a retry is underway.
//
// The caller is responsible to hold the ProcessManager lock to avoid race conditions.
// Returns the updated anonymous executable mapping interest state for the PID.
func (pm *ProcessManager) handleNewInterpreter(pr process.Process, bias libpf.Address,
	odfi util.OnDiskFileIdentifier, data interpreter.Data, anonymousMappingsWanted bool) (bool, error) {
	// The same interpreter can be found multiple times under various different
	// circumstances. Check if this is already handled.
	pid := pr.PID()
	info, ok := pm.pidToProcessInfo[pid]
	if !ok {
		// The process was removed concurrently.
		return anonymousMappingsWanted, nil
	}
	if slices.ContainsFunc(info.attachedInterpreters(), func(ai attachedInterpreter) bool {
		return ai.odfi == odfi
	}) {
		return anonymousMappingsWanted, nil
	}
	// Slow path: Interpreter detection or attachment needed
	instance, err := data.Attach(pm.ebpf, pid, bias, pr.GetRemoteMemory())
	if err != nil {
		return anonymousMappingsWanted, fmt.Errorf("failed to attach to %v in PID %v: %w",
			data, pid, err)
	}

	log.Debugf("Attached to %v interpreter in PID %v", data, pid)
	// Copy-on-write: SynchronizeProcess reads the slice without the lock.
	old := info.attachedInterpreters()
	interpreters := make([]attachedInterpreter, len(old)+1)
	copy(interpreters, old)
	interpreters[len(old)] = attachedInterpreter{odfi: odfi, instance: instance}
	info.setAttachedInterpreters(interpreters)

	if libcInfo := info.libcInfo; libcInfo != nil {
		err = instance.UpdateLibcInfo(pm.ebpf, pid, *libcInfo)
		if err != nil {
			log.Errorf("Failed to update PID %v LibcInfo: %v", pid, err)
		}
	}

	return anonymousMappingsWanted || instance.UsesAnonymousMappings(), nil
}

// attachProbesForMapping iterates the registered ProbeAttachers and calls Attach
// for every attacher whose Match returns true for the given mapping.
// Attach may be called multiple times for the same attacher if the process
// has more than one matching mapping. The caller must hold pm.mu for writing.
func (pm *ProcessManager) attachProbesForMapping(pr process.Process, m *process.RawMapping,
	fileID libpf.FileID, elfRef *pfelf.Reference,
) {
	pid := pr.PID()
	for _, a := range pm.probeAttachers {
		if !a.Match(pr, m) {
			continue
		}
		if err := a.Attach(pr, m, fileID, elfRef); err != nil {
			log.Errorf("Failed to attach probe for PID %d, mapping %s: %v", pid, m.Path, err)
			continue
		}
		if pm.attachedProbes[pid] == nil {
			pm.attachedProbes[pid] = make(map[ProbeAttacher]libpf.Void)
		}
		pm.attachedProbes[pid][a] = libpf.Void{}
	}
}

func (pm *ProcessManager) getELFInfo(pr process.Process, mapping *process.RawMapping,
	elfRef *pfelf.Reference,
) elfInfo {
	key := mapping.GetOnDiskFileIdentifier()
	lastModified := pr.GetMappingFileLastModified(mapping)
	if info, ok := pm.elfInfoCache.Get(key); ok && info.lastModified == lastModified {
		// Cached data ok
		pm.elfInfoCacheHit.Add(1)
		return info
	}

	// Slow path, calculate all the data and update cache
	pm.elfInfoCacheMiss.Add(1)

	info := elfInfo{
		lastModified: lastModified,
	}

	var fileID libpf.FileID
	ef, err := elfRef.GetELF()
	if err == nil {
		fileID, err = pr.CalculateMappingFileID(mapping)
	}
	if err != nil {
		info.err = err
		// It is possible that the process has exited, and the mapping
		// file cannot be opened. Do not cache these errors.
		if !errors.Is(err, os.ErrNotExist) {
			// Cache the other errors: not an ELF, ELF corrupt, etc.
			// to reduce opening it again and again.
			pm.elfInfoCache.Add(key, info)
		}
		return info
	}

	baseName := path.Base(mapping.Path)
	if baseName == "/" {
		// There are circumstances where there is no filename.
		// E.g. kernel module 'bpfilter_umh' before Linux 5.9-rc1 uses
		// fork_usermode_blob() and launches process with a blob without
		// filename mapped in as the executable.
		baseName = "<anonymous-blob>"
	}
	gnuBuildID, _ := ef.GetBuildID()
	goBuildID := ""
	if ef.IsGolang() {
		goBuildID, _ = ef.GetGoBuildID()
	}

	info.mappingFile = libpf.NewFrameMappingFile(libpf.FrameMappingFileData{
		FileID:     fileID,
		FileName:   libpf.Intern(baseName),
		GnuBuildID: gnuBuildID,
		GoBuildID:  goBuildID,
	})

	info.addressMapper = ef.GetAddressMapper()
	pm.elfInfoCache.Add(key, info)

	pm.exeReporter.ReportExecutable(&reporter.ExecutableMetadata{
		MappingFile:       info.mappingFile,
		Process:           pr,
		Mapping:           mapping,
		DebuglinkFileName: ef.DebuglinkFileName(elfRef.FileName(), elfRef),
	})

	return info
}

func (pm *ProcessManager) processNewMapping(pid libpf.PID, m *Mapping) uint64 {
	mf := m.FrameMapping.Value()

	// Update the eBPF maps with information about this mapping.
	prefixes, err := lpm.CalculatePrefixList(uint64(m.Vaddr), uint64(m.Vaddr+mf.End-mf.Start))
	if err != nil {
		log.Errorf("Failed to create LPM entries for PID %d: %v", pid, err)
		return 0
	}

	added := uint64(0)
	bias := uint64(m.Vaddr - mf.Start)
	fileID := uint64(host.FileIDFromLibpf(mf.File.Value().FileID))
	for _, prefix := range prefixes {
		if err = pm.ebpf.UpdatePidPageMappingInfo(pid, prefix, fileID, bias); err != nil {
			log.Errorf("Failed to update pid_page_to_mapping_info (pid: %d, page: 0x%x/%d): %v",
				pid, prefix.Key, prefix.Length, err)
			break
		}
		added++
	}
	return added
}

func (pm *ProcessManager) processRemovedMapping(pid libpf.PID, m *Mapping) uint64 {
	mf := m.FrameMapping.Value()
	prefixes, err := lpm.CalculatePrefixList(uint64(m.Vaddr), uint64(m.Vaddr+mf.End-mf.Start))
	if err != nil {
		log.Errorf("Failed to create LPM entries for PID %d: %v", pid, err)
		return 0
	}

	deleted, err := pm.ebpf.DeletePidPageMappingInfo(pid, prefixes)
	if err != nil {
		log.Errorf("Failed to delete mappings for PID %d: %v", pid, err)
	}

	fileID := host.FileIDFromLibpf(mf.File.Value().FileID)
	pm.eim.DecRef(fileID)
	return deleted
}

// Caller is responsible to hold pm.mu write lock to avoid race conditions.
// Returns whether any remaining interpreter uses anonymous executable mappings.
func (pm *ProcessManager) processRemovedInterpreters(pid libpf.PID,
	interpretersValid libpf.Set[util.OnDiskFileIdentifier]) bool {
	if !pm.interpreterTracerEnabled {
		return false
	}

	info, ok := pm.pidToProcessInfo[pid]
	if !ok {
		return false
	}

	interpreters := info.attachedInterpreters()
	numRemoved := 0
	for _, ai := range interpreters {
		if _, ok := interpretersValid[ai.odfi]; ok {
			continue
		}
		numRemoved++
		if err := ai.instance.Detach(pm.ebpf, pid); err != nil {
			log.Errorf("Failed to unload %T interpreter for PID %d at 0x%x: %v",
				ai.instance, pid, ai.odfi, err)
		}
	}
	if numRemoved > 0 {
		// Copy-on-write, see handleNewInterpreter.
		interpreters = make([]attachedInterpreter, 0, len(interpreters)-numRemoved)
		for _, ai := range info.attachedInterpreters() {
			if _, ok := interpretersValid[ai.odfi]; ok {
				interpreters = append(interpreters, ai)
			}
		}
		info.setAttachedInterpreters(interpreters)
	}
	return usesAnonymousMappings(interpreters)
}

var errInvalidVirtualAddress = errors.New("invalid ELF virtual address")

func (pm *ProcessManager) newFrameMapping(pr process.Process, m *process.RawMapping,
	anonymousMappingsWanted bool,
) (libpf.FrameMapping, bool, error) {
	// Open the mapping's own file via OpenMappingFile, which can open deleted
	// or replaced files (e.g. via /proc/<pid>/map_files) and VDSO from process
	// memory. Auxiliary opens such as .gnu_debuglink targets go through the
	// pr fs.FS.
	elfRef := pfelf.NewReferenceWithOpenFunc(m.Path, pr, func() (*pfelf.File, error) {
		f, err := pr.OpenMappingFile(m)
		if err != nil {
			return nil, fmt.Errorf("OpenMappingFile path=%q vaddr=%#x: %w",
				m.Path, m.Vaddr, err)
		}
		return pfelf.NewFileFromFS(f)
	})
	defer elfRef.Close()

	info := pm.getELFInfo(pr, m, elfRef)
	if info.err != nil {
		// Unable to get the information. Most likely cause is that the
		// process has exited already and the mapping file is unavailable
		// or it is not an ELF file. Ignore these errors silently.
		if !errors.Is(info.err, os.ErrNotExist) && !errors.Is(info.err, pfelf.ErrNotELF) {
			log.Debugf("Failed to get ELF info for PID %d file %v: %v",
				pr.PID(), m.Path, info.err)
		}
		return libpf.FrameMapping{}, anonymousMappingsWanted, info.err
	}

	elfSpaceVA, ok := info.addressMapper.FileOffsetToVirtualAddress(m.FileOffset)
	if !ok {
		log.Debugf("Failed to map file offset of PID %d, file %s, offset %d",
			pr.PID(), m.Path, m.FileOffset)
		return libpf.FrameMapping{}, anonymousMappingsWanted, errInvalidVirtualAddress
	}

	fileID := host.FileIDFromLibpf(info.mappingFile.Value().FileID)
	ei, err := pm.eim.AddOrIncRef(fileID, elfRef)
	if err != nil {
		if !errors.Is(err, execinfomanager.ErrDeferredFileID) {
			log.Errorf("Failed to load executable info for PID %d file %v (fileID %s): %v",
				pr.PID(), m.Path, fileID.StringNoQuotes(), err)
		}
		// ErrDeferredFileID is expected while this fileID is in backoff. The
		// original failure was already logged once when the fileID entered
		// deferredFileIDs.
		return libpf.FrameMapping{}, anonymousMappingsWanted, err
	}

	pm.mu.Lock()
	pm.assignLibcInfo(pr.PID(), ei.LibcInfo)
	if ei.Data != nil {
		bias := libpf.Address(m.Vaddr - elfSpaceVA)
		if updatedAnonymousMappingsWanted, err := pm.handleNewInterpreter(
			pr, bias, m.GetOnDiskFileIdentifier(), ei.Data, anonymousMappingsWanted,
		); err != nil {
			log.Errorf("Failed to handle new interpreter for PID %d file %v: %v",
				pr.PID(), m.Path, err)
		} else {
			anonymousMappingsWanted = updatedAnonymousMappingsWanted
		}
	}
	pm.attachProbesForMapping(pr, m, info.mappingFile.Value().FileID, elfRef)
	pm.mu.Unlock()

	return libpf.NewFrameMapping(libpf.FrameMappingData{
		File:       info.mappingFile,
		Start:      libpf.Address(elfSpaceVA),
		End:        libpf.Address(elfSpaceVA + m.Length),
		FileOffset: m.FileOffset,
	}), anonymousMappingsWanted, nil
}

func compareMapping(a, b Mapping) int {
	aFid := host.FileIDFromLibpf(a.FrameMapping.Value().File.Value().FileID)
	bFid := host.FileIDFromLibpf(b.FrameMapping.Value().File.Value().FileID)
	if aFid != bFid {
		if aFid < bFid {
			return -1
		}
		return 1
	}
	if a.Vaddr < b.Vaddr {
		return -1
	}
	if a.Vaddr > b.Vaddr {
		return 1
	}
	return 0
}

// processPIDExit informs the ProcessManager that a process exited and no longer will be scheduled.
// exitKTime is stored for later cleanup, once traces up to this time were processed. There can be
// a race condition if we can not clean up the references for this process fast enough and this
// particular pid is reused again by the system.
func (pm *ProcessManager) processPIDExit(pid libpf.PID) {
	exitKTime := times.GetKTime()
	log.Debugf("- PID: %v", pid)

	defer pm.ebpf.RemoveReportedPID(pid)
	if pm.execEventsEnabled.Load() {
		pm.ebpf.TakeExecTime(pid)
	}
	pm.mu.Lock()
	defer pm.mu.Unlock()

	info, pidExists := pm.pidToProcessInfo[pid]
	if !pidExists {
		log.Debugf("Skip process exit handling for unknown PID %d", pid)
		return
	}

	// processPIDExit may be called multiple times in short succession
	// for the same PID, don't update exitKTime if we've previously recorded it.
	if _, pidExitProcessed := pm.exitEvents[pid]; !pidExitProcessed {
		pm.exitEvents[pid] = exitKTime
	} else {
		log.Debugf("Skip duplicate process exit handling for PID %d", pid)
		return
	}

	pm.removeProcessImage(pid, info)
}

// removeProcessImage removes a process image's BPF mappings and attachments.
// Caller must hold pm.mu for writing.
func (pm *ProcessManager) removeProcessImage(pid libpf.PID, info *processInfo) {
	// Delete all entries we have for this particular PID from pid_page_to_mapping_info.
	deleted, err := pm.ebpf.DeletePidPageMappingInfo(pid, []lpm.Prefix{dummyPrefix})
	if err != nil {
		log.Errorf("failed to delete dummy prefix for PID %d: %v", pid, err)
	}

	for idx := range info.mappings {
		deleted += pm.processRemovedMapping(pid, &info.mappings[idx])
	}
	pm.pidPageToMappingInfoSize -= min(pm.pidPageToMappingInfoSize, deleted)
	pm.processRemovedInterpreters(pid, nil)

	for a := range pm.attachedProbes[pid] {
		a.Detach(pid)
	}
	delete(pm.attachedProbes, pid)
}

// isInterpreterMapping reports whether a mapping should be passed to interpreter
// SynchronizeMappings when an attached interpreter has requested mapping updates.
func isInterpreterMapping(m *process.RawMapping) bool {
	return (m.IsAnonymous() && (m.IsExecutable() || m.IsPrctlNamed())) ||
		strings.HasSuffix(m.Path, ".dll")
}

type interpreterMappingCollector struct {
	collected []process.RawMapping
	pending   []process.RawMapping
}

func newInterpreterMappingCollector(capacity int) interpreterMappingCollector {
	return interpreterMappingCollector{
		collected: make([]process.RawMapping, 0, capacity),
		pending:   make([]process.RawMapping, 0, capacity),
	}
}

func (c *interpreterMappingCollector) add(m process.RawMapping, collect bool) {
	if !isInterpreterMapping(&m) {
		return
	}
	m.Path = libpf.Intern(m.Path).String()
	if collect {
		c.collected = append(c.collected, m)
		return
	}
	c.pending = append(c.pending, m)
}

func (c *interpreterMappingCollector) enable() {
	if len(c.pending) == 0 {
		return
	}
	c.collected = append(c.collected, c.pending...)
	c.pending = c.pending[:0]
}

func (c *interpreterMappingCollector) mappings() []process.RawMapping {
	return c.collected
}

// SynchronizeProcess triggers ProcessManager to update its internal information
// about a process. It synchronizes executable mappings for the given PID by
// parsing /proc/PID/maps and building the internal mapping state directly in
// a single pass. This method will be called when a PID is first encountered or
// when the eBPF code encounters an address in an executable mapping that HA has
// no information on. Therefore, executable mapping synchronization takes place
// lazily on-demand, and map/unmap operations are not precisely tracked (reduce
// processing load). This means that at any point, we may have cached stale (or
// miss) executable mappings. The expectation is that stale mappings will
// disappear and new mappings cached at the next synchronization triggered by
// process exit or unknown address encountered.
//
// TODO: Periodic synchronization of mappings for every tracked PID.
func (pm *ProcessManager) SynchronizeProcess(pr process.Process) {
	pid := pr.PID()
	log.Debugf("= PID: %v", pid)

	// An exec between reading the executable and the mappings makes the read
	// inconsistent, so it is discarded and the synchronization starts over.
	for range maxExecRestarts {
		if pm.synchronizeProcess(pr) {
			return
		}
		log.Debugf("PID %v executable changed during synchronization, restarting", pid)
	}
	// Keep reporting enabled so a later notification synchronizes again.
	pm.ebpf.RemoveReportedPID(pid)
}

// maxExecRestarts bounds how often SynchronizeProcess starts over because the
// process executed another binary while its mappings were read.
const maxExecRestarts = 3

// isExec reports whether exe differs from the executable recorded for info.
// Exec of the same path is invisible without an exec event.
func isExec(info *processInfo, exe libpf.String) bool {
	return info != nil && info.executable != libpf.NullString &&
		exe != libpf.NullString && info.executable != exe
}

// exeChanged re-reads the executable and reports whether it changed from exe.
func exeChanged(pr process.Process, exe libpf.String) bool {
	exeNow, _ := pr.GetExe()
	return isExec(&processInfo{executable: exe}, exeNow)
}

// replaceProcessImage handles an exec as exit plus PID reuse: it detaches the old
// image and registers a processInfo for the new one in a single critical section,
// so traces never observe the PID without process metadata.
// The old image stays linked in prev until processedUntil passes execTime.
func (pm *ProcessManager) replaceProcessImage(pid libpf.PID, old *processInfo,
	meta process.Meta, execTime times.KTime) {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	if pm.pidToProcessInfo[pid] != old {
		// Another synchronization already replaced or removed the image.
		return
	}
	pm.removeProcessImage(pid, old)
	delete(pm.pidToProcessInfo, pid)
	info := pm.installProcessInfo(pid, meta)
	if info == nil {
		return
	}
	if execTime < old.execTime {
		execTime = old.execTime
	}
	info.execTime = execTime
	info.prev = old
	if pm.pidsWithPrev == nil {
		pm.pidsWithPrev = make(map[libpf.PID]libpf.Void)
	}
	pm.pidsWithPrev[pid] = libpf.Void{}
}

// synchronizeProcess performs one synchronization pass. It returns false when
// the executable changed while the mappings were read; the caller starts over.
func (pm *ProcessManager) synchronizeProcess(pr process.Process) bool {
	pid := pr.PID()
	execEvents := pm.execEventsEnabled.Load()
	var execTime times.KTime
	var execOccurred bool
	if execEvents {
		execTime, execOccurred = pm.ebpf.TakeExecTime(pid)
	}
	exe, _ := pr.GetExe()

	// Abort early if the process is waiting for exit cleanup
	pm.mu.RLock()
	_, exiting := pm.exitEvents[pid]
	old := pm.pidToProcessInfo[pid]
	pm.mu.RUnlock()
	if exiting {
		log.Debugf("PID %v waiting for cleanup, aborting SynchronizeProcess", pid)
		pm.ebpf.RemoveReportedPID(pid)
		return true
	}

	// An exec event (or a changed path when exec events are unavailable) signals exec.
	// Detach the old image before processing mappings that can write to the same
	// per-PID BPF entries. The new metadata is gathered outside the lock.
	if old != nil {
		if !execEvents && isExec(old, exe) {
			execTime = times.GetKTime()
			execOccurred = true
		}
		if execOccurred {
			pm.replaceProcessImage(pid, old, pr.GetProcessMeta(pm.metaEnrichers), execTime)
		}
	}

	info := pm.getOrCreateProcessInfo(pid, pr)
	if info == nil {
		return true
	}

	pm.mu.Lock()
	updateProcessMeta := exe != libpf.NullString && exe != info.meta.Executable
	if exe != libpf.NullString {
		info.executable = exe
	}

	// Get existing info
	internalEnvVars := info.meta.InternalEnvVariables
	oldMappings := info.mappings
	newProcess := len(info.mappings) == 0
	oldProcessContext := info.processContext
	if updateProcessMeta {
		oldProcessContext = processcontext.Info{}
	}
	interpreters := info.attachedInterpreters()
	numInterpreters := len(interpreters)
	collectAnonymousMappings := usesAnonymousMappings(interpreters)
	previousAnonymousMappingsWanted := collectAnonymousMappings
	pm.mu.Unlock()

	// Create a lookup map for the old mappings
	mpRemove := make(map[uint64]*Mapping, len(oldMappings))
	for idx := range oldMappings {
		m := &oldMappings[idx]
		mpRemove[uint64(m.Vaddr)] = m
	}

	// interpreterMappings collects the subset of mappings relevant to interpreters:
	// executable or prctl-named anonymous mappings (JIT) and DLL file-backed
	// mappings (.NET PE). Pending mappings are retained from the first
	// /proc/PID/maps pass and flushed if an interpreter attaches later during the
	// same synchronization.
	interpreterMappings := newInterpreterMappingCollector(8)
	interpretersValid := make(libpf.Set[util.OnDiskFileIdentifier], numInterpreters)
	capHint := max(32, min(len(oldMappings), 256))
	mappings := make([]Mapping, 0, capHint)
	mpAdd := make([]*Mapping, 0, capHint)

	pm.mappingStats.numProcAttempts.Add(1)
	start := time.Now()

	// Reading the payload is deferred until after GetProcessMeta so env vars
	// are available for the merge. 0 means absent.
	var contextMappingAddr uint64

	// exeRechecked and execRaced track the exec check before the first new mapping.
	exeRechecked, execRaced := false, false

	// This callback processes each memory mapping, keeping only executable
	// file-backed mappings and executable/prctl-named anonymous or DLL mappings
	// needed by interpreters. Prctl-named mappings remain relevant when
	// non-executable because a JIT reservation may be split across r-x/rw/--- VMAs.
	// All other mappings are skipped.
	numParseErrors, err := pr.IterateMappings(func(m process.RawMapping) bool {
		if processcontext.IsContextMapping(m.IsExecutable(), m.Path) {
			contextMappingAddr = m.Vaddr
			// The eBPF hook on prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME) will trigger a
			// PID resynchronization when the process names its context mapping "OTEL_CTX".
		}

		interpreterMapping := isInterpreterMapping(&m)
		interpreterMappings.add(m, collectAnonymousMappings)

		// Executable mappings and VDSO, converted directly to libpf.FrameMapping
		mappingNeeded := m.IsExecutable() && !m.IsAnonymous()
		// Needed by interpreter SynchronizeMappings after an attached interpreter
		// has announced interest in interpreter-specific mappings.
		interpreterNeeded := collectAnonymousMappings && interpreterMapping
		if !mappingNeeded && !interpreterNeeded {
			return true
		}

		if mappingNeeded {
			var fm libpf.FrameMapping
			identity := mappingIdentity(&m)
			if oldm, ok := mpRemove[m.Vaddr]; ok {
				if oldm.identity == identity {
					delete(mpRemove, m.Vaddr)
					fm = oldm.FrameMapping
				}
			}
			newMapping := false
			if !fm.Valid() && !exeRechecked {
				// Check for an exec once, before this pass attaches anything:
				// two instances writing one proc data entry cannot both delete it.
				exeRechecked = true
				if exeChanged(pr, exe) {
					execRaced = true
					return false
				}
			}
			if !fm.Valid() {
				// Only intern m.Path when the mapping is new and will be retained;
				// unchanged mappings reuse oldm.FrameMapping without storing m.Path,
				// avoiding global unique-table lookups on resyncs.
				m.Path = libpf.Intern(m.Path).String()
				newMapping = true
				// Error is expected for non-ELF files (e.g. PE DLL);
				// fm will be invalid and the mapping skipped below but will enter the interpreter mappings block.
				previouslyCollectingInterpreterMappings := collectAnonymousMappings
				fm, collectAnonymousMappings, _ = pm.newFrameMapping(
					pr, &m, collectAnonymousMappings)
				if !previouslyCollectingInterpreterMappings && collectAnonymousMappings {
					interpreterMappings.enable()
				}
			}
			if fm.Valid() {
				key := m.GetOnDiskFileIdentifier()
				interpretersValid[key] = libpf.Void{}

				mappings = append(mappings, Mapping{
					FrameMapping: fm,
					Vaddr:        libpf.Address(m.Vaddr),
					identity:     identity,
				})
				if newMapping {
					mpAdd = append(mpAdd, &mappings[len(mappings)-1])
				}
			}
		}

		return true
	})

	elapsed := time.Since(start)
	pm.mappingStats.numProcParseErrors.Add(numParseErrors)

	// An exec after GetExe returned the old path means the mappings, and the
	// interpreters attached for them, may belong to the new image while info
	// still describes the old one. Detaching the old image's instances below
	// could then delete proc data the new image wrote. Discard this read,
	// detach everything attached so far and start over.
	if execRaced || (err == nil && exeChanged(pr, exe)) {
		for _, m := range mpAdd {
			pm.eim.DecRef(host.FileIDFromLibpf(m.FrameMapping.Value().File.Value().FileID))
		}
		var restartExecTime times.KTime
		if execEvents {
			var ok bool
			if restartExecTime, ok = pm.ebpf.TakeExecTime(pid); !ok {
				restartExecTime = times.GetKTime()
			}
		} else {
			restartExecTime = times.GetKTime()
		}
		pm.replaceProcessImage(pid, info, pr.GetProcessMeta(pm.metaEnrichers), restartExecTime)
		return false
	}

	if errors.Is(err, process.ErrCallbackStopped) {
		// Defensive: the callback stops early only for an exec, handled
		// above, but the IterateMappings contract allows it. Treat as
		// non-fatal and continue with whatever mappings were collected so far.
		err = nil
	}

	// The error paths below keep the interpreters attached in the callback.
	if collectAnonymousMappings != previousAnonymousMappingsWanted {
		if err := pm.updatePIDAnonymousMappingInterest(pid, collectAnonymousMappings); err != nil {
			log.Debugf("Failed to update anonymous mapping interest for PID %d: %v", pid, err)
		} else {
			previousAnonymousMappingsWanted = collectAnonymousMappings
		}
	}

	if err != nil {
		// newFrameMapping took a reference on the executable of each new mapping.
		// The branches below discard this read, so nothing else would drop them.
		for _, m := range mpAdd {
			pm.eim.DecRef(host.FileIDFromLibpf(m.FrameMapping.Value().File.Value().FileID))
		}
		switch {
		case os.IsPermission(err):
			// Ignore the synchronization completely in case of permission
			// error. This implies the process is still alive, but we cannot
			// inspect it. Exiting here keeps the PID in the eBPF maps so
			// we avoid a notification flood to resynchronize.
			pm.mappingStats.errProcPerm.Add(1)
			return true
		case errors.Is(err, process.ErrNoMappings):
			// When no mappings can be extracted but the process is still alive,
			// do not trigger a process exit to avoid unloading process metadata.
			// As it's likely that a future iteration can extract mappings from a
			// different thread in the process, notify eBPF to enable further notifications.
			pm.ebpf.RemoveReportedPID(pid)
			return true
		case os.IsNotExist(err):
			// Since listing /proc and opening files in there later is inherently racy,
			// we expect to lose the race sometimes and thus expect to hit os.IsNotExist.
			pm.mappingStats.errProcNotExist.Add(1)
			log.Debugf("removing pid due to mappings read error: %v", err)
			pm.processPIDExit(pid)
			return true
		default:
			if e, ok := err.(*os.PathError); ok && e.Err == syscall.ESRCH {
				// If the process exits while reading its /proc/$PID/maps, the kernel will
				// return ESRCH. Handle it as if the process did not exist.
				pm.mappingStats.errProcESRCH.Add(1)
			}
			log.Debugf("removing pid due to mappings read error: %v", err)
			pm.processPIDExit(pid)
			return true
		}
	}

	util.AtomicUpdateMaxUint32(&pm.mappingStats.maxProcParseUsec, uint32(elapsed.Microseconds()))
	pm.mappingStats.totalProcParseUsec.Add(uint32(elapsed.Microseconds()))

	// Detach removed interpreters and remove old mappings
	numChanges := uint64(0)
	for _, m := range mpRemove {
		numChanges += pm.processRemovedMapping(pid, m)
	}
	pm.mu.Lock()
	pm.pidPageToMappingInfoSize -= min(pm.pidPageToMappingInfoSize, numChanges)
	collectAnonymousMappings = pm.processRemovedInterpreters(pid, interpretersValid)
	if collectAnonymousMappings != previousAnonymousMappingsWanted {
		if err := pm.updatePIDAnonymousMappingInterest(pid, collectAnonymousMappings); err != nil {
			log.Debugf("Failed to update anonymous mapping interest for PID %d: %v", pid, err)
		}
	}
	pm.mu.Unlock()

	// Add new mappings
	numChanges = 0
	for _, m := range mpAdd {
		numChanges += pm.processNewMapping(pid, m)
	}

	pm.mu.Lock()
	pm.pidPageToMappingInfoSize += numChanges
	pm.mu.Unlock()

	// Update metadata of the process.
	var meta process.Meta
	if updateProcessMeta {
		meta = pr.GetProcessMeta(pm.metaEnrichers)
		internalEnvVars = meta.InternalEnvVariables
	}

	newProcessContextInfo := processcontext.Resolve(
		contextMappingAddr, pid, pr.GetRemoteMemory(), oldProcessContext, internalEnvVars)

	// Sort and publish the new mappings and meta.
	slices.SortFunc(mappings, compareMapping)

	info = pm.getOrCreateProcessInfo(pid, pr)
	pm.mu.Lock()
	if info != nil {
		info.mappings = mappings
		if updateProcessMeta {
			info.meta = meta
		}
		info.processContext = newProcessContextInfo
	}
	interpreters = info.attachedInterpreters()
	pm.mu.Unlock()

	// Synchronize all interpreters with updated mappings
	for _, ai := range interpreters {
		err := ai.instance.SynchronizeMappings(pm.ebpf, pm.exeReporter, pr, interpreterMappings.mappings())
		if err != nil {
			if alive, _ := isPIDLive(pid); alive {
				log.Debugf("Failed to handle new anonymous mapping for PID %d: %v", pid, err)
			} else {
				log.Debugf("Failed to handle new anonymous mapping for PID %d: process exited",
					pid)
			}
		}
	}

	if len(mpAdd) > 0 || len(mpRemove) > 0 || len(interpreters) > 0 {
		log.Debugf("Added %v mappings, removed %v mappings for PID %v with %d interpreters",
			len(mpAdd), len(mpRemove), pid, len(interpreters))
	}

	if newProcess {
		log.Debugf("+ PID: %v", pid)
		// TODO: Fine-grained reported_pids handling (evaluate per-PID mapping
		// synchronization based on per-PID state such as time since last
		// synchronization). Currently we only remove a PID from reported_pids
		// if it's a new process and on process exit. This limits
		// the frequency of PID mapping synchronizations to PID lifetime in
		// reported_pids (which is dictated by REPORTED_PIDS_TIMEOUT in eBPF).

		// We're immediately removing a new PID from reported_pids, to cover
		// corner cases where processes load on startup in quick-succession
		// additional code (e.g. plugins, Asterisk).
		// Also see: Unified PID Events design doc
		pm.ebpf.RemoveReportedPID(pid)
	}
	return true
}

// CleanupPIDs executes a periodic synchronization of pidToProcessInfo table with system processes.
// NOTE: Exported only for tracer.
func (pm *ProcessManager) CleanupPIDs() {
	deadPids := make([]libpf.PID, 0, 16)

	pm.mu.RLock()
	for pid := range pm.pidToProcessInfo {
		if live, _ := isPIDLive(pid); !live {
			deadPids = append(deadPids, pid)
		}
	}
	pm.mu.RUnlock()

	for _, pid := range deadPids {
		pm.processPIDExit(pid)
	}

	if len(deadPids) > 0 {
		log.Debugf("Cleaned up %d dead PIDs", len(deadPids))
	}
}

// processInfoForTrace returns the processInfo active for pid at ktime by walking
// prev while ktime < info.execTime. Caller must hold pm.mu.
func (pm *ProcessManager) processInfoForTrace(pid libpf.PID, ktime times.KTime) *processInfo {
	info := pm.pidToProcessInfo[pid]
	for info != nil && ktime < info.execTime {
		info = info.prev
	}
	return info
}

// metaForPID returns the process metadata, process-context resource attributes,
// and image generation for pid at ktime, read under one lock.
func (pm *ProcessManager) metaForPID(pid libpf.PID, ktime times.KTime) (process.Meta, attribute.Set, uint64) {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	if procInfo := pm.processInfoForTrace(pid, ktime); procInfo != nil {
		return procInfo.meta, procInfo.processContext.ResourceAttrs, procInfo.generation
	}
	return process.Meta{}, attribute.Set{}, 0
}

// ThreadLabelDecoderForPID returns a decoder for pid's per-thread labels at ktime,
// or nil when pid is untracked or publishes no schema. Safe to use after the lock
// drops, see processcontext.Info.
func (pm *ProcessManager) ThreadLabelDecoderForPID(pid libpf.PID, ktime times.KTime) libpf.ThreadLabelDecoder {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	if procInfo := pm.processInfoForTrace(pid, ktime); procInfo != nil {
		return procInfo.processContext.ThreadLabelDecoder()
	}
	return nil
}

// findMappingForTrace locates the mapping for a given host trace.
func (pm *ProcessManager) findMappingForTrace(pid libpf.PID, ktime times.KTime, fid host.FileID,
	addr libpf.Address) libpf.FrameMapping {
	var maps []Mapping

	pm.mu.RLock()
	if procInfo := pm.processInfoForTrace(pid, ktime); procInfo != nil {
		maps = procInfo.mappings
	}
	pm.mu.RUnlock()
	if maps == nil {
		return libpf.FrameMapping{}
	}

	// Binary search for the potentially matching 'maps' entry. The search
	// lambda makes 'sort.Search' return the first entry that is larger
	// than the fid/addr pair. Thus -1 is needed to get index for the first
	// entry which is equal or less than fid/addr pair.
	i := sort.Search(len(maps), func(i int) bool {
		entry := &maps[i]
		fm := entry.FrameMapping.Value()
		f := fm.File.Value()
		entryFid := host.FileIDFromLibpf(f.FileID)
		if entryFid != fid {
			return entryFid >= fid
		}
		return fm.Start >= addr
	}) - 1

	if i >= 0 {
		entry := &maps[i]
		fm := entry.FrameMapping.Value()
		f := fm.File.Value()
		entryFid := host.FileIDFromLibpf(f.FileID)
		// Validate that the candidate 'maps' entry is a true match.
		if entryFid == fid && fm.Start <= addr && addr < fm.End {
			return entry.FrameMapping
		}
	}
	return libpf.FrameMapping{}
}

// BatchSubmitted records that the reader consumed the records submitted so
// far; ckptTime is the clock snapshot taken before reading them. A boundary
// op advances the exit cleanup watermark to ckptTime once the worker
// processed the records queued before it. Callers pass monotonic clock
// snapshots.
func (pm *ProcessManager) BatchSubmitted(ckptTime times.KTime) {
	pm.submit(traceOp{boundaryKTime: ckptTime})
}

// processedUntil advances the exit cleanup watermark and deletes the state
// of process exits up to it. Concurrent calls with the same or older
// watermarks are idempotent.
func (pm *ProcessManager) processedUntil(watermark times.KTime) {
	var err error
	defer func() {
		if err != nil {
			log.Error(err)
		}
	}()
	pm.mu.Lock()
	defer pm.mu.Unlock()

	if watermark <= times.KTime(pm.exitWatermark.Load()) {
		return
	}

	nowKTime := times.GetKTime()
	log.Debugf("exit cleanup watermark %v, latency %v ms",
		watermark, (nowKTime-watermark)/1e6)

	for pid, pidExitKTime := range pm.exitEvents {
		if pidExitKTime > watermark {
			continue
		}

		log.Debugf("PID %v deleted", pid)
		for _, ai := range pm.pidToProcessInfo[pid].attachedInterpreters() {
			if err2 := ai.instance.Detach(pm.ebpf, pid); err2 != nil {
				err = errors.Join(err,
					fmt.Errorf("failed to handle interpreted process exit for PID %d: %v",
						pid, err2))
			}
		}
		delete(pm.pidToProcessInfo, pid)
		delete(pm.exitEvents, pid)
		delete(pm.pidsWithPrev, pid)
		log.Debugf("PID %v exit latency %v ms", pid, (nowKTime-pidExitKTime)/1e6)
	}

	for pid := range pm.pidsWithPrev {
		info := pm.pidToProcessInfo[pid]
		if info == nil {
			delete(pm.pidsWithPrev, pid)
			continue
		}
		cur := info
		for cur.prev != nil && cur.execTime > watermark {
			cur = cur.prev
		}
		if cur.prev != nil && cur.execTime <= watermark {
			cur.prev = nil
		}
		if info.prev == nil {
			delete(pm.pidsWithPrev, pid)
		}
	}

	// Publish the watermark only after the cleanup completed: observers of
	// the watermark know the exits up to it were processed.
	pm.exitWatermark.Store(int64(watermark))
}
