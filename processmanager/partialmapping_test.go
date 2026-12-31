// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package processmanager

import (
	"debug/elf"
	"fmt"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/interpreter/interpreterconfig"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/lpm"
	"go.opentelemetry.io/ebpf-profiler/process"
	"go.opentelemetry.io/ebpf-profiler/times"
)

type mappingValue struct {
	fileID uint64
	bias   uint64
}

// mappingTrie simulates a failed update and checks every insert and delete for one PID.
type mappingTrie struct {
	testEbpfHandler
	t        *testing.T
	live     map[lpm.Prefix]mappingValue
	fail     lpm.Prefix
	failAll  bool
	failErr  error
	attempts int
}

func (h *mappingTrie) UpdatePidPageMappingInfo(_ libpf.PID, key lpm.Prefix, fileID, bias uint64) error {
	h.attempts++
	if h.failAll || key == h.fail {
		return h.failErr
	}
	require.NotContains(h.t, h.live, key, "duplicate update")
	h.live[key] = mappingValue{fileID, bias}
	return nil
}

func (h *mappingTrie) DeletePidPageMappingInfo(_ libpf.PID, keys []lpm.Prefix) (uint64, error) {
	require.NotEmpty(h.t, keys)
	for _, key := range keys {
		require.Contains(h.t, h.live, key, "deleting an uninstalled prefix")
		delete(h.live, key)
	}
	return uint64(len(keys)), nil
}

func TestPartialMapping(t *testing.T) {
	path, err := os.Executable()
	require.NoError(t, err)
	const start, size = 0x1001000, 0x7000

	// With external linking, the executable segment may start past offset zero.
	binary, err := elf.Open(path)
	require.NoError(t, err)
	defer binary.Close()
	var text *elf.Prog
	for _, prog := range binary.Progs {
		if prog.Type == elf.PT_LOAD && prog.Flags&elf.PF_X != 0 && prog.Filesz >= size+0x1000 {
			text = prog
			break
		}
	}
	require.NotNil(t, text)

	keys, err := lpm.CalculatePrefixList(start, start+size)
	require.NoError(t, err)
	require.Len(t, keys, 3)

	// Stop at keys[fail] on the first scan. Exit must clean up exactly the keys
	// installed by the end of each test, even when no mapping prefix succeeded.
	setup := func(t *testing.T, fail int) (*ProcessManager, *exitingProcess, *mappingTrie) {
		t.Helper()
		trie := &mappingTrie{
			t:       t,
			live:    make(map[lpm.Prefix]mappingValue),
			fail:    keys[fail],
			failErr: fmt.Errorf("update: %w", syscall.ENOMEM),
		}
		pm, err := New(Config{
			InterpretersConfig:    interpreterconfig.NoInterpreters(),
			MonitorInterval:       time.Hour,
			ExecutableUnloadDelay: time.Hour,
			EbpfHandler:           trie,
			StackDeltaProvider:    oneBlockDeltaProvider{},
			IncludeEnvVars:        libpf.Set[string]{},
		})
		require.NoError(t, err)
		t.Cleanup(pm.Close)
		pr := &exitingProcess{
			testProcess: testProcess{
				pid: 123,
				mappings: []process.RawMapping{{
					Vaddr: start, Length: size, FileOffset: text.Off, Flags: elf.PF_R | elf.PF_X,
					Device: 1, Inode: 2, Path: path,
				}},
			},
			elfPath: path,
		}
		pm.SynchronizeProcess(pr)
		require.Equal(t, 1+fail+1, trie.attempts) // PID marker, successful prefixes, failure
		require.Equal(t, uint64(1+fail), pm.pidPageToMappingInfoSize)
		require.Equal(t, 1, trie.loadedStackDeltas)
		t.Cleanup(func() {
			pm.processPIDExit(pr.pid)
			require.Empty(t, trie.live)
			require.Zero(t, pm.pidPageToMappingInfoSize)
			pm.processedUntil(times.GetKTime())
			require.NoError(t, pm.eim.CleanupUnused(0))
			require.Zero(t, trie.loadedStackDeltas)
		})
		return pm, pr, trie
	}

	for index, name := range []string{"first", "middle", "last"} {
		t.Run("exit after failure on "+name+" prefix", func(t *testing.T) {
			setup(t, index)
		})
	}

	t.Run("resume after two partial inserts", func(t *testing.T) {
		pm, pr, trie := setup(t, 1)
		original := trie.live[keys[0]]
		require.NotZero(t, original.fileID)
		trie.fail = keys[2]
		pm.SynchronizeProcess(pr)
		require.Equal(t, uint64(3), pm.pidPageToMappingInfoSize)
		trie.fail = lpm.Prefix{}
		pm.SynchronizeProcess(pr)
		require.Equal(t, uint64(4), pm.pidPageToMappingInfoSize)
		for _, key := range keys {
			require.Equal(t, original, trie.live[key])
		}
		before := trie.attempts
		pm.SynchronizeProcess(pr)
		require.Equal(t, before, trie.attempts)
	})

	t.Run("retry after a timeout with no keys installed", func(t *testing.T) {
		pm, pr, trie := setup(t, 0)
		trie.failErr = fmt.Errorf("update: %w", syscall.ETIMEDOUT)
		before := trie.attempts
		pm.SynchronizeProcess(pr)
		require.Equal(t, before+1, trie.attempts)

		trie.fail = lpm.Prefix{}
		pm.SynchronizeProcess(pr)
		require.Equal(t, uint64(4), pm.pidPageToMappingInfoSize)
	})

	t.Run("one bad mapping does not block another repair", func(t *testing.T) {
		pm, pr, trie := setup(t, 0)
		extra := pr.mappings[0]
		extra.Vaddr += 0x10000
		pr.mappings = append(pr.mappings, extra)
		trie.failAll = true
		pm.SynchronizeProcess(pr)

		// Only the first mapping still fails. Try both in the same scan.
		trie.failAll = false
		trie.failErr = syscall.EINVAL
		before := trie.attempts
		pm.SynchronizeProcess(pr)
		require.Equal(t, before+4, trie.attempts)
		require.NotContains(t, trie.live, keys[0])
		require.Equal(t, uint64(4), pm.pidPageToMappingInfoSize)
	})

	t.Run("defer remaining repairs under resource pressure", func(t *testing.T) {
		pm, pr, trie := setup(t, 1)
		// Fail both an initial insert and a repair, then keep failing with two gaps.
		extra := pr.mappings[0]
		extra.Vaddr += 0x10000
		pr.mappings = append(pr.mappings, extra)
		trie.failAll = true
		before := trie.attempts
		pm.SynchronizeProcess(pr)
		require.Equal(t, before+2, trie.attempts)
		for _, errno := range []syscall.Errno{syscall.ENOMEM, syscall.ENOSPC} {
			trie.failErr = fmt.Errorf("update: %w", errno)
			before = trie.attempts
			pm.SynchronizeProcess(pr)
			require.Equal(t, before+1, trie.attempts)
		}
		require.Equal(t, uint64(2), pm.pidPageToMappingInfoSize)

		trie.failAll = false
		trie.fail = lpm.Prefix{}
		pm.SynchronizeProcess(pr)
		require.Equal(t, uint64(7), pm.pidPageToMappingInfoSize)
	})

	t.Run("discard interrupted scan with both new and incomplete mappings", func(t *testing.T) {
		pm, pr, trie := setup(t, 0)
		extra := pr.mappings[0]
		extra.Vaddr += size
		pr.mappings = append(pr.mappings, extra)
		pr.iterErr = process.ErrNoMappings
		before := trie.attempts
		pm.SynchronizeProcess(pr)
		require.Equal(t, before, trie.attempts)
		require.NoError(t, pm.eim.CleanupUnused(0))
		require.Equal(t, 1, trie.loadedStackDeltas)

		pr.iterErr = nil
		pr.mappings = pr.mappings[:1]
		trie.fail = lpm.Prefix{}
		pm.SynchronizeProcess(pr)
		require.Equal(t, uint64(4), pm.pidPageToMappingInfoSize)
	})

	t.Run("unmap before repair", func(t *testing.T) {
		pm, pr, trie := setup(t, 2)
		pr.mappings = nil
		before := trie.attempts
		pm.SynchronizeProcess(pr)
		require.Equal(t, before, trie.attempts)
		require.Equal(t, uint64(1), pm.pidPageToMappingInfoSize) // PID marker only
		require.NoError(t, pm.eim.CleanupUnused(0))
		require.Zero(t, trie.loadedStackDeltas)
	})

	t.Run("replace mapping at same address", func(t *testing.T) {
		pm, pr, trie := setup(t, 1)
		require.Contains(t, trie.live, keys[0])
		oldBias := trie.live[keys[0]].bias
		pr.mappings[0].FileOffset += 0x1000
		trie.fail = lpm.Prefix{}
		pm.SynchronizeProcess(pr)
		require.Equal(t, uint64(4), pm.pidPageToMappingInfoSize)
		for _, key := range keys {
			require.Contains(t, trie.live, key)
			require.Equal(t, oldBias-0x1000, trie.live[key].bias)
		}
	})
}
