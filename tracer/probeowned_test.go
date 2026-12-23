// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package tracer

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/support"
)

// The tracer leaves the maps tagged with PROBE_OWNED to the probes.
func TestProbeOwnedMaps(t *testing.T) {
	coll, err := support.LoadCollectionSpec()
	require.NoError(t, err)

	var owned []string
	for name, m := range coll.Maps {
		if slices.Contains(m.Tags, support.ProbeOwnedTag) {
			owned = append(owned, name)
		}
	}
	require.Subset(t, owned, []string{"sched_times", "usdt_specs", "ext_probe_value"})
}
