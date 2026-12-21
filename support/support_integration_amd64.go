//go:build amd64 && integration_ebpf

// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package support // import "go.opentelemetry.io/ebpf-profiler/support"

import (
	"embed"
)

// The blob is built by `make ebpf-integration-test` and not committed. The
// pattern also matches a committed placeholder file so that it resolves without it.
//
//go:embed ebpf/tracer_integration.*.amd64
var integrationBlobs embed.FS

// Tracer blob with the integration test programs; empty if it is not built.
var tracerData, _ = integrationBlobs.ReadFile("ebpf/tracer_integration.ebpf.amd64")
