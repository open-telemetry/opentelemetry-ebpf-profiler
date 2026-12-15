// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package periodiccaller allows periodic calls of functions.
package periodiccaller // import "go.opentelemetry.io/ebpf-profiler/periodiccaller"

import (
	"context"
	"sync"
	"time"
)

// Start starts a timer that calls <callback> every <interval> until the <ctx> is canceled.
func Start(ctx context.Context, interval time.Duration, callback func()) {
	go loop(ctx, interval, nil, alwaysContinue(callback))
}

// StartTracked starts a timer that calls <callback> every <interval> until the <ctx> is
// canceled, tracking the goroutine on <wg> for deterministic teardown. wg.Done runs after
// any in-flight callback returned.
func StartTracked(ctx context.Context, wg *sync.WaitGroup, interval time.Duration,
	callback func()) {
	wg.Go(func() { loop(ctx, interval, nil, alwaysContinue(callback)) })
}

func alwaysContinue(callback func()) CallbackFunc {
	return func(bool) bool {
		callback()
		return true
	}
}

// CallbackFunc is a function that can be triggered periodically or manually.
// The manualTrigger parameter indicates whether the callback was triggered manually (true)
// or by the periodic timer (false). The return value signals whether the periodic caller
// should continue (true) or stop (false).
type CallbackFunc func(manualTrigger bool) bool

// StartWithManualTriggerTracked starts a timer goroutine, tracked on <wg>, that calls
// <callback> every <interval> or on <trigger> until <ctx> is canceled or <callback>
// returns false. wg.Done runs after any in-flight callback returned.
func StartWithManualTriggerTracked(ctx context.Context, wg *sync.WaitGroup,
	interval time.Duration, trigger chan bool, callback CallbackFunc) {
	wg.Go(func() { loop(ctx, interval, trigger, callback) })
}

// loop calls <callback> every <interval> or on <trigger> until <ctx> is canceled or
// <callback> returns false. A nil trigger never fires.
func loop(ctx context.Context, interval time.Duration, trigger chan bool,
	callback CallbackFunc) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			if !callback(false) {
				return
			}
		case <-trigger:
			if !callback(true) {
				return
			}
		case <-ctx.Done():
			return
		}
	}
}
