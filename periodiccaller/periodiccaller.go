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
	startLoop(ctx, interval, nil, alwaysContinue(callback), nil)
}

// StartTracked starts a timer that calls <callback> every <interval> until the <ctx> is
// canceled, tracking the goroutine on <wg> for deterministic teardown. wg.Done runs after
// any in-flight callback returned.
func StartTracked(ctx context.Context, wg *sync.WaitGroup, interval time.Duration,
	callback func()) {
	wg.Add(1)
	startLoop(ctx, interval, nil, alwaysContinue(callback), wg.Done)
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
	wg.Add(1)
	startLoop(ctx, interval, trigger, callback, wg.Done)
}

// startLoop spawns the timer goroutine shared by all Start variants. A nil trigger never
// fires. The optional onExit cleanup runs after any in-flight callback returned.
func startLoop(ctx context.Context, interval time.Duration,
	trigger chan bool, callback CallbackFunc, onExit func()) {
	ticker := time.NewTicker(interval)
	go func() {
		defer ticker.Stop()
		if onExit != nil {
			defer onExit()
		}

		for {
			select {
			case <-ticker.C:
				if ret := callback(false); !ret {
					return
				}
			case <-trigger:
				if ret := callback(true); !ret {
					return
				}
			case <-ctx.Done():
				return
			}
		}
	}()
}
