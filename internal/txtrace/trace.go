// SPDX-License-Identifier: BSD-3-Clause
//go:build transactiontrace

// Package txtrace marks UPF's work in a diagnostic Go execution trace.
package txtrace

import (
	"context"
	"fmt"
	"runtime/trace"
)

func Mark(ctx context.Context, event, id string) { trace.Log(ctx, event, id) }

// MarkSequence logs a request keyed by its PFCP sequence number and message
// type, so the diagnostic timeline can pair an arrival with its session worker.
func MarkSequence(ctx context.Context, event string, sequence, kind uint32) {
	trace.Log(ctx, event, fmt.Sprintf("%08x", sequence<<8|kind))
}
