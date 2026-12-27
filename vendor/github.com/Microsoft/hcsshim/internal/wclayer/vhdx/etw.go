//go:build windows

package vhdx

import (
	"sync"
	"time"

	"github.com/Microsoft/go-winio/pkg/etw"
)

const (
	// ETWProviderName is the Windows TraceLogging provider name for VHDX layer
	// operations. WPR/xperf/PerfView sessions can subscribe by name ("*AppMana.VHDX").
	ETWProviderName = "AppMana.VHDX"
)

var (
	etwOnce     sync.Once
	etwProvider *etw.Provider
)

func provider() *etw.Provider {
	etwOnce.Do(func() {
		p, err := etw.NewProviderWithOptions(ETWProviderName)
		if err == nil {
			etwProvider = p
		}
	})
	return etwProvider
}

// TraceSpan emits TraceLogging Start/Stop ETW events for op when an ETW
// session is subscribed to AppMana.VHDX. When no session is active it returns
// a no-op closure with no allocations.
func TraceSpan(op string, startFields ...etw.FieldOpt) func(err error, stopFields ...etw.FieldOpt) {
	return traceSpan(op, startFields...)
}

func traceSpan(op string, startFields ...etw.FieldOpt) func(err error, stopFields ...etw.FieldOpt) {
	p := provider()
	if p == nil || !p.IsEnabledForLevel(etw.LevelInfo) {
		return noopStop
	}
	start := time.Now()
	_ = p.WriteEvent(op, etw.WithEventOpts(etw.WithLevel(etw.LevelInfo), etw.WithOpcode(etw.OpcodeStart)), startFields)
	return func(err error, stopFields ...etw.FieldOpt) {
		fields := make([]etw.FieldOpt, 0, len(stopFields)+2)
		fields = append(fields, etw.Int64Field("duration_us", time.Since(start).Microseconds()))
		if err != nil {
			fields = append(fields, etw.StringField("error", err.Error()))
		}
		fields = append(fields, stopFields...)
		_ = p.WriteEvent(op, etw.WithEventOpts(etw.WithLevel(etw.LevelInfo), etw.WithOpcode(etw.OpcodeStop)), fields)
	}
}

func noopStop(error, ...etw.FieldOpt) {}
