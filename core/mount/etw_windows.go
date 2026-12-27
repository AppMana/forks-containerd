//go:build windows

package mount

import (
	"sync"
	"time"

	"github.com/Microsoft/go-winio/pkg/etw"
)

const (
	// ETWProviderName is the TraceLogging provider name for Windows mount
	// operations. WPR/xperf/PerfView sessions can subscribe via "*AppMana.Containerd.Mount".
	ETWProviderName = "AppMana.Containerd.Mount"
)

var (
	mountETWOnce     sync.Once
	mountETWProvider *etw.Provider
)

func mountProvider() *etw.Provider {
	mountETWOnce.Do(func() {
		p, err := etw.NewProviderWithOptions(ETWProviderName)
		if err == nil {
			mountETWProvider = p
		}
	})
	return mountETWProvider
}

func traceMountSpan(op string, startFields ...etw.FieldOpt) func(err error, stopFields ...etw.FieldOpt) {
	p := mountProvider()
	if p == nil || !p.IsEnabledForLevel(etw.LevelInfo) {
		return noopMountStop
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

func noopMountStop(error, ...etw.FieldOpt) {}
