//go:build windows

package main

import (
	"context"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// chainStartPasses are the passes of each chainstart mode. Each mode starts
// with the CIM or the uncapped VHDX pass, so every pass has a baseline from
// the same runner.
var chainStartPasses = map[string][]string{
	"chainstart-backends": {"cim", "vhdx_prepare_layer", "legacy", "vhdx_mount_all_first"},
	"chainstart-caps":     {"vhdx_prepare_layer", "vhdx_cap_8", "vhdx_cap_16", "vhdx_cap_32"},
	// The uncapped PrepareLayer pass stalls on Windows Server 2025, so these
	// run it last, with more time.
	"chainstart-backends-late": {"cim", "legacy", "vhdx_mount_all_first", "vhdx_prepare_layer"},
	"chainstart-caps-late":     {"vhdx_cap_8", "vhdx_cap_16", "vhdx_cap_32", "vhdx_prepare_layer"},
}

// runChainStart unpacks image A, the 20 layer chain, as forked CIMs, legacy
// layer folders and differencing VHDXs, and starts 256 process-isolated
// containers at once on each.
func runChainStart(ctx context.Context, c config, rec *recorder) error {
	passes, ok := chainStartPasses[c.mode]
	if !ok {
		return fmt.Errorf("unknown chainstart mode %q", c.mode)
	}
	r, err := newChainRun(ctx, c, rec)
	if err != nil {
		return err
	}
	r.onlyA = true
	r.cimStore()
	r.legacyStore()
	if err := r.vhdxStore(); err != nil {
		return err
	}
	if err := r.buildStub(r.imgA); err != nil {
		return err
	}
	top := r.vhdx[r.imgA.layers[len(r.imgA.layers)-1]]
	stub := r.stubs[r.imgA.name]
	for _, pass := range passes {
		var b backend
		dir := filepath.Join(r.dir, "start-"+pass)
		switch {
		case pass == "cim":
			if r.cimTop == "" {
				return fmt.Errorf("the CIM store of image A was not built")
			}
			template, err := cimScratchTemplate(ctx, filepath.Join(dir, "scratch"))
			if err != nil {
				return err
			}
			b = &cimBackend{dir: dir, dataCim: r.cimTop, template: template}
		case pass == "legacy":
			if r.legacyChain == nil {
				return fmt.Errorf("the legacy store of image A was not built")
			}
			b = &wcifsBackend{dir: dir, chain: r.legacyChain}
		case pass == "vhdx_prepare_layer" || pass == "vhdx_mount_all_first":
			b = &chainRootfsBackend{dir: dir, top: top, layers: stub, attach: "prepare_layer"}
		case strings.HasPrefix(pass, "vhdx_cap_"):
			n, err := strconv.Atoi(strings.TrimPrefix(pass, "vhdx_cap_"))
			if err != nil {
				return err
			}
			b = &chainRootfsBackend{dir: dir, top: top, layers: stub, attach: "prepare_layer", limit: make(chan struct{}, n)}
		default:
			return fmt.Errorf("unknown pass %q", pass)
		}
		concurrencyPrefix = "start_" + pass + "."
		mountAllBeforeCreate = pass == "vhdx_mount_all_first"
		ok := concurrency(ctx, r.s, b, 256, 15*time.Minute, true)
		concurrencyPrefix = ""
		mountAllBeforeCreate = false
		if !ok {
			return fmt.Errorf("256 containers in pass %s stalled", pass)
		}
	}
	return nil
}
