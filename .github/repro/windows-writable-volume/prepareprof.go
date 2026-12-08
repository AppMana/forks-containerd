//go:build windows

package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Microsoft/go-winio/vhd"
	"github.com/Microsoft/hcsshim"
	"github.com/Microsoft/hcsshim/computestorage"
	"github.com/Microsoft/hcsshim/pkg/ociwclayer"
)

// runPrepareProfile times WCIFS setup for many pods at once: PrepareLayer
// over one shared stub layer, over a stub copy per pod, the overlay filter
// API with the shared stub, and PrepareLayer over a full legacy layer.
func runPrepareProfile(ctx context.Context, c config, rec *recorder) error {
	host, err := setup(c, rec, "NTFS")
	if err != nil {
		return err
	}
	s := &session{rec: rec, host: host, readTime: c.readTime}
	base := filepath.Join(host.dir, "base.vhdx")
	if err := buildBaseVHDX(rec, "prof.base_vhdx", base, "NTFS", []layerSource{
		{"nanoserver", func() (io.ReadCloser, error) { return openGzip(c.layer) }},
		{"data", func() (io.ReadCloser, error) { return dataLayer(c.size), nil }},
	}); err != nil {
		return err
	}
	stub := filepath.Join(host.dir, "stub")
	legacy := filepath.Join(host.dir, "legacy", "nanoserver")
	r, err := openGzip(c.layer)
	if err != nil {
		return err
	}
	_, err = ociwclayer.ImportLayerFromTar(ctx, r, legacy, nil)
	r.Close()
	if err != nil {
		return err
	}
	if err := copyTree(filepath.Join(legacy, "Hives"), filepath.Join(stub, "Hives")); err != nil {
		return err
	}
	os.MkdirAll(filepath.Join(stub, "Files"), 0o755)
	os.WriteFile(filepath.Join(stub, "layout"), []byte("vhd-with-hives\n"), 0o644)
	for _, mode := range []string{"prepare_shared_stub", "prepare_stub_per_pod", "overlay_filter_shared_stub", "prepare_legacy_layer"} {
		for _, n := range c.concurrency {
			b := &prepareProfBackend{dir: filepath.Join(host.dir, fmt.Sprintf("%s-%d", mode, n)), base: base, stub: stub, legacy: legacy, mode: mode}
			concurrencyPrefix = "prof." + mode + "."
			ok := concurrency(ctx, s, b, n, 10*time.Minute, false)
			concurrencyPrefix = ""
			if !ok {
				return fmt.Errorf("%s at %d stalled", mode, n)
			}
		}
	}
	return nil
}

type prepareProfBackend struct {
	dir, base, stub, legacy, mode string
}

func (b *prepareProfBackend) prepare(ctx context.Context, s *session) error   { return nil }
func (b *prepareProfBackend) rebootSim(ctx context.Context, s *session) error { return nil }
func (b *prepareProfBackend) gc(ctx context.Context, s *session) error        { return nil }

func (b *prepareProfBackend) newPod(ctx context.Context, name string) (*pod, []phase, error) {
	p := &pod{name: name, dir: filepath.Join(b.dir, name)}
	if err := os.MkdirAll(p.dir, 0o755); err != nil {
		return nil, nil, err
	}
	var phases []phase
	p.backing = filepath.Join(p.dir, "sandbox.vhdx")
	t := now()
	progress(ctx, "create_child")
	if err := vhd.CreateDiffVhd(p.backing, b.base, 1); err != nil {
		return nil, phases, err
	}
	phases = append(phases, phase{"create_child", since(t)})
	layer := b.stub
	switch b.mode {
	case "prepare_stub_per_pod":
		t = now()
		layer = filepath.Join(p.dir, "stub")
		if err := copyTree(b.stub, layer); err != nil {
			return nil, phases, err
		}
		phases = append(phases, phase{"copy_stub", since(t)})
	case "prepare_legacy_layer":
		layer = b.legacy
	}
	di := hcsshim.DriverInfo{HomeDir: b.dir}
	t = now()
	progress(ctx, "activate")
	if err := hcsshim.ActivateLayer(di, name); err != nil {
		return nil, phases, err
	}
	phases = append(phases, phase{"activate", since(t)})
	mp, err := hcsshim.GetLayerMountPath(di, name)
	if err != nil {
		hcsshim.DeactivateLayer(di, name)
		return nil, phases, err
	}
	p.root = strings.TrimSuffix(mp, `\`) + `\`
	p.volume = p.root
	t = now()
	progress(ctx, "prepare")
	if b.mode == "overlay_filter_shared_stub" {
		id, _ := hcsshim.NameToGuid("stub")
		ld := computestorage.LayerData{Layers: []computestorage.Layer{{Id: id.ToString(), Path: layer}}}
		ld.FilterType = "WCIFS"
		err = computestorage.AttachOverlayFilter(ctx, p.root, ld)
	} else {
		err = hcsshim.PrepareLayer(di, name, []string{layer})
	}
	if err != nil {
		hcsshim.DeactivateLayer(di, name)
		return nil, phases, err
	}
	phases = append(phases, phase{"prepare", since(t)})
	return p, phases, nil
}

func (b *prepareProfBackend) removePod(ctx context.Context, p *pod) ([]phase, error) {
	di := hcsshim.DriverInfo{HomeDir: b.dir}
	t := now()
	var err error
	if b.mode == "overlay_filter_shared_stub" {
		err = computestorage.DetachOverlayFilter(ctx, p.root, "WCIFS")
	} else {
		err = hcsshim.UnprepareLayer(di, p.name)
	}
	if err != nil {
		return nil, err
	}
	if err := hcsshim.DeactivateLayer(di, p.name); err != nil {
		return nil, err
	}
	return []phase{{"unprepare_deactivate", since(t)}}, os.RemoveAll(p.dir)
}
