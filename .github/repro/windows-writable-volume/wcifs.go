//go:build windows

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Microsoft/hcsshim"
	"github.com/Microsoft/hcsshim/pkg/ociwclayer"
)

// wcifsBackend is the windows snapshotter's path, which production runs:
// legacy layer folders, and per pod a copy of the base layer's blank.vhdx
// scratch that ActivateLayer and PrepareLayer put WCIFS over.
type wcifsBackend struct {
	dir   string
	layer string
	size  int64
	base  string
	data  string
}

// parents are the image's layer folders, highest first, as the windows
// snapshotter passes them to PrepareLayer.
func (b *wcifsBackend) parents() []string { return []string{b.data, b.base} }

func (b *wcifsBackend) layers() ([]hcsshim.Layer, error) {
	var out []hcsshim.Layer
	for _, p := range b.parents() {
		id, err := hcsshim.NameToGuid(filepath.Base(p))
		if err != nil {
			return nil, err
		}
		out = append(out, hcsshim.Layer{ID: id.ToString(), Path: p})
	}
	return out, nil
}

func (b *wcifsBackend) prepare(ctx context.Context, s *session) error {
	rec := s.rec
	layers := filepath.Join(b.dir, "image", "layers")
	if err := os.MkdirAll(layers, 0o755); err != nil {
		return err
	}
	b.base = filepath.Join(layers, "base")
	b.data = filepath.Join(layers, "data")
	total := now()
	t := now()
	r, err := openGzip(b.layer)
	if err != nil {
		return err
	}
	_, err = ociwclayer.ImportLayerFromTar(ctx, r, b.base, nil)
	r.Close()
	if err != nil {
		return fmt.Errorf("import the base layer: %w", err)
	}
	rec.ms("prepare.legacy.import.nanoserver", since(t))
	t = now()
	dr := dataLayerTar(b.size, true)
	_, err = ociwclayer.ImportLayerFromTar(ctx, dr, b.data, []string{b.base})
	dr.Close()
	if err != nil {
		return fmt.Errorf("import the data layer: %w", err)
	}
	rec.ms("prepare.legacy.import.data", since(t))
	rec.ms("prepare.legacy.total", since(total))
	rec.set("prepare.legacy.file_bytes", dirBytes(filepath.Join(b.dir, "image")))
	if _, err := os.Stat(b.template()); err != nil {
		return fmt.Errorf("the base layer has no scratch template: %w", err)
	}
	rec.set("prepare.scratch_template.file_bytes", fileSize(b.template()))
	return nil
}

func (b *wcifsBackend) template() string { return filepath.Join(b.base, "blank.vhdx") }

func (b *wcifsBackend) newPod(ctx context.Context, name string) (*pod, []phase, error) {
	p := &pod{name: name, dir: filepath.Join(b.dir, "pods", name)}
	scratch := filepath.Join(p.dir, "sandbox")
	if err := os.MkdirAll(scratch, 0o755); err != nil {
		return nil, nil, err
	}
	p.backing = filepath.Join(scratch, "sandbox.vhdx")
	p.mount = scratch
	var phases []phase
	t := now()
	progress(ctx, "copy_scratch")
	if err := copyFile(b.template(), p.backing); err != nil {
		return nil, phases, err
	}
	phases = append(phases, phase{"copy_scratch", since(t)})
	di := hcsshim.DriverInfo{HomeDir: p.dir}
	t = now()
	progress(ctx, "activate")
	if err := hcsshim.ActivateLayer(di, "sandbox"); err != nil {
		return nil, phases, err
	}
	phases = append(phases, phase{"activate", since(t)})
	t = now()
	progress(ctx, "prepare")
	if err := hcsshim.PrepareLayer(di, "sandbox", b.parents()); err != nil {
		hcsshim.DeactivateLayer(di, "sandbox")
		return nil, phases, err
	}
	phases = append(phases, phase{"prepare", since(t)})
	t = now()
	progress(ctx, "mount_path")
	vol, err := hcsshim.GetLayerMountPath(di, "sandbox")
	if err != nil {
		hcsshim.UnprepareLayer(di, "sandbox")
		hcsshim.DeactivateLayer(di, "sandbox")
		return nil, phases, err
	}
	phases = append(phases, phase{"mount_path", since(t)})
	p.root = strings.TrimSuffix(vol, `\`) + `\`
	p.volume = p.root
	ls, err := b.layers()
	if err != nil {
		return nil, phases, err
	}
	p.layerFolder, p.layers = scratch, ls
	return p, phases, nil
}

func (b *wcifsBackend) unmount(p *pod) error {
	di := hcsshim.DriverInfo{HomeDir: p.dir}
	return errors.Join(hcsshim.UnprepareLayer(di, "sandbox"), hcsshim.DeactivateLayer(di, "sandbox"))
}

func (b *wcifsBackend) removePod(ctx context.Context, p *pod) ([]phase, error) {
	var phases []phase
	t := now()
	if err := b.unmount(p); err != nil {
		return phases, err
	}
	phases = append(phases, phase{"unmount", since(t)})
	t = now()
	if err := os.RemoveAll(p.dir); err != nil {
		return phases, err
	}
	phases = append(phases, phase{"delete", since(t)})
	return phases, nil
}

// rebootSim deactivates the scratch as a host restart leaves it and
// activates the same scratch again.
func (b *wcifsBackend) rebootSim(ctx context.Context, s *session) error {
	rec := s.rec
	p, _, err := b.newPod(ctx, "reboot")
	if err != nil {
		return err
	}
	if err := os.WriteFile(p.root+"marker.txt", []byte("before restart"), 0o644); err != nil {
		return err
	}
	if err := s.partialWrite("reboot.write", p, p.file(), 768<<20, 9); err != nil {
		return err
	}
	written, err := readAt(p.file(), 768<<20, 4096)
	if err != nil {
		return err
	}
	t := now()
	rec.err("reboot.deactivate_scratch", hcsshim.DeactivateLayer(hcsshim.DriverInfo{HomeDir: p.dir}, "sandbox"))
	rec.ms("reboot.teardown_without_cleanup", since(t))
	_, statErr := os.Stat(p.root)
	rec.set("reboot.volume_gone", statErr != nil)
	t = now()
	b.unmount(p)
	di := hcsshim.DriverInfo{HomeDir: p.dir}
	if err := hcsshim.ActivateLayer(di, "sandbox"); err != nil {
		rec.err("reboot.reattach", err)
		return err
	}
	if err := hcsshim.PrepareLayer(di, "sandbox", b.parents()); err != nil {
		rec.err("reboot.reattach", err)
		return err
	}
	vol, err := hcsshim.GetLayerMountPath(di, "sandbox")
	if err != nil {
		rec.err("reboot.reattach", err)
		return err
	}
	rec.ms("reboot.reattach", since(t))
	root := strings.TrimSuffix(vol, `\`) + `\`
	m, err := os.ReadFile(root + "marker.txt")
	rec.set("reboot.reattach.marker", fmt.Sprintf("%q %v", m, err))
	got, err := readAt(root+dataDir+`\`+dataFile, 768<<20, 4096)
	rec.set("reboot.reattach.partial_write_kept", err == nil && bytes.Equal(got, written))
	_, err = b.removePod(ctx, p)
	return err
}

func (b *wcifsBackend) gc(ctx context.Context, s *session) error {
	rec := s.rec
	p, _, err := b.newPod(ctx, "gc")
	if err != nil {
		return err
	}
	rec.err("gc.destroy_layer_while_pod_mounted", hcsshim.DestroyLayer(hcsshim.DriverInfo{HomeDir: filepath.Dir(b.data)}, filepath.Base(b.data)))
	_, statErr := os.Stat(b.data)
	rec.set("gc.layer_present_after_destroy_while_mounted", statErr == nil)
	if _, err := b.removePod(ctx, p); err != nil {
		return err
	}
	rec.err("gc.delete_image.result", s.reclaimed("gc.delete_image", func() error {
		var errs []error
		for _, l := range b.parents() {
			if _, err := os.Stat(l); err == nil {
				errs = append(errs, hcsshim.DestroyLayer(hcsshim.DriverInfo{HomeDir: filepath.Dir(l)}, filepath.Base(l)))
			}
		}
		return errors.Join(append(errs, os.RemoveAll(filepath.Join(b.dir, "image")))...)
	}))
	return nil
}
