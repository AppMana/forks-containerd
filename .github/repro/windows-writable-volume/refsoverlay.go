//go:build windows

package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/Microsoft/go-winio/vhd"
	"github.com/Microsoft/hcsshim"
	"github.com/Microsoft/hcsshim/computestorage"
	"golang.org/x/sys/windows"
)

// runRefsOverlay asks whether the shipped copy-up filters clone when the
// lower layer and the upper are on one ReFS volume. The image layer lives in
// layers\base inside a ReFS VHDX; each pod's sandbox.vhdx is a differencing
// child of it, activated as a container scratch, with WCIFS or UnionFS over
// the layer inside that same volume.
func runRefsOverlay(ctx context.Context, c config, rec *recorder) error {
	host, err := setup(c, rec, "NTFS")
	if err != nil {
		return err
	}
	s := &session{rec: rec, host: host, readTime: c.readTime}
	base := filepath.Join(host.dir, "base.vhdx")
	if err := s.measured("refsoverlay.prepare", "", "", func() error { return buildRefsLayerVHDX(rec, base, c) }); err != nil {
		return fmt.Errorf("prepare: %w", err)
	}
	rec.set("refsoverlay.base_vhdx_bytes", fileSize(base))
	for _, v := range []struct {
		name   string
		filter string
	}{{"wcifs_prepare_layer", "prepare"}, {"wcifs_overlay_filter", "WCIFS"}, {"unionfs_overlay_filter", "UnionFS"}} {
		rec.err("refsoverlay."+v.name+".result", refsOverlayPod(ctx, s, host.dir, base, v.name, v.filter))
	}
	return nil
}

func buildRefsLayerVHDX(rec *recorder, path string, c config) error {
	h, err := vhd.CreateVirtualDisk(path, vhd.VirtualDiskAccessNone, vhd.CreateVirtualDiskFlagNone,
		&vhd.CreateVirtualDiskParameters{Version: 2, Version2: vhd.CreateVersion2{MaximumSize: 64 << 30, BlockSizeInBytes: 1 << 20}})
	if err != nil {
		return err
	}
	syscall.CloseHandle(h)
	a, err := attachDisk(path, 0, false)
	if err != nil {
		return err
	}
	n, err := diskNumber(a.disk)
	if err != nil {
		return err
	}
	if _, err := formatDisk(n, "ReFS"); err != nil {
		return err
	}
	if a.volume, err = computestorage.GetLayerVhdMountPath(context.Background(), windows.Handle(a.handle)); err != nil {
		return err
	}
	if !strings.HasSuffix(a.volume, `\`) {
		a.volume += `\`
	}
	layer := a.volume + `layers\base\`
	for _, d := range []string{layer + "Files", layer + "Hives"} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}
	t := now()
	r := baseWithData(c.layer, c.size)
	_, _, err = extractLayer(r, layer+`Files\`)
	r.Close()
	if err != nil {
		return err
	}
	rec.ms("refsoverlay.prepare.extract", since(t))
	for _, hv := range chainHives {
		if err := copyFile(layer+`Files\Windows\System32\config\`+hv.config, layer+`Hives\`+hv.base); err != nil {
			return err
		}
	}
	if err := os.WriteFile(layer+"layout", []byte("vhd-with-hives\n"), 0o644); err != nil {
		return err
	}
	if err := flushVolume(a.volume); err != nil {
		return err
	}
	if err := a.detach(); err != nil {
		return err
	}
	return setReadOnly(path)
}

func refsOverlayPod(ctx context.Context, s *session, dir, base, name, filter string) error {
	rec := s.rec
	key := "refsoverlay." + name
	home := filepath.Join(dir, "pods")
	folder := filepath.Join(home, name)
	if err := os.MkdirAll(folder, 0o755); err != nil {
		return err
	}
	sandbox := filepath.Join(folder, "sandbox.vhdx")
	if err := vhd.CreateDiffVhd(sandbox, base, 1); err != nil {
		return err
	}
	di := hcsshim.DriverInfo{HomeDir: home}
	t := now()
	if err := hcsshim.ActivateLayer(di, name); err != nil {
		return fmt.Errorf("activate: %w", err)
	}
	defer hcsshim.DeactivateLayer(di, name)
	rec.ms(key+".activate", since(t))
	mp, err := hcsshim.GetLayerMountPath(di, name)
	if err != nil {
		return fmt.Errorf("mount path: %w", err)
	}
	root := strings.TrimSuffix(mp, `\`) + `\`
	rec.set(key+".volume_fs", volumeFS(root))
	layer := root + `layers\base`
	id, err := hcsshim.NameToGuid("refs-base")
	if err != nil {
		return err
	}
	t = now()
	switch filter {
	case "prepare":
		err = hcsshim.PrepareLayer(di, name, []string{layer})
		if err == nil {
			defer hcsshim.UnprepareLayer(di, name)
		}
	default:
		path := layer
		if filter == "UnionFS" {
			path = layer + `\Files`
		}
		ld := computestorage.LayerData{Layers: []computestorage.Layer{{Id: id.ToString(), Path: path}}}
		if filter == "UnionFS" {
			ld.FilterType = "UnionFS"
		} else {
			ld.FilterType = "WCIFS"
		}
		err = computestorage.AttachOverlayFilter(ctx, root, ld)
		if err == nil {
			defer computestorage.DetachOverlayFilter(ctx, root, ld.FilterType)
		}
	}
	if err != nil {
		return fmt.Errorf("attach %s: %w", filter, err)
	}
	rec.ms(key+".attach_filter", since(t))
	_, statErr := os.Stat(root + `Windows\System32\cmd.exe`)
	rec.set(key+".image_visible_at_root", statErr == nil)
	file := root + dataDir + `\` + dataFile
	lower := layer + `\Files\` + dataDir + `\` + dataFile
	before, err := readAt(lower, 1<<30, 4096)
	if err != nil {
		return fmt.Errorf("read the lower file: %w", err)
	}
	p := &pod{name: name, root: root, volume: root, backing: sandbox}
	if err := s.partialWrite(key+".write.first", p, file, 1<<30, 7); err != nil {
		rec.err(key+".write.first.error", err)
	} else {
		after, err := readAt(lower, 1<<30, 4096)
		rec.set(key+".lower_unchanged", err == nil && bytes.Equal(before, after))
		if err := s.partialWrite(key+".write.second", p, file, 512<<20, 8); err != nil {
			rec.err(key+".write.second.error", err)
		}
	}
	rec.err(key+".guest_clone", s.measured(key+".guest_clone", root, sandbox, func() error { return cloneFile(lower, root+`clone.bin`) }))
	rec.err(key+".guest_copyfile", s.measured(key+".guest_copyfile", root, sandbox, func() error {
		return copyFileW(lower, root+`copy.bin`)
	}))
	runContainerCmds(rec, key+".container", root, folder, []hcsshim.Layer{{ID: id.ToString(), Path: layer}},
		append([]string{`cmd /c dir C:\data`}, rootfsCommands...))
	rec.set(key+".sandbox_bytes", fileSize(sandbox))
	return nil
}

func volumeFS(root string) string {
	fs := make([]uint16, windows.MAX_PATH)
	if err := windows.GetVolumeInformation(windows.StringToUTF16Ptr(root), nil, 0, nil, nil, nil, &fs[0], uint32(len(fs))); err != nil {
		return err.Error()
	}
	return windows.UTF16ToString(fs)
}
