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
	bases := map[string]string{}
	for _, fs := range []string{"ReFS", "NTFS"} {
		base := filepath.Join(host.dir, "base-"+fs+".vhdx")
		if err := s.measured("refsoverlay.prepare_"+fs, "", "", func() error { return buildRefsLayerVHDX(rec, base, c, fs) }); err != nil {
			return fmt.Errorf("prepare %s: %w", fs, err)
		}
		rec.set("refsoverlay.base_vhdx_bytes_"+fs, fileSize(base))
		bases[fs] = base
	}
	// The same layer on the runner's NTFS volume, outside every pod volume.
	hostLayer := filepath.Join(host.dir, "hostlayer", "base")
	if err := writeLayerDir(hostLayer+`\`, c); err != nil {
		return fmt.Errorf("host layer: %w", err)
	}
	for _, v := range []struct {
		name, fs, filter, lower string
	}{
		{"refs_in_volume_wcifs_prepare_layer", "ReFS", "prepare", ""},
		{"refs_in_volume_wcifs", "ReFS", "WCIFS", ""},
		{"refs_in_volume_unionfs", "ReFS", "UnionFS", ""},
		{"refs_scratch_host_lower_wcifs", "ReFS", "WCIFS", hostLayer},
		{"refs_scratch_host_lower_unionfs", "ReFS", "UnionFS", hostLayer},
		{"ntfs_in_volume_wcifs", "NTFS", "WCIFS", ""},
		{"ntfs_in_volume_unionfs", "NTFS", "UnionFS", ""},
		{"ntfs_scratch_host_lower_unionfs", "NTFS", "UnionFS", hostLayer},
	} {
		rec.err("refsoverlay."+v.name+".result", refsOverlayPod(ctx, s, host.dir, bases[v.fs], v.name, v.filter, v.lower))
	}
	return nil
}

// writeLayerDir extracts the image into layer\Files and adds the base hives
// and layout file as the CIM layer writer does.
func writeLayerDir(layer string, c config) error {
	for _, d := range []string{layer + "Files", layer + "Hives"} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}
	r := baseWithData(c.layer, c.size)
	_, _, err := extractLayer(r, layer+`Files\`)
	r.Close()
	if err != nil {
		return err
	}
	for _, hv := range chainHives {
		if err := copyFile(layer+`Files\Windows\System32\config\`+hv.config, layer+`Hives\`+hv.base); err != nil {
			return err
		}
	}
	return os.WriteFile(layer+"layout", []byte("vhd-with-hives\n"), 0o644)
}

func buildRefsLayerVHDX(rec *recorder, path string, c config, fs string) error {
	h, err := vhd.CreateVirtualDisk(path, vhd.VirtualDiskAccessNone, vhd.CreateVirtualDiskFlagNone,
		&vhd.CreateVirtualDiskParameters{Version: 2, Version2: vhd.CreateVersion2{MaximumSize: 64 << 30, BlockSizeInBytes: 1 << 20}})
	if err != nil {
		return err
	}
	var a *attachedDisk
	if fs == "NTFS" {
		err = computestorage.FormatWritableLayerVhd(context.Background(), windows.Handle(h))
		syscall.CloseHandle(h)
		if err != nil {
			return err
		}
		if a, err = attachDisk(path, 0, true); err != nil {
			return err
		}
	} else {
		syscall.CloseHandle(h)
		if a, err = attachDisk(path, 0, false); err != nil {
			return err
		}
		n, err := diskNumber(a.disk)
		if err != nil {
			return err
		}
		if _, err := formatDisk(n, fs); err != nil {
			return err
		}
		if a.volume, err = computestorage.GetLayerVhdMountPath(context.Background(), windows.Handle(a.handle)); err != nil {
			return err
		}
		if !strings.HasSuffix(a.volume, `\`) {
			a.volume += `\`
		}
	}
	t := now()
	if err := writeLayerDir(a.volume+`layers\base\`, c); err != nil {
		return err
	}
	rec.ms("refsoverlay.prepare_"+fs+".extract", since(t))
	if err := flushVolume(a.volume); err != nil {
		return err
	}
	if err := a.detach(); err != nil {
		return err
	}
	return setReadOnly(path)
}

func refsOverlayPod(ctx context.Context, s *session, dir, base, name, filter, lowerDir string) error {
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
	if lowerDir != "" {
		layer = lowerDir
	}
	_, statErr := os.Stat(layer + `\Files\Windows\System32\cmd.exe`)
	rec.set(key+".lower_visible", statErr == nil)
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
	_, statErr = os.Stat(root + `Windows\System32\cmd.exe`)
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
