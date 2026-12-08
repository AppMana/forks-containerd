//go:build windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Microsoft/go-winio/vhd"
	"github.com/Microsoft/hcsshim"
	"github.com/Microsoft/hcsshim/computestorage"
	"github.com/Microsoft/hcsshim/pkg/ociwclayer"
	ocicim "github.com/Microsoft/hcsshim/pkg/ociwclayer/cim"
	"golang.org/x/sys/windows"
)

// The commands every root runs. The last replaces a base file in a directory
// nothing has changed yet, which UnionFS fails on build 26100.
var rootfsCommands = []string{
	`cmd /c type C:\only-in-root.txt`,
	`cmd /c echo written-in-container> C:\marker.txt`,
	`cmd /c echo replaced> C:\r.tmp && move /y C:\r.tmp C:\Windows\System32\drivers\etc\hosts && type C:\Windows\System32\drivers\etc\hosts`,
}

// runRootfs starts process-isolated containers through the HCS v1 schema on
// different roots: WCIFS over a legacy layer, UnionFS over a CIM, and a plain
// differencing VHDX volume holding the flattened image with no filter.
func runRootfs(ctx context.Context, c config, rec *recorder) error {
	host, err := setup(c, rec, "NTFS")
	if err != nil {
		return err
	}
	dir := host.dir

	legacy := filepath.Join(dir, "legacy", "nanoserver")
	t := now()
	r, err := openGzip(c.layer)
	if err != nil {
		return err
	}
	_, err = ociwclayer.ImportLayerFromTar(ctx, r, legacy, nil)
	r.Close()
	if err != nil {
		return fmt.Errorf("import the legacy layer: %w", err)
	}
	rec.ms("rootfs.prepare.legacy_layer", since(t))
	id, err := hcsshim.NameToGuid(filepath.Base(legacy))
	if err != nil {
		return err
	}
	legacyLayers := []hcsshim.Layer{{ID: id.ToString(), Path: legacy}}

	// WCIFS over the legacy layer, as the windows snapshotter does.
	func() {
		di := hcsshim.DriverInfo{HomeDir: filepath.Join(dir, "wcifs")}
		const sid = "scratch"
		os.MkdirAll(di.HomeDir, 0o755)
		if err := hcsshim.CreateScratchLayer(di, sid, "", []string{legacy}); err != nil {
			rec.err("rootfs.wcifs.setup", err)
			return
		}
		if err := hcsshim.ActivateLayer(di, sid); err != nil {
			rec.err("rootfs.wcifs.setup", err)
			return
		}
		defer hcsshim.DeactivateLayer(di, sid)
		if err := hcsshim.PrepareLayer(di, sid, []string{legacy}); err != nil {
			rec.err("rootfs.wcifs.setup", err)
			return
		}
		defer hcsshim.UnprepareLayer(di, sid)
		vol, err := hcsshim.GetLayerMountPath(di, sid)
		if err != nil {
			rec.err("rootfs.wcifs.setup", err)
			return
		}
		runContainer(rec, "rootfs.wcifs", strings.TrimSuffix(vol, `\`)+`\`, filepath.Join(di.HomeDir, sid), legacyLayers)
	}()

	// UnionFS over a forked CIM, as the cimfs snapshotter and MountScratch do.
	cim := filepath.Join(dir, "cim", "cims", "base.cim")
	func() {
		os.MkdirAll(filepath.Dir(cim), 0o755)
		r, err := openGzip(c.layer)
		if err != nil {
			rec.err("rootfs.cimfs.setup", err)
			return
		}
		_, err = ocicim.ImportCimLayerFromTar(ctx, r, filepath.Join(dir, "cim", "layers", "base"), cim, nil, nil)
		r.Close()
		if err != nil {
			rec.err("rootfs.cimfs.setup", err)
			return
		}
		pod := filepath.Join(dir, "cim", "pod")
		os.MkdirAll(pod, 0o755)
		h, err := vhd.CreateVirtualDisk(filepath.Join(pod, "sandbox.vhdx"), vhd.VirtualDiskAccessNone, vhd.CreateVirtualDiskFlagNone,
			&vhd.CreateVirtualDiskParameters{Version: 2, Version2: vhd.CreateVersion2{MaximumSize: 10 << 30, BlockSizeInBytes: 1 << 20}})
		if err != nil {
			rec.err("rootfs.cimfs.setup", err)
			return
		}
		err = computestorage.FormatWritableLayerVhd(ctx, windows.Handle(h))
		syscall.CloseHandle(h)
		if err != nil {
			rec.err("rootfs.cimfs.setup", err)
			return
		}
		target := filepath.Join(pod, "mnt")
		root, err := ocicim.MountScratch(ctx, pod, cim, target)
		if err != nil {
			rec.err("rootfs.cimfs.setup", err)
			return
		}
		defer ocicim.Unmount(ctx, target)
		raw, err := os.ReadFile(target + ":hcsshim.cim-mount")
		if err != nil {
			rec.err("rootfs.cimfs.setup", err)
			return
		}
		var m cimMountRecord
		json.Unmarshal(raw, &m)
		layerID := strings.TrimSuffix(strings.TrimPrefix(m.Volume, `\\?\Volume{`), `}\`)
		runContainer(rec, "rootfs.cimfs", root, pod, []hcsshim.Layer{{ID: layerID, Path: m.Volume}})
	}()

	// A differencing VHDX of a base VHDX that holds the flattened image, used
	// as the container volume directly, with no filter attached.
	base := filepath.Join(dir, "vhdx", "base.vhdx")
	os.MkdirAll(filepath.Dir(base), 0o755)
	if err := buildBaseVHDX(rec, "rootfs.prepare.base_vhdx", base, "NTFS", []layerSource{
		{"nanoserver", func() (io.ReadCloser, error) { return openGzip(c.layer) }},
	}); err != nil {
		return err
	}
	b := &vhdxBackend{dir: filepath.Join(dir, "vhdx"), guestFS: "NTFS", base: base}
	var cimLayers []hcsshim.Layer
	roTarget := filepath.Join(dir, "cim", "ro")
	if _, err := ocicim.MountReadOnly(ctx, cim, roTarget); err != nil {
		rec.err("rootfs.cim_read_only_mount", err)
	} else {
		defer ocicim.Unmount(ctx, roTarget)
		raw, _ := os.ReadFile(roTarget + ":hcsshim.cim-mount")
		var m cimMountRecord
		json.Unmarshal(raw, &m)
		cimLayers = []hcsshim.Layer{{ID: strings.TrimSuffix(strings.TrimPrefix(m.Volume, `\\?\Volume{`), `}\`), Path: m.Volume}}
	}
	for _, v := range []struct {
		name        string
		layers      []hcsshim.Layer
		layerFolder bool
		child       string
	}{
		{"vhdx_legacy_layers", legacyLayers, true, ""},
		{"vhdx_legacy_layers_no_layer_folder", legacyLayers, false, ""},
		{"vhdx_cim_layers", cimLayers, true, ""},
		{"vhdx_no_layers", nil, true, ""},
		{"vhdx_sandbox_name_legacy_layers", legacyLayers, true, "sandbox.vhdx"},
		{"vhdx_sandbox_name_cim_layers", cimLayers, true, "sandbox.vhdx"},
	} {
		b.child = v.child
		p, _, err := b.newPod(ctx, v.name)
		if err != nil {
			rec.err("rootfs."+v.name+".setup", err)
			continue
		}
		folder := ""
		if v.layerFolder {
			folder = p.dir
		}
		runContainer(rec, "rootfs."+v.name, p.root, folder, v.layers)
		m, err := os.ReadFile(p.root + "marker.txt")
		rec.set("rootfs."+v.name+".marker_on_pod_volume", fmt.Sprintf("%q %v", m, err))
		b.removePod(ctx, p)
	}
	return nil
}

func runContainer(rec *recorder, key, volume, layerFolder string, layers []hcsshim.Layer) {
	if err := os.WriteFile(volume+"only-in-root.txt", []byte("only in this root"), 0o644); err != nil {
		rec.err(key+".write_root_file", err)
		return
	}
	id := strings.ReplaceAll(key, ".", "-")
	cfg := &hcsshim.ContainerConfig{
		SystemType:                  "Container",
		Name:                        id,
		Owner:                       "windows-writable-volume",
		VolumePath:                  strings.TrimSuffix(volume, `\`),
		LayerFolderPath:             layerFolder,
		Layers:                      layers,
		HostName:                    "bench",
		TerminateOnLastHandleClosed: true,
	}
	t := now()
	ctr, err := hcsshim.CreateContainer(id, cfg)
	rec.err(key+".create", err)
	if err != nil {
		return
	}
	defer ctr.Close()
	rec.ms(key+".create", since(t))
	t = now()
	err = ctr.Start()
	rec.err(key+".start", err)
	if err != nil {
		return
	}
	rec.ms(key+".start", since(t))
	for i, cmd := range rootfsCommands {
		out, code, err := runProcess(ctr, cmd)
		rec.set(fmt.Sprintf("%s.cmd%d", key, i), map[string]any{"command": cmd, "exit": code, "output": out, "error": fmt.Sprint(err)})
	}
	if err := ctr.Terminate(); hcsshim.IsPending(err) {
		ctr.WaitTimeout(2 * time.Minute)
	}
}

func runProcess(ctr hcsshim.Container, cmd string) (string, int, error) {
	p, err := ctr.CreateProcess(&hcsshim.ProcessConfig{CommandLine: cmd, CreateStdOutPipe: true, CreateStdErrPipe: true})
	if err != nil {
		return "", -1, err
	}
	defer p.Close()
	_, so, se, err := p.Stdio()
	if err != nil {
		return "", -1, err
	}
	var wg sync.WaitGroup
	var outB, errB []byte
	wg.Go(func() { outB, _ = io.ReadAll(so) })
	wg.Go(func() { errB, _ = io.ReadAll(se) })
	werr := p.WaitTimeout(2 * time.Minute)
	wg.Wait()
	code, cerr := p.ExitCode()
	if werr != nil {
		return string(outB) + string(errB), code, werr
	}
	return string(outB) + string(errB), code, cerr
}

// startContainer starts a process-isolated container on the pod's root and
// runs one command in it that writes to the root.
func startContainer(ctx context.Context, p *pod) ([]phase, error) {
	var phases []phase
	if p.layers == nil {
		return phases, errors.New("this backend gives no container layers")
	}
	id := "wwv-" + p.name
	t := now()
	progress(ctx, "container_create")
	ctr, err := hcsshim.CreateContainer(id, &hcsshim.ContainerConfig{
		SystemType:                  "Container",
		Name:                        id,
		Owner:                       "windows-writable-volume",
		VolumePath:                  strings.TrimSuffix(p.root, `\`),
		LayerFolderPath:             p.layerFolder,
		Layers:                      p.layers,
		HostName:                    "bench",
		TerminateOnLastHandleClosed: true,
	})
	if err != nil {
		return phases, fmt.Errorf("create container: %w", err)
	}
	p.ctr = ctr
	phases = append(phases, phase{"container_create", since(t)})
	t = now()
	progress(ctx, "container_start")
	if err := ctr.Start(); err != nil {
		return phases, fmt.Errorf("start container: %w", err)
	}
	phases = append(phases, phase{"container_start", since(t)})
	t = now()
	progress(ctx, "container_cmd")
	out, code, err := runProcess(ctr, `cmd /c echo w> C:\w.txt && type C:\w.txt`)
	if err == nil && (code != 0 || !strings.Contains(out, "w")) {
		err = fmt.Errorf("exit %d: %q", code, out)
	}
	if err != nil {
		return phases, fmt.Errorf("container command: %w", err)
	}
	phases = append(phases, phase{"container_cmd", since(t)})
	return phases, nil
}

func stopContainer(p *pod) {
	if err := p.ctr.Terminate(); hcsshim.IsPending(err) {
		p.ctr.WaitTimeout(2 * time.Minute)
	}
	p.ctr.Close()
	p.ctr = nil
}
