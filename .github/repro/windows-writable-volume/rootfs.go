//go:build windows

package main

import (
	"context"
	"crypto/sha1"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"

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
	etw := filepath.Join(filepath.Dir(c.out), "etw")
	os.MkdirAll(etw, 0o755)
	runActivatedVHDX(ctx, rec, b, legacy, legacyLayers, cimLayers, etw)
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
		stop := traceStart(rec, etw, v.name)
		runContainer(rec, "rootfs."+v.name, p.root, folder, v.layers)
		stop()
		m, err := os.ReadFile(p.root + "marker.txt")
		rec.set("rootfs."+v.name+".marker_on_pod_volume", fmt.Sprintf("%q %v", m, err))
		b.removePod(ctx, p)
	}
	return nil
}

func runContainer(rec *recorder, key, volume, layerFolder string, layers []hcsshim.Layer) {
	runContainerCmds(rec, key, volume, layerFolder, layers, rootfsCommands)
}

func runContainerCmds(rec *recorder, key, volume, layerFolder string, layers []hcsshim.Layer, cmds []string) {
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
	for i, cmd := range cmds {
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

// runActivatedVHDX gives HCS a container scratch folder whose sandbox.vhdx is
// a differencing child of the flattened image VHDX, activated through
// ActivateLayer as hcsshim activates every scratch, with no filter, with
// WCIFS over it, and with layers that hold only the base layer's Hives.
func runActivatedVHDX(ctx context.Context, rec *recorder, b *vhdxBackend, legacy string, legacyLayers, cimLayers []hcsshim.Layer, etw string) {
	stubs := map[string][]hcsshim.Layer{}
	if entries, err := os.ReadDir(legacy); err == nil {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		rec.set("rootfs.legacy_layer.root_entries", names)
	}
	if layout, err := os.ReadFile(filepath.Join(legacy, "layout")); err == nil {
		rec.set("rootfs.legacy_layer.layout", string(layout))
	}
	for _, v := range []struct {
		name          string
		layout, files bool
	}{{"hives-only", false, false}, {"hives-and-empty-files", false, true}, {"hives-and-layout", true, false}, {"hives-layout-and-empty-files", true, true}} {
		stub := filepath.Join(b.dir, "stub", v.name)
		if err := copyTree(filepath.Join(legacy, "Hives"), filepath.Join(stub, "Hives")); err != nil {
			rec.err("rootfs.stub."+v.name, err)
			continue
		}
		if v.files {
			os.MkdirAll(filepath.Join(stub, "Files"), 0o755)
		}
		if v.layout {
			if err := copyFile(filepath.Join(legacy, "layout"), filepath.Join(stub, "layout")); err != nil {
				rec.err("rootfs.stub."+v.name, err)
				continue
			}
		}
		rec.set("rootfs.stub."+v.name+".bytes", dirBytes(stub))
		id, err := hcsshim.NameToGuid(v.name)
		if err != nil {
			rec.err("rootfs.stub."+v.name, err)
			continue
		}
		stubs[v.name] = []hcsshim.Layer{{ID: id.ToString(), Path: stub}}
	}
	if out, err := exec.Command("logman", "query", "providers").CombinedOutput(); err == nil {
		var compute []string
		for _, l := range strings.Split(string(out), "\n") {
			if strings.Contains(strings.ToLower(l), "compute") || strings.Contains(strings.ToLower(l), "wcifs") || strings.Contains(strings.ToLower(l), "container") {
				compute = append(compute, strings.TrimSpace(l))
			}
		}
		rec.set("etw.providers", compute)
	}
	rec.set("rootfs.legacy_layer.bytes", dirBytes(legacy))
	rec.set("rootfs.legacy_layer.hives_bytes", dirBytes(filepath.Join(legacy, "Hives")))
	for _, v := range []struct {
		name   string
		layers []hcsshim.Layer
		wcifs  bool
	}{
		{"activated_vhdx_legacy_layers", legacyLayers, false},
		{"activated_vhdx_cim_layers", cimLayers, false},
		{"activated_vhdx_hives_only_layer", stubs["hives-only"], false},
		{"activated_vhdx_hives_and_empty_files_layer", stubs["hives-and-empty-files"], false},
		{"activated_vhdx_hives_and_layout_layer", stubs["hives-and-layout"], false},
		{"activated_vhdx_hives_layout_and_empty_files_layer", stubs["hives-layout-and-empty-files"], false},
		{"activated_vhdx_wcifs_hives_layout_and_empty_files_layer", stubs["hives-layout-and-empty-files"], true},
		{"activated_vhdx_no_layers", nil, false},
		{"activated_vhdx_wcifs_legacy_layers", legacyLayers, true},
	} {
		key := "rootfs." + v.name
		home := filepath.Join(b.dir, "activated")
		folder := filepath.Join(home, v.name)
		if err := os.MkdirAll(folder, 0o755); err != nil {
			rec.err(key+".setup", err)
			continue
		}
		sandbox := filepath.Join(folder, "sandbox.vhdx")
		if err := vhd.CreateDiffVhd(sandbox, b.base, 1); err != nil {
			rec.err(key+".setup", err)
			continue
		}
		di := hcsshim.DriverInfo{HomeDir: home}
		t := now()
		if err := hcsshim.ActivateLayer(di, v.name); err != nil {
			rec.err(key+".activate", err)
			continue
		}
		rec.ms(key+".activate", since(t))
		if v.wcifs {
			var parents []string
			for _, l := range v.layers {
				parents = append(parents, l.Path)
			}
			if err := hcsshim.PrepareLayer(di, v.name, parents); err != nil {
				rec.err(key+".prepare", err)
				hcsshim.DeactivateLayer(di, v.name)
				continue
			}
		}
		vol, err := hcsshim.GetLayerMountPath(di, v.name)
		if err != nil {
			rec.err(key+".mount_path", err)
		} else {
			root := strings.TrimSuffix(vol, `\`) + `\`
			_, statErr := os.Stat(root + `Windows\System32\cmd.exe`)
			rec.set(key+".image_visible_on_volume", statErr == nil)
			stop := traceStart(rec, etw, v.name)
			runContainer(rec, key, root, folder, v.layers)
			stop()
			m, err := os.ReadFile(root + "marker.txt")
			rec.set(key+".marker_on_volume", fmt.Sprintf("%q %v", m, err))
		}
		if v.wcifs {
			hcsshim.UnprepareLayer(di, v.name)
		}
		hcsshim.DeactivateLayer(di, v.name)
		rec.set(key+".sandbox_bytes", fileSize(sandbox))
	}
}

// traceStart records HCS and file system ETW events into dir/name.etl until
// the returned function stops it and converts the trace to CSV.
func traceStart(rec *recorder, dir, name string) func() {
	providers := filepath.Join(dir, "providers.txt")
	// The TraceLogging provider Microsoft.Windows.HyperV.Compute, and
	// Microsoft-Windows-Kernel-File create, close and operation-end events.
	// Plus the manifest provider Microsoft-Windows-Hyper-V-Compute when the
	// host registers it.
	list := "{" + traceLoggingID("Microsoft.Windows.HyperV.Compute") + "} 0xffffffffffffffff 0xff\r\n" +
		"{EDD08927-9CC4-4E65-B970-C2560FB5C289} 0x10f0 0xff\r\n"
	if g := providerGUID("Microsoft-Windows-Hyper-V-Compute"); g != "" {
		list += g + " 0xffffffffffffffff 0xff\r\n"
	}
	os.WriteFile(providers, []byte(list), 0o644)
	session := "wwv-" + name
	etl := filepath.Join(dir, name+".etl")
	if out, err := exec.Command("logman", "start", session, "-pf", providers, "-o", etl, "-ets", "-bs", "1024", "-nb", "64", "256").CombinedOutput(); err != nil {
		rec.set("etw."+name+".start", fmt.Sprintf("%v: %s", err, out))
		return func() {}
	}
	return func() {
		if out, err := exec.Command("logman", "stop", session, "-ets").CombinedOutput(); err != nil {
			rec.set("etw."+name+".stop", fmt.Sprintf("%v: %s", err, out))
			return
		}
		if out, err := exec.Command("tracerpt", etl, "-o", filepath.Join(dir, name+".csv"), "-of", "CSV", "-y").CombinedOutput(); err != nil {
			rec.set("etw."+name+".tracerpt", fmt.Sprintf("%v: %s", err, out))
		}
	}
}

// copyTree copies the regular files and directories under src to dst.
func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		return copyFile(p, filepath.Join(dst, rel))
	})
}

// traceLoggingID is the provider GUID TraceLogging derives from a provider
// name: SHA-1 over a fixed namespace and the upper-cased UTF-16BE name.
func traceLoggingID(name string) string {
	h := sha1.New()
	h.Write([]byte{0x48, 0x2C, 0x2D, 0xB2, 0xC3, 0x90, 0x47, 0xC8, 0x87, 0xF8, 0x1A, 0x15, 0xBF, 0xC1, 0x30, 0xFB})
	for _, r := range utf16.Encode([]rune(strings.ToUpper(name))) {
		h.Write([]byte{byte(r >> 8), byte(r)})
	}
	sum := h.Sum(nil)
	sum[7] = sum[7]&0x0F | 0x50
	return fmt.Sprintf("%08X-%04X-%04X-%X-%X", binary.LittleEndian.Uint32(sum[0:4]), binary.LittleEndian.Uint16(sum[4:6]), binary.LittleEndian.Uint16(sum[6:8]), sum[8:10], sum[10:16])
}

// providerGUID is the {GUID} logman lists for a registered provider name.
func providerGUID(name string) string {
	out, err := exec.Command("logman", "query", "providers", name).CombinedOutput()
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(out), "\n") {
		if i := strings.Index(l, "{"); i >= 0 && strings.HasPrefix(strings.TrimSpace(l), name) {
			if j := strings.Index(l[i:], "}"); j > 0 {
				return l[i : i+j+1]
			}
		}
	}
	return ""
}
