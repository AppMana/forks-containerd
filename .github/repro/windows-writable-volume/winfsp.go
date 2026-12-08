//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Microsoft/hcsshim"
	"github.com/Microsoft/hcsshim/computestorage"
	"github.com/Microsoft/hcsshim/pkg/ociwclayer"
	"golang.org/x/sys/windows"
)

// runWinFsp asks whether HCS takes a WinFsp file system as a container root
// or as a mapped directory, using the memfs file system WinFsp ships, and
// how much a user mode file system costs per read.
func runWinFsp(ctx context.Context, c config, rec *recorder) error {
	host, err := setup(c, rec, "NTFS")
	if err != nil {
		return err
	}
	s := &session{rec: rec, host: host, readTime: c.readTime}
	memfs := filepath.Join(os.Getenv("ProgramFiles(x86)"), "WinFsp", "bin", "memfs-x64.exe")
	const drive = `W:`
	cmd := exec.Command(memfs, "-i", "-F", "NTFS", "-n", "1000000", "-s", "4294967296",
		"-S", "O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;WD)", "-m", `\\.\`+drive)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start memfs: %w", err)
	}
	defer cmd.Process.Kill()
	root := drive + `\`
	deadline := time.Now().Add(30 * time.Second)
	for {
		if _, err := os.Stat(root); err == nil {
			break
		}
		if time.Now().After(deadline) {
			return errors.New("memfs did not mount")
		}
		time.Sleep(200 * time.Millisecond)
	}
	buf := make([]uint16, windows.MAX_PATH)
	vol := ""
	if err := windows.GetVolumeNameForVolumeMountPoint(windows.StringToUTF16Ptr(root), &buf[0], uint32(len(buf))); err != nil {
		rec.err("winfsp.volume_guid", err)
	} else {
		vol = windows.UTF16ToString(buf)
		rec.set("winfsp.volume_guid", vol)
	}
	rec.set("winfsp.fs", volumeFS(root))
	if out, err := exec.Command("fltmc", "volumes").CombinedOutput(); err == nil {
		rec.set("winfsp.fltmc_volumes", string(out))
	}

	// The image, extracted with security descriptors, attributes, streams and
	// reparse points. memfs has no hard links, so linked files are copied.
	t := now()
	r, err := openGzip(c.layer)
	if err != nil {
		return err
	}
	copyUnlinkable = true
	n, b, err := extractLayer(r, root)
	copyUnlinkable = false
	r.Close()
	rec.set("winfsp.extract.hard_links_copied", linksCopied)
	rec.ms("winfsp.extract", since(t))
	rec.set("winfsp.extract.entries", n)
	rec.set("winfsp.extract.bytes", b)
	if err != nil {
		rec.err("winfsp.extract.error", err)
	}
	stub := filepath.Join(host.dir, "stub")
	for _, d := range []string{filepath.Join(stub, "Hives"), filepath.Join(stub, "Files")} {
		os.MkdirAll(d, 0o755)
	}
	for _, hv := range chainHives {
		if err := copyFile(root+`Windows\System32\config\`+hv.config, filepath.Join(stub, "Hives", hv.base)); err != nil {
			rec.err("winfsp.stub", err)
		}
	}
	os.WriteFile(filepath.Join(stub, "layout"), []byte("vhd-with-hives\n"), 0o644)
	id, _ := hcsshim.NameToGuid("winfsp-stub")
	stubLayers := []hcsshim.Layer{{ID: id.ToString(), Path: stub}}

	if vol != "" {
		runContainerCmds(rec, "winfsp.root_no_filter", vol, "", stubLayers, rootfsCommands)
		for _, f := range []string{"UnionFS", "WCIFS"} {
			ld := computestorage.LayerData{Layers: []computestorage.Layer{{Id: id.ToString(), Path: filepath.Join(stub, "Files")}}}
			if f == "UnionFS" {
				ld.FilterType = "UnionFS"
			} else {
				ld.FilterType = "WCIFS"
				ld.Layers[0].Path = stub
			}
			key := "winfsp.root_" + strings.ToLower(f)
			err := computestorage.AttachOverlayFilter(ctx, vol, ld)
			rec.err(key+".attach_filter", err)
			if err != nil {
				continue
			}
			if out, err := exec.Command("fltmc", "instances", "-v", drive).CombinedOutput(); err == nil {
				rec.set(key+".fltmc_instances", string(out))
			}
			runContainerCmds(rec, key, vol, "", stubLayers, rootfsCommands)
			rec.err(key+".detach_filter", computestorage.DetachOverlayFilter(ctx, vol, ld.FilterType))
		}
	}

	// A WinFsp directory mapped into a container whose root is WCIFS over a
	// legacy layer, as CRI maps volumes.
	legacy := filepath.Join(host.dir, "legacy", "nanoserver")
	r, err = openGzip(c.layer)
	if err != nil {
		return err
	}
	_, err = ociwclayer.ImportLayerFromTar(ctx, r, legacy, nil)
	r.Close()
	if err != nil {
		return fmt.Errorf("import the legacy layer: %w", err)
	}
	lid, _ := hcsshim.NameToGuid("nanoserver")
	di := hcsshim.DriverInfo{HomeDir: filepath.Join(host.dir, "wcifs")}
	os.MkdirAll(di.HomeDir, 0o755)
	if err := hcsshim.CreateScratchLayer(di, "scratch", "", []string{legacy}); err != nil {
		return err
	}
	if err := hcsshim.ActivateLayer(di, "scratch"); err != nil {
		return err
	}
	defer hcsshim.DeactivateLayer(di, "scratch")
	if err := hcsshim.PrepareLayer(di, "scratch", []string{legacy}); err != nil {
		return err
	}
	defer hcsshim.UnprepareLayer(di, "scratch")
	mp, err := hcsshim.GetLayerMountPath(di, "scratch")
	if err != nil {
		return err
	}
	imgvol := root + `imgvol`
	os.MkdirAll(imgvol, 0o755)
	os.WriteFile(imgvol+`\from-host.txt`, []byte("from the winfsp volume"), 0o644)
	runMapped(rec, "winfsp.mapped_dir", strings.TrimSuffix(mp, `\`), filepath.Join(di.HomeDir, "scratch"),
		[]hcsshim.Layer{{ID: lid.ToString(), Path: legacy}}, imgvol)
	got, err := os.ReadFile(imgvol + `\from-container.txt`)
	rec.set("winfsp.mapped_dir.container_write_on_host", fmt.Sprintf("%q %v", got, err))

	// Reads through the user mode file system against the runner volume.
	for _, v := range []struct{ name, dir string }{{"winfsp_memfs", root}, {"host_ntfs", host.dir + `\`}} {
		f := v.dir + "read.bin"
		if err := writeRandom(f, 1<<30); err != nil {
			rec.err("winfsp.read."+v.name, err)
			continue
		}
		if err := s.readTests("winfsp.read."+v.name, f); err != nil {
			rec.err("winfsp.read."+v.name, err)
		}
		os.Remove(f)
	}
	return nil
}

func writeRandom(path string, size int64) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if _, err := io.CopyN(f, rand.NewChaCha8(dataSeed), size); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func runMapped(rec *recorder, key, volume, layerFolder string, layers []hcsshim.Layer, hostDir string) {
	id := strings.ReplaceAll(key, ".", "-")
	ctr, err := hcsshim.CreateContainer(id, &hcsshim.ContainerConfig{
		SystemType:                  "Container",
		Name:                        id,
		Owner:                       "windows-writable-volume",
		VolumePath:                  volume,
		LayerFolderPath:             layerFolder,
		Layers:                      layers,
		HostName:                    "bench",
		MappedDirectories:           []hcsshim.MappedDir{{HostPath: hostDir, ContainerPath: `C:\imgvol`}},
		TerminateOnLastHandleClosed: true,
	})
	rec.err(key+".create", err)
	if err != nil {
		return
	}
	defer ctr.Close()
	err = ctr.Start()
	rec.err(key+".start", err)
	if err != nil {
		return
	}
	for i, cmd := range []string{`cmd /c type C:\imgvol\from-host.txt`, `cmd /c echo from-container> C:\imgvol\from-container.txt`, `cmd /c dir C:\imgvol`} {
		out, code, err := runProcess(ctr, cmd)
		rec.set(fmt.Sprintf("%s.cmd%d", key, i), map[string]any{"command": cmd, "exit": code, "output": out, "error": fmt.Sprint(err)})
	}
	if err := ctr.Terminate(); hcsshim.IsPending(err) {
		ctr.WaitTimeout(2 * time.Minute)
	}
}
