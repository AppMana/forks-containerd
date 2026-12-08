//go:build windows

package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/Microsoft/go-winio/vhd"
	"github.com/Microsoft/hcsshim/computestorage"
	"golang.org/x/sys/windows"
)

// hostVolume is a dedicated volume holding every file a candidate writes on
// the host, so its counters see only the candidate's I/O.
type hostVolume struct {
	vhdx   string
	handle syscall.Handle
	disk   string
	volume string
	dir    string
	fs     string
}

func setupHostVolume(vhdxPath, dir, fs string) (*hostVolume, error) {
	h, err := vhd.CreateVirtualDisk(vhdxPath, vhd.VirtualDiskAccessNone, vhd.CreateVirtualDiskFlagNone,
		&vhd.CreateVirtualDiskParameters{Version: 2, Version2: vhd.CreateVersion2{MaximumSize: 256 << 30}})
	if err != nil {
		return nil, err
	}
	syscall.CloseHandle(h)
	a, err := attachDisk(vhdxPath, vhd.AttachVirtualDiskFlagPermanentLifetime, false)
	if err != nil {
		return nil, err
	}
	n, err := diskNumber(a.disk)
	if err != nil {
		return nil, err
	}
	vol, err := formatDisk(n, fs)
	if err != nil {
		return nil, err
	}
	if err := setMountPoint(dir, vol); err != nil {
		return nil, fmt.Errorf("mount the host volume at %s: %w", dir, err)
	}
	hv := &hostVolume{vhdx: vhdxPath, handle: a.handle, disk: a.disk, volume: vol, dir: dir, fs: fs}
	if _, err := deviceCounters(hv.disk); err != nil {
		return nil, err
	}
	if _, err := deviceCounters(hv.volume); err != nil {
		return nil, err
	}
	return hv, nil
}

// formatDisk partitions disk n GPT with one partition that it formats fs,
// and returns the volume GUID path.
func formatDisk(n int, fs string) (string, error) {
	format := "-FileSystem " + fs
	if fs == "DevDrive" {
		format = "-DevDrive"
	}
	script := fmt.Sprintf(`$ErrorActionPreference = 'Stop'
Initialize-Disk -Number %[1]d -PartitionStyle GPT
$p = New-Partition -DiskNumber %[1]d -UseMaximumSize
$null = Format-Volume -Partition $p %[2]s -Confirm:$false -Force
(Get-Partition -DiskNumber %[1]d -PartitionNumber $p.PartitionNumber | Get-Volume).Path`, n, format)
	out, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("format disk %d %s: %w: %s", n, fs, err, out)
	}
	lines := strings.Fields(strings.TrimSpace(string(out)))
	if len(lines) == 0 || !strings.HasPrefix(lines[len(lines)-1], `\\?\Volume{`) {
		return "", fmt.Errorf("format disk %d %s: no volume path in %q", n, fs, out)
	}
	return lines[len(lines)-1], nil
}

type attachedDisk struct {
	path   string
	handle syscall.Handle
	disk   string
	volume string
	open   time.Duration
	attach time.Duration
	locate time.Duration
}

// attachDisk opens and attaches a VHDX without a drive letter. With
// findVolume it also waits for the volume through HcsGetLayerVhdMountPath.
func attachDisk(path string, flags vhd.AttachVirtualDiskFlag, findVolume bool) (*attachedDisk, error) {
	return attachDiskCtx(context.Background(), path, flags, findVolume)
}

func attachDiskCtx(ctx context.Context, path string, flags vhd.AttachVirtualDiskFlag, findVolume bool) (*attachedDisk, error) {
	a := &attachedDisk{path: path}
	progress(ctx, "open")
	t := now()
	h, err := vhd.OpenVirtualDiskWithParameters(path, vhd.VirtualDiskAccessNone, vhd.OpenVirtualDiskFlagNone, &vhd.OpenVirtualDiskParameters{Version: 2})
	if err != nil {
		return nil, err
	}
	a.open = since(t)
	progress(ctx, "attach")
	t = now()
	if err := vhd.AttachVirtualDisk(h, flags|vhd.AttachVirtualDiskFlagNoDriveLetter, &vhd.AttachVirtualDiskParameters{Version: 2}); err != nil {
		syscall.CloseHandle(h)
		return nil, err
	}
	a.attach = since(t)
	a.handle = h
	if a.disk, err = vhd.GetVirtualDiskPhysicalPath(h); err != nil {
		a.detach()
		return nil, err
	}
	if findVolume {
		progress(ctx, "volume_path")
		t = now()
		if a.volume, err = computestorage.GetLayerVhdMountPath(context.Background(), windows.Handle(h)); err != nil {
			a.detach()
			return nil, err
		}
		a.locate = since(t)
		if !strings.HasSuffix(a.volume, `\`) {
			a.volume += `\`
		}
	}
	return a, nil
}

func (a *attachedDisk) detach() error {
	err := vhd.DetachVirtualDisk(a.handle)
	syscall.CloseHandle(a.handle)
	return err
}

// detachPath detaches the VHDX at path through a new handle.
func detachPath(path string) error {
	h, err := vhd.OpenVirtualDiskWithParameters(path, vhd.VirtualDiskAccessNone, vhd.OpenVirtualDiskFlagNone, &vhd.OpenVirtualDiskParameters{Version: 2})
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(h)
	return vhd.DetachVirtualDisk(h)
}

// buildBaseVHDX creates a dynamic VHDX, formats it fs (NTFS through
// HcsFormatWritableLayerVhd, as hcsshim formats writable layers; ReFS through
// Format-Volume) and flattens the layers into it.
func buildBaseVHDX(rec *recorder, key, path, fs string, layers []layerSource) error {
	total := now()
	t := now()
	h, err := vhd.CreateVirtualDisk(path, vhd.VirtualDiskAccessNone, vhd.CreateVirtualDiskFlagNone,
		&vhd.CreateVirtualDiskParameters{Version: 2, Version2: vhd.CreateVersion2{MaximumSize: 16 << 30, BlockSizeInBytes: 1 << 20}})
	if err != nil {
		return err
	}
	rec.ms(key+".create", since(t))
	var a *attachedDisk
	t = now()
	if fs == "NTFS" {
		err = computestorage.FormatWritableLayerVhd(context.Background(), windows.Handle(h))
		syscall.CloseHandle(h)
		if err != nil {
			return fmt.Errorf("format %s: %w", path, err)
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
		tl := now()
		if a.volume, err = computestorage.GetLayerVhdMountPath(context.Background(), windows.Handle(a.handle)); err != nil {
			return fmt.Errorf("volume of %s after Format-Volume: %w", path, err)
		}
		a.locate = since(tl)
		if !strings.HasSuffix(a.volume, `\`) {
			a.volume += `\`
		}
	}
	rec.ms(key+".format_attach", since(t))
	for _, l := range layers {
		t = now()
		r, err := l.open()
		if err != nil {
			return err
		}
		n, b, err := extractLayer(r, a.volume)
		r.Close()
		if err != nil {
			return fmt.Errorf("extract %s: %w", l.name, err)
		}
		rec.ms(key+".extract."+l.name, since(t))
		rec.set(key+".extract."+l.name+".entries", n)
		rec.set(key+".extract."+l.name+".file_bytes", b)
	}
	t = now()
	if err := flushVolume(a.volume); err != nil {
		return err
	}
	if err := a.detach(); err != nil {
		return err
	}
	rec.ms(key+".flush_detach", since(t))
	if err := setReadOnly(path); err != nil {
		return err
	}
	rec.ms(key+".total", since(total))
	rec.set(key+".file_bytes", fileSize(path))
	if s, err := virtualDiskSize(path); err == nil {
		rec.set(key+".vhdx", s)
	}
	return nil
}

type layerSource struct {
	name string
	open func() (io.ReadCloser, error)
}

func copyFile(src, dst string) error {
	s, err := os.Open(src)
	if err != nil {
		return err
	}
	defer s.Close()
	d, err := os.OpenFile(dst, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o700)
	if err != nil {
		return err
	}
	if _, err := io.Copy(d, s); err != nil {
		d.Close()
		os.Remove(dst)
		return err
	}
	return d.Close()
}

// hostDir uses dir on the volume that already holds it, with that volume's
// counters, instead of a dedicated host volume.
func hostDir(dir string) (*hostVolume, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	buf := make([]uint16, windows.MAX_PATH)
	if err := windows.GetVolumePathName(windows.StringToUTF16Ptr(dir), &buf[0], uint32(len(buf))); err != nil {
		return nil, fmt.Errorf("volume path of %s: %w", dir, err)
	}
	mountPoint := windows.UTF16ToString(buf)
	if err := windows.GetVolumeNameForVolumeMountPoint(windows.StringToUTF16Ptr(mountPoint), &buf[0], uint32(len(buf))); err != nil {
		return nil, fmt.Errorf("volume name of %s: %w", mountPoint, err)
	}
	volume := windows.UTF16ToString(buf)
	fsName := make([]uint16, windows.MAX_PATH)
	if err := windows.GetVolumeInformation(windows.StringToUTF16Ptr(mountPoint), nil, 0, nil, nil, nil, &fsName[0], uint32(len(fsName))); err != nil {
		return nil, fmt.Errorf("file system of %s: %w", mountPoint, err)
	}
	disk, err := volumeDisk(volume)
	if err != nil {
		return nil, err
	}
	hv := &hostVolume{disk: disk, volume: volume, dir: dir, fs: windows.UTF16ToString(fsName)}
	if _, err := deviceCounters(hv.disk); err != nil {
		return nil, err
	}
	if _, err := deviceCounters(hv.volume); err != nil {
		return nil, err
	}
	return hv, nil
}

// buildChildVHDX creates a differencing VHDX over parent and applies layers
// to its volume, as a snapshotter that keeps one VHDX per layer would.
func buildChildVHDX(rec *recorder, key, path, parent string, layers []layerSource) error {
	total := now()
	t := now()
	if err := vhd.CreateDiffVhd(path, parent, 1); err != nil {
		return err
	}
	rec.ms(key+".create", since(t))
	t = now()
	a, err := attachDisk(path, 0, true)
	if err != nil {
		return err
	}
	rec.ms(key+".attach", since(t))
	for _, l := range layers {
		t = now()
		r, err := l.open()
		if err != nil {
			return err
		}
		n, b, err := extractLayer(r, a.volume)
		r.Close()
		if err != nil {
			return fmt.Errorf("extract %s: %w", l.name, err)
		}
		rec.ms(key+".extract."+l.name, since(t))
		rec.set(key+".extract."+l.name+".entries", n)
		rec.set(key+".extract."+l.name+".file_bytes", b)
	}
	t = now()
	if err := flushVolume(a.volume); err != nil {
		return err
	}
	if err := a.detach(); err != nil {
		return err
	}
	rec.ms(key+".flush_detach", since(t))
	if err := setReadOnly(path); err != nil {
		return err
	}
	rec.ms(key+".total", since(total))
	rec.set(key+".file_bytes", fileSize(path))
	return nil
}
