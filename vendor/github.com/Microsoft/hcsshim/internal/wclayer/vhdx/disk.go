//go:build windows

// Package vhdx writes Windows container image layers as a chain of
// differencing VHDXs. Each layer's VHDX is a child of its parent layer's, so
// the volume of a layer holds the whole image up to that layer and a
// container scratch is one more child. Next to its VHDX a layer directory
// holds what HCS reads outside the volume: the registry hives merged up to
// the layer under Hives, the layout file and an empty Files directory, which
// make the directory the one layer HCS puts WCIFS over the scratch with.
package vhdx

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/Microsoft/go-winio/vhd"
	"golang.org/x/sys/windows"

	"github.com/Microsoft/hcsshim/computestorage"
	"github.com/Microsoft/hcsshim/internal/wclayer"
)

const (
	// LayerVHDXName is the VHDX of a committed layer.
	LayerVHDXName = "layer.vhdx"
	// ScratchVHDXName is the VHDX of a writable layer. HCS activates the
	// VHDX of this name in a layer directory.
	ScratchVHDXName = "sandbox.vhdx"

	// DefaultSizeInBytes is the size of a base layer's disk, and so of every
	// VHDX in its chain unless a scratch asks for more: the size of the
	// scratch the windows snapshotter makes from a base layer's blank.vhdx.
	DefaultSizeInBytes uint64 = 20 << 30

	// blockSizeInBytes is the block size of every VHDX in a chain, the unit
	// a child copies from its parent on its first write to a block.
	blockSizeInBytes = 1 << 20
)

// createBase makes a dynamic VHDX of size bytes at path and formats it as
// HCS formats a writable layer.
func createBase(ctx context.Context, path string, size uint64) (err error) {
	h, err := vhd.CreateVirtualDisk(path, vhd.VirtualDiskAccessNone, vhd.CreateVirtualDiskFlagNone,
		&vhd.CreateVirtualDiskParameters{
			Version:  2,
			Version2: vhd.CreateVersion2{MaximumSize: size, BlockSizeInBytes: blockSizeInBytes},
		})
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	defer func() {
		syscall.CloseHandle(h) //nolint:errcheck
		if err != nil {
			os.Remove(path)
		}
	}()
	if err := computestorage.FormatWritableLayerVhd(ctx, windows.Handle(h)); err != nil {
		return fmt.Errorf("format %s: %w", path, err)
	}
	return nil
}

// createChild makes a differencing VHDX at path over parent.
func createChild(path, parent string) error {
	if err := vhd.CreateDiffVhd(path, parent, blockSizeInBytes>>20); err != nil {
		return fmt.Errorf("create %s over %s: %w", path, parent, err)
	}
	return nil
}

// attached is a VHDX attached to the host with no drive letter, for as long
// as its handle is open.
type attached struct {
	handle syscall.Handle
	// volume is the volume's \\?\Volume{...}\ path.
	volume string
}

func attach(ctx context.Context, path string) (*attached, error) {
	h, err := vhd.OpenVirtualDiskWithParameters(path, vhd.VirtualDiskAccessNone, vhd.OpenVirtualDiskFlagNone, &vhd.OpenVirtualDiskParameters{Version: 2})
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	if err := vhd.AttachVirtualDisk(h, vhd.AttachVirtualDiskFlagNoDriveLetter, &vhd.AttachVirtualDiskParameters{Version: 2}); err != nil {
		syscall.CloseHandle(h) //nolint:errcheck
		return nil, fmt.Errorf("attach %s: %w", path, err)
	}
	a := &attached{handle: h}
	v, err := computestorage.GetLayerVhdMountPath(ctx, windows.Handle(h))
	if err != nil {
		a.detach() //nolint:errcheck
		return nil, fmt.Errorf("volume of %s: %w", path, err)
	}
	if !strings.HasSuffix(v, `\`) {
		v += `\`
	}
	a.volume = v
	return a, nil
}

// detach flushes the volume and detaches the disk.
func (a *attached) detach() error {
	var errs []error
	if a.volume != "" {
		if err := flushVolume(a.volume); err != nil {
			errs = append(errs, err)
		}
	}
	if err := vhd.DetachVirtualDisk(a.handle); err != nil {
		errs = append(errs, err)
	}
	if err := syscall.CloseHandle(a.handle); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func flushVolume(volume string) error {
	p, err := windows.UTF16PtrFromString(strings.TrimSuffix(volume, `\`))
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return fmt.Errorf("open volume %s: %w", volume, err)
	}
	defer windows.CloseHandle(h) //nolint:errcheck
	if err := windows.FlushFileBuffers(h); err != nil {
		return fmt.Errorf("flush volume %s: %w", volume, err)
	}
	return nil
}

// LayerVHDX is the VHDX of the committed layer in layerPath.
func LayerVHDX(layerPath string) string { return filepath.Join(layerPath, LayerVHDXName) }

// ScratchVHDX is the VHDX of the writable layer in layerPath.
func ScratchVHDX(layerPath string) string { return filepath.Join(layerPath, ScratchVHDXName) }

// CreateScratch makes the writable VHDX of scratchPath: a new formatted VHDX
// with no parents, otherwise a child of the top parent layer's VHDX. A size
// larger than the chain's expands the scratch and its volume.
func CreateScratch(ctx context.Context, scratchPath string, parentLayerPaths []string, sizeInBytes uint64) (err error) {
	if err := os.MkdirAll(scratchPath, 0o700); err != nil {
		return err
	}
	path := ScratchVHDX(scratchPath)
	if len(parentLayerPaths) == 0 {
		size := DefaultSizeInBytes
		if sizeInBytes > size {
			size = sizeInBytes
		}
		return createBase(ctx, path, size)
	}
	if err := createChild(path, LayerVHDX(parentLayerPaths[0])); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			os.Remove(path)
		}
	}()
	if sizeInBytes == 0 {
		return nil
	}
	return expand(ctx, path, sizeInBytes)
}

// expand grows the scratch VHDX at path and its volume to size bytes, as the
// windows snapshotter grows a scratch.
func expand(ctx context.Context, path string, size uint64) error {
	if err := wclayer.ExpandScratchSize(ctx, filepath.Dir(path), size); err != nil {
		return fmt.Errorf("expand %s to %d bytes: %w", path, size, err)
	}
	return nil
}
