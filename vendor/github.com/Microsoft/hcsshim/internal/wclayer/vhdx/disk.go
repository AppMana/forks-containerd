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
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"github.com/Microsoft/go-winio/pkg/etw"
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

	// DefaultSizeInBytes is the default virtual size of a base layer's dynamic
	// VHDX, and so of every VHDX in its chain unless a scratch asks for more.
	// A 256 GiB dynamic VHDX with 1 MiB blocks only uses ~2 MiB of BAT metadata
	// on disk while avoiding early ENOSPC on large image volumes and caches.
	DefaultSizeInBytes uint64 = 256 << 30

	// blockSizeInBytes is the block size of every VHDX in a chain, the unit
	// a child copies from its parent on its first write to a block.
	blockSizeInBytes = 1 << 20

	getVirtualDiskInfoSize            uint32 = 1
	getVirtualDiskInfoProviderSubtype uint32 = 7
	virtualDiskSubtypeDifferencing    uint32 = 4
)

var (
	modvirtdisk                 = windows.NewLazySystemDLL("virtdisk.dll")
	procGetVirtualDiskInfo      = modvirtdisk.NewProc("GetVirtualDiskInformation")
)

type getVirtualDiskInfoBuf struct {
	version uint32
	_       [4]byte
	data    [24]byte
}

// ScratchOptions configures how CreateScratchWithOptions creates a writable VHDX.
type ScratchOptions struct {
	// SizeInBytes is the minimum virtual disk size of the scratch. Zero uses
	// DefaultSizeInBytes for a base disk and keeps the parent's size for a child.
	SizeInBytes uint64
	// MaxChainDepth bounds the number of differencing VHDX hops above a
	// standalone base VHDX. When positive and the parent chain already has
	// at least MaxChainDepth differencing hops, the scratch is created as a
	// standalone dynamic VHDX flattened from the top parent via SourcePath
	// (resetting depth to 0). Zero disables flattening.
	MaxChainDepth int
}

// createBase makes a dynamic VHDX of size bytes at path and formats it as
// HCS formats a writable layer.
func createBase(ctx context.Context, path string, size uint64) (err error) {
	stop := traceSpan("CreateBase", etw.StringField("path", path), etw.Uint64Field("size_bytes", size))
	defer func() { stop(err) }()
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
func createChild(path, parent string) (err error) {
	stop := traceSpan("CreateChild", etw.StringField("path", path), etw.StringField("parent", parent))
	defer func() { stop(err) }()
	if err := vhd.CreateDiffVhd(path, parent, blockSizeInBytes>>20); err != nil {
		return fmt.Errorf("create %s over %s: %w", path, parent, err)
	}
	return nil
}

// createFlattened creates a standalone dynamic VHDX at path populated with the
// merged block contents of source (which may itself be a differencing chain),
// resetting the chain depth to 0 while preserving the NTFS volume intact.
func createFlattened(path, source string) (err error) {
	stop := traceSpan("CreateFlattened", etw.StringField("path", path), etw.StringField("source", source))
	defer func() { stop(err) }()
	srcPtr, err := windows.UTF16PtrFromString(source)
	if err != nil {
		return fmt.Errorf("source path %s: %w", source, err)
	}
	params := &vhd.CreateVirtualDiskParameters{
		Version: 2,
		Version2: vhd.CreateVersion2{
			SourcePath:       srcPtr,
			BlockSizeInBytes: blockSizeInBytes,
			OpenFlags:        uint32(vhd.OpenVirtualDiskFlagCachedIO),
		},
	}
	h, err := vhd.CreateVirtualDisk(path, vhd.VirtualDiskAccessNone, vhd.CreateVirtualDiskFlagNone, params)
	if err != nil {
		return fmt.Errorf("flatten %s from %s: %w", path, source, err)
	}
	if err := syscall.CloseHandle(h); err != nil {
		os.Remove(path)
		return fmt.Errorf("close flattened %s: %w", path, err)
	}
	return nil
}

func queryVirtualDiskInfo(path string, version uint32) (getVirtualDiskInfoBuf, error) {
	params := &vhd.OpenVirtualDiskParameters{
		Version: 2,
		Version2: vhd.OpenVersion2{
			GetInfoOnly: true,
			ReadOnly:    true,
		},
	}
	h, err := vhd.OpenVirtualDiskWithParameters(path, vhd.VirtualDiskAccessNone, vhd.OpenVirtualDiskFlagNoParents, params)
	if err != nil {
		return getVirtualDiskInfoBuf{}, fmt.Errorf("open %s for info: %w", path, err)
	}
	defer syscall.CloseHandle(h) //nolint:errcheck

	info := getVirtualDiskInfoBuf{version: version}
	bufSize := uint32(unsafe.Sizeof(info))
	var sizeUsed uint32
	r0, _, _ := procGetVirtualDiskInfo.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(&bufSize)),
		uintptr(unsafe.Pointer(&info)),
		uintptr(unsafe.Pointer(&sizeUsed)),
	)
	if r0 != 0 {
		return getVirtualDiskInfoBuf{}, fmt.Errorf("GetVirtualDiskInformation(%d) on %s: %w", version, path, syscall.Errno(r0))
	}
	return info, nil
}

func virtualDiskSize(path string) (uint64, error) {
	info, err := queryVirtualDiskInfo(path, getVirtualDiskInfoSize)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint64(info.data[0:8]), nil
}

func virtualDiskIsDifferencing(path string) (bool, error) {
	info, err := queryVirtualDiskInfo(path, getVirtualDiskInfoProviderSubtype)
	if err != nil {
		return false, err
	}
	return binary.LittleEndian.Uint32(info.data[0:4]) == virtualDiskSubtypeDifferencing, nil
}

// ChainDepth returns the number of differencing VHDX hops starting at
// parentLayerPaths[0] (highest first), stopping as soon as a standalone VHDX
// is encountered or limit (when > 0) is reached.
func ChainDepth(parentLayerPaths []string, limit int) (int, error) {
	depth := 0
	for _, parentDir := range parentLayerPaths {
		if limit > 0 && depth >= limit {
			return depth, nil
		}
		isDiff, err := virtualDiskIsDifferencing(LayerVHDX(parentDir))
		if err != nil {
			return 0, err
		}
		if !isDiff {
			return depth, nil
		}
		depth++
	}
	return depth, nil
}

// attached is a VHDX attached to the host with no drive letter, for as long
// as its handle is open.
type attached struct {
	handle syscall.Handle
	// volume is the volume's \\?\Volume{...}\ path.
	volume string
}

func attach(ctx context.Context, path string) (_ *attached, err error) {
	stop := traceSpan("Attach", etw.StringField("path", path))
	defer func() { stop(err) }()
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
func (a *attached) detach() (err error) {
	stop := traceSpan("Detach", etw.StringField("volume", a.volume))
	defer func() { stop(err) }()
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

func flushVolume(volume string) (err error) {
	stop := traceSpan("FlushVolume", etw.StringField("volume", volume))
	defer func() { stop(err) }()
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
func CreateScratch(ctx context.Context, scratchPath string, parentLayerPaths []string, sizeInBytes uint64) error {
	return CreateScratchWithOptions(ctx, scratchPath, parentLayerPaths, ScratchOptions{SizeInBytes: sizeInBytes})
}

// CreateScratchWithOptions makes the writable VHDX of scratchPath using opts.
// When len(parentLayerPaths) == 0, it creates a new formatted dynamic VHDX of
// opts.SizeInBytes (or DefaultSizeInBytes when zero). Otherwise it creates a
// differencing VHDX over parentLayerPaths[0], or flattens parentLayerPaths[0]
// into a standalone dynamic VHDX when opts.MaxChainDepth > 0 and the parent
// chain already has at least opts.MaxChainDepth differencing hops. If
// opts.SizeInBytes exceeds the resulting disk's virtual size, it expands the
// scratch and its volume.
func CreateScratchWithOptions(ctx context.Context, scratchPath string, parentLayerPaths []string, opts ScratchOptions) (err error) {
	stop := traceSpan("CreateScratch", etw.StringField("path", scratchPath), etw.IntField("parents", len(parentLayerPaths)), etw.Uint64Field("size_bytes", opts.SizeInBytes), etw.IntField("max_chain_depth", opts.MaxChainDepth))
	defer func() { stop(err) }()
	if err := os.MkdirAll(scratchPath, 0o700); err != nil {
		return err
	}
	path := ScratchVHDX(scratchPath)
	if len(parentLayerPaths) == 0 {
		size := DefaultSizeInBytes
		if opts.SizeInBytes > 0 {
			size = opts.SizeInBytes
		}
		return createBase(ctx, path, size)
	}
	parentVHDX := LayerVHDX(parentLayerPaths[0])
	flatten := false
	if opts.MaxChainDepth > 0 {
		depth, err := ChainDepth(parentLayerPaths, opts.MaxChainDepth)
		if err != nil {
			return err
		}
		flatten = depth >= opts.MaxChainDepth
	}
	if flatten {
		if err := createFlattened(path, parentVHDX); err != nil {
			return err
		}
	} else {
		if err := createChild(path, parentVHDX); err != nil {
			return err
		}
	}
	defer func() {
		if err != nil {
			os.Remove(path)
		}
	}()
	if opts.SizeInBytes == 0 {
		return nil
	}
	curSize, err := virtualDiskSize(path)
	if err != nil {
		return err
	}
	if opts.SizeInBytes <= curSize {
		return nil
	}
	return expand(ctx, path, opts.SizeInBytes)
}

// expand grows the scratch VHDX at path and its volume to size bytes, as the
// windows snapshotter grows a scratch.
func expand(ctx context.Context, path string, size uint64) error {
	if err := wclayer.ExpandScratchSize(ctx, filepath.Dir(path), size); err != nil {
		return fmt.Errorf("expand %s to %d bytes: %w", path, size, err)
	}
	return nil
}
