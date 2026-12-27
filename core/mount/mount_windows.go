/*
   Copyright The containerd Authors.

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
*/

package mount

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"

	"github.com/Microsoft/go-winio/pkg/bindfilter"
	"github.com/Microsoft/go-winio/pkg/etw"
	"github.com/Microsoft/go-winio/vhd"
	"github.com/Microsoft/hcsshim"
	"github.com/Microsoft/hcsshim/computestorage"
	"github.com/containerd/log"
	"golang.org/x/sys/windows"
)

const (
	sourceStreamName = "containerd.io-source"
	// typeStreamName records the type of a mount whose type is not
	// windows-layer.
	typeStreamName = "containerd.io-type"

	// VHDXMountType is the mount of a layer directory of the vhdx
	// snapshotter: Source holds a scratch VHDX whose volume holds the whole
	// image, and the parentLayerPaths option names its parents.
	VHDXMountType = "vhdx"

	vhdxROMountType = "vhdx-ro"
)

type roVHDXEntry struct {
	handle syscall.Handle
	volume string
	refs   int
}

var (
	roVHDXMu  sync.Mutex
	roVHDXMap = make(map[string]*roVHDXEntry)
)

func acquireReadOnlyVHDX(vhdPath string) (string, error) {
	key := strings.ToLower(filepath.Clean(vhdPath))
	roVHDXMu.Lock()
	defer roVHDXMu.Unlock()
	if e, ok := roVHDXMap[key]; ok {
		e.refs++
		return e.volume, nil
	}
	h, err := vhd.OpenVirtualDiskWithParameters(
		vhdPath,
		vhd.VirtualDiskAccessNone,
		vhd.OpenVirtualDiskFlagNone,
		&vhd.OpenVirtualDiskParameters{
			Version:  2,
			Version2: vhd.OpenVersion2{ReadOnly: true},
		},
	)
	if err != nil {
		return "", fmt.Errorf("open read-only vhdx %s: %w", vhdPath, err)
	}
	if err := vhd.AttachVirtualDisk(h, vhd.AttachVirtualDiskFlagReadOnly|vhd.AttachVirtualDiskFlagNoDriveLetter, &vhd.AttachVirtualDiskParameters{Version: 2}); err != nil {
		syscall.CloseHandle(h) //nolint:errcheck
		return "", fmt.Errorf("attach read-only vhdx %s: %w", vhdPath, err)
	}
	volume, err := computestorage.GetLayerVhdMountPath(context.TODO(), windows.Handle(h))
	if err != nil {
		vhd.DetachVirtualDisk(h) //nolint:errcheck
		syscall.CloseHandle(h)   //nolint:errcheck
		return "", fmt.Errorf("volume path for read-only vhdx %s: %w", vhdPath, err)
	}
	roVHDXMap[key] = &roVHDXEntry{handle: h, volume: volume, refs: 1}
	return volume, nil
}

func releaseReadOnlyVHDX(vhdPath string) error {
	key := strings.ToLower(filepath.Clean(vhdPath))
	roVHDXMu.Lock()
	e, ok := roVHDXMap[key]
	if !ok {
		roVHDXMu.Unlock()
		return nil
	}
	e.refs--
	if e.refs > 0 {
		roVHDXMu.Unlock()
		return nil
	}
	delete(roVHDXMap, key)
	roVHDXMu.Unlock()

	err := vhd.DetachVirtualDisk(e.handle)
	if cErr := syscall.CloseHandle(e.handle); err == nil {
		err = cErr
	}
	return err
}

// Mount to the provided target.
func (m *Mount) mount(target string) (retErr error) {
	switch m.Type {
	case "windows-layer":
	case VHDXMountType:
		return m.mountVHDX(target)
	default:
		return fmt.Errorf("invalid windows mount type: '%s'", m.Type)
	}

	home, layerID := filepath.Split(m.Source)

	parentLayerPaths, err := m.GetParentPaths()
	if err != nil {
		return err
	}

	var di = hcsshim.DriverInfo{
		HomeDir: home,
	}

	if err := hcsshim.ActivateLayer(di, layerID); err != nil {
		return fmt.Errorf("failed to activate layer %s: %w", m.Source, err)
	}
	defer func() {
		if retErr != nil {
			if layerErr := hcsshim.DeactivateLayer(di, layerID); layerErr != nil {
				log.G(context.TODO()).WithError(layerErr).Error("failed to deactivate layer during mount failure cleanup")
			}
		}
	}()

	if err := hcsshim.PrepareLayer(di, layerID, parentLayerPaths); err != nil {
		return fmt.Errorf("failed to prepare layer %s: %w", m.Source, err)
	}

	defer func() {
		if retErr != nil {
			if layerErr := hcsshim.UnprepareLayer(di, layerID); layerErr != nil {
				log.G(context.TODO()).WithError(layerErr).Error("failed to unprepare layer during mount failure cleanup")
			}
		}
	}()

	volume, err := hcsshim.GetLayerMountPath(di, layerID)
	if err != nil {
		return fmt.Errorf("failed to get volume path for layer %s: %w", m.Source, err)
	}

	if len(parentLayerPaths) == 0 {
		// this is a base layer. It gets mounted without going through WCIFS. We need to mount the Files
		// folder, not the actual source, or the client may inadvertently remove metadata files.
		volume = filepath.Join(volume, "Files")
		if _, err := os.Stat(volume); err != nil {
			return fmt.Errorf("no Files folder in layer %s", layerID)
		}
	}
	if err := bindfilter.ApplyFileBinding(target, volume, m.ReadOnly()); err != nil {
		return fmt.Errorf("failed to set volume mount path for layer %s: %w", m.Source, err)
	}
	defer func() {
		if retErr != nil {
			if bindErr := bindfilter.RemoveFileBinding(target); bindErr != nil {
				log.G(context.TODO()).WithError(bindErr).Error("failed to remove binding during mount failure cleanup")
			}
		}
	}()

	// Add an Alternate Data Stream to record the layer source.
	// See https://docs.microsoft.com/en-au/archive/blogs/askcore/alternate-data-streams-in-ntfs
	// for details on Alternate Data Streams.
	if err := os.WriteFile(filepath.Clean(target)+":"+sourceStreamName, []byte(m.Source), 0666); err != nil {
		return fmt.Errorf("failed to record source for layer %s: %w", m.Source, err)
	}
	if err := os.Remove(filepath.Clean(target) + ":" + typeStreamName); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("failed to clear the type recorded on %s: %w", target, err)
	}

	return nil
}

// mountVHDX binds the volume of the snapshot's scratch VHDX to target. The
// volume holds the image whole, so it needs no filter over the parents.
func (m *Mount) mountVHDX(target string) (retErr error) {
	stop := traceMountSpan("MountVHDX", etw.StringField("source", m.Source), etw.StringField("target", target), etw.BoolField("readonly", m.ReadOnly()))
	defer func() { stop(retErr) }()
	if m.ReadOnly() {
		layerVHDX := filepath.Join(m.Source, "layer.vhdx")
		if _, err := os.Stat(layerVHDX); err == nil {
			return m.mountVHDXReadOnly(target, layerVHDX)
		}
	}
	home, layerID := filepath.Split(m.Source)
	di := hcsshim.DriverInfo{HomeDir: home}
	if err := hcsshim.ActivateLayer(di, layerID); err != nil {
		return fmt.Errorf("failed to activate layer %s: %w", m.Source, err)
	}
	defer func() {
		if retErr != nil {
			if err := hcsshim.DeactivateLayer(di, layerID); err != nil {
				log.G(context.TODO()).WithError(err).Error("failed to deactivate layer during mount failure cleanup")
			}
		}
	}()
	volume, err := hcsshim.GetLayerMountPath(di, layerID)
	if err != nil {
		return fmt.Errorf("failed to get volume path for layer %s: %w", m.Source, err)
	}
	if err := bindfilter.ApplyFileBinding(target, volume, m.ReadOnly()); err != nil {
		return fmt.Errorf("failed to set volume mount path for layer %s: %w", m.Source, err)
	}
	defer func() {
		if retErr != nil {
			if err := bindfilter.RemoveFileBinding(target); err != nil {
				log.G(context.TODO()).WithError(err).Error("failed to remove binding during mount failure cleanup")
			}
		}
	}()
	if err := os.WriteFile(filepath.Clean(target)+":"+sourceStreamName, []byte(m.Source), 0666); err != nil {
		return fmt.Errorf("failed to record source for layer %s: %w", m.Source, err)
	}
	if err := os.WriteFile(filepath.Clean(target)+":"+typeStreamName, []byte(m.Type), 0666); err != nil {
		return fmt.Errorf("failed to record type for layer %s: %w", m.Source, err)
	}
	return nil
}

// mountVHDXReadOnly attaches a committed layer.vhdx directly read-only
// (refcounted and shared across pods on the node) and binds target to it with
// zero sandbox.vhdx allocation.
func (m *Mount) mountVHDXReadOnly(target, layerVHDX string) (retErr error) {
	volume, err := acquireReadOnlyVHDX(layerVHDX)
	if err != nil {
		return err
	}
	defer func() {
		if retErr != nil {
			if rErr := releaseReadOnlyVHDX(layerVHDX); rErr != nil {
				log.G(context.TODO()).WithError(rErr).Error("failed to release read-only vhdx during mount failure cleanup")
			}
		}
	}()
	if err := bindfilter.ApplyFileBinding(target, volume, true); err != nil {
		return fmt.Errorf("failed to bind read-only vhdx %s: %w", layerVHDX, err)
	}
	defer func() {
		if retErr != nil {
			if bErr := bindfilter.RemoveFileBinding(target); bErr != nil {
				log.G(context.TODO()).WithError(bErr).Error("failed to remove binding during read-only vhdx mount failure cleanup")
			}
		}
	}()
	if err := os.WriteFile(filepath.Clean(target)+":"+sourceStreamName, []byte(layerVHDX), 0666); err != nil {
		return fmt.Errorf("failed to record source for read-only vhdx %s: %w", layerVHDX, err)
	}
	if err := os.WriteFile(filepath.Clean(target)+":"+typeStreamName, []byte(vhdxROMountType), 0666); err != nil {
		return fmt.Errorf("failed to record type for read-only vhdx %s: %w", layerVHDX, err)
	}
	return nil
}

// Mounted reports whether a binding has target as its root. A host restart
// removes bindings and leaves their roots as plain directories.
func Mounted(target string) (bool, error) {
	id, err := fileIdentity(target)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	mappings, err := bindfilter.GetBindMappings(filepath.Dir(filepath.Clean(target)))
	if err != nil {
		return false, fmt.Errorf("failed to list the bindings on the volume of %s: %w", target, err)
	}
	for _, m := range mappings {
		mid, err := fileIdentity(m.MountPoint)
		if err != nil {
			// The root of another binding that is gone is not target.
			continue
		}
		if mid == id {
			return true, nil
		}
	}
	return false, nil
}

type identity struct {
	volume, indexHigh, indexLow uint32
}

// fileIdentity returns the volume and file index of path, which tell two
// names for one directory from two directories.
func fileIdentity(path string) (identity, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return identity{}, err
	}
	h, err := windows.CreateFile(p, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return identity{}, &os.PathError{Op: "open", Path: path, Err: err}
	}
	defer windows.CloseHandle(h) //nolint:errcheck
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return identity{}, &os.PathError{Op: "stat", Path: path, Err: err}
	}
	return identity{fi.VolumeSerialNumber, fi.FileIndexHigh, fi.FileIndexLow}, nil
}

// ParentLayerPathsFlag is the options flag used to represent the JSON encoded
// list of parent layers required to use the layer
const ParentLayerPathsFlag = "parentLayerPaths="

// GetParentPaths of the mount
func (m *Mount) GetParentPaths() ([]string, error) {
	var parentLayerPaths []string
	for _, option := range m.Options {
		if strings.HasPrefix(option, ParentLayerPathsFlag) {
			err := json.Unmarshal([]byte(option[len(ParentLayerPathsFlag):]), &parentLayerPaths)
			if err != nil {
				return nil, fmt.Errorf("failed to unmarshal parent layer paths from mount: %w", err)
			}
		}
	}
	return parentLayerPaths, nil
}

// Unmount the mount at the provided path
func Unmount(mount string, flags int) (retErr error) {
	stop := traceMountSpan("Unmount", etw.StringField("target", mount))
	defer func() { stop(retErr) }()
	mount = filepath.Clean(mount)
	adsFile := mount + ":" + sourceStreamName
	var layerPath string

	if _, err := os.Lstat(adsFile); err == nil {
		layerPathb, err := os.ReadFile(mount + ":" + sourceStreamName)
		if err != nil {
			return fmt.Errorf("failed to retrieve source for layer %s: %w", mount, err)
		}
		layerPath = string(layerPathb)
	}
	var mountType string
	if b, err := os.ReadFile(mount + ":" + typeStreamName); err == nil {
		mountType = string(b)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("failed to retrieve type of layer %s: %w", mount, err)
	}
	if mountType != "" {
		if err := os.Remove(mount + ":" + typeStreamName); err != nil && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, os.ErrPermission) {
			return fmt.Errorf("failed to clear the type recorded on %s: %w", mount, err)
		}
	}

	if err := bindfilter.RemoveFileBinding(mount); err != nil {
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) || errors.Is(err, windows.ERROR_NOT_FOUND) {
			// not a mount point
			return nil
		}
		return fmt.Errorf("removing mount: %w", err)
	}

	if layerPath != "" {
		if mountType == vhdxROMountType {
			if err := releaseReadOnlyVHDX(layerPath); err != nil {
				return fmt.Errorf("failed to release read-only vhdx %s: %w", mount, err)
			}
			return nil
		}
		var (
			home, layerID = filepath.Split(layerPath)
			di            = hcsshim.DriverInfo{
				HomeDir: home,
			}
		)

		if mountType != VHDXMountType {
			if err := hcsshim.UnprepareLayer(di, layerID); err != nil {
				return fmt.Errorf("failed to unprepare layer %s: %w", mount, err)
			}
		}

		if err := hcsshim.DeactivateLayer(di, layerID); err != nil {
			return fmt.Errorf("failed to deactivate layer %s: %w", mount, err)
		}
	}
	return nil
}

// UnmountAll unmounts from the provided path
func UnmountAll(mount string, flags int) error {
	if mount == "" {
		// This isn't an error, per the EINVAL handling in the Linux version
		return nil
	}
	if _, err := os.Stat(mount); os.IsNotExist(err) {
		return nil
	}

	return Unmount(mount, flags)
}

// UnmountRecursive unmounts from the provided path
func UnmountRecursive(mount string, flags int) error {
	return UnmountAll(mount, flags)
}

// CimFS specific constants
const (
	// LayerCimPathFlag is the option flag used to represent the path at which a layer
	// CIM must be stored. This flag only applies if an image layer is being extracted
	// onto the snapshot i.e the snapshot key has an UnpackKeyPrefix. For all other
	// snapshots, this MUST be ignored.
	LayerCimPathFlag = "cimpath="

	// Similar to ParentLayerPathsFlag this is the optinos flag used to represent the JSON encoded list of
	// parent layer CIMs
	ParentLayerCimPathsFlag = "parentCimPaths="

	// string to specify the standard cimfs type of mount
	CimFSMountType string = "CimFS"

	// flag that specifies what kind of a block CIM is being used in the snapshot
	BlockCIMTypeFlag string = "blockCIMType="
	// "file" type of block CIM that will usually be used in snapshots
	BlockCIMTypeFile string = "file"
	// flag that specifies the path of a merged block CIM.
	MergedCIMPathFlag string = "mergedCIMPath="
	// a block CIM snapshotter mount type
	BlockCIMMountType string = "BlockCIM"
	// flag that enables layer integrity for block CIMs
	EnableLayerIntegrityFlag string = "enable_layer_integrity"
	// flag that enables VHD footer for block CIMs
	AppendVHDFooterFlag string = "append_vhd_footer"
)

// getOptionByPrefix finds an option that has the provided prefix, cuts the prefix from
// that option string and return the remaining string. Boolean return is set to true if an
// option is found with the given prefix. It is set to false otherwise.
func getOptionByPrefix(m *Mount, prefix string) (string, bool) {
	for _, option := range m.Options {
		val, found := strings.CutPrefix(option, prefix)
		if found {
			return val, true
		}
	}
	return "", false
}

// gets the paths of the parent cims of this mount
func GetParentCimPaths(m *Mount) ([]string, error) {
	if m.Type != CimFSMountType {
		return nil, fmt.Errorf("invalid mount type: '%s'", m.Type)
	}
	var parentCimPaths []string
	val, found := getOptionByPrefix(m, ParentLayerCimPathsFlag)
	if !found {
		return parentCimPaths, nil
	}
	err := json.Unmarshal([]byte(val), &parentCimPaths)
	return parentCimPaths, err
}

// Only applies to a snapshot created for image extraction, for such a snapshot provides the
// path to a cim in which image layer will be extracted.
func GetCimPath(m *Mount) (string, error) {
	if m.Type != CimFSMountType {
		return "", fmt.Errorf("invalid mount type: '%s'", m.Type)
	}
	cimPath, found := getOptionByPrefix(m, LayerCimPathFlag)
	if !found {
		return "", fmt.Errorf("cim path not found")
	}
	return cimPath, nil

}

// GetEnableLayerIntegrity checks if the enableLayerIntegrity flag is present in mount options
func GetEnableLayerIntegrity(m *Mount) bool {
	return slices.Contains(m.Options, EnableLayerIntegrityFlag)
}

// GetAppendVHDFooter checks if the appendVHDFooter flag is present in mount options
func GetAppendVHDFooter(m *Mount) bool {
	return slices.Contains(m.Options, AppendVHDFooterFlag)
}
