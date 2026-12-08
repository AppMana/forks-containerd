//go:build windows

package vhdx

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/Microsoft/hcsshim/internal/wclayer"
	"github.com/Microsoft/hcsshim/internal/winapi"
	"github.com/Microsoft/hcsshim/osversion"
)

const (
	layoutName = "layout"
	// layoutContents tells HCS that the layer's registry hives are the ones
	// under Hives, as the CIM layer writer marks a base layer.
	layoutContents = "vhd-with-hives\n"
	// sandboxStatePath is where HCS keeps a container's state in its scratch
	// volume, with the container's registry changes under Hives.
	sandboxStatePath = "WcSandboxState"
	// filesDir is the directory of an image layer's files, at the root of
	// the layer's volume, and the empty directory of a layer directory.
	filesDir = "Files"
	// configPath is where a base layer's volume holds its hive files.
	configPath = `Windows\System32\config`
)

type hive struct {
	// name is the hive file under Windows\System32\config.
	name string
	// base is the hive merged up to a layer, in the layer's Hives.
	base string
	// delta is the layer's changes to the hive, in an image layer's Hives.
	delta string
	// sandboxDelta is a container's changes to the hive, in its scratch
	// volume's WcSandboxState\Hives.
	sandboxDelta string
}

var hives = []hive{
	{"SYSTEM", "SYSTEM_BASE", "SYSTEM_DELTA", "System_Delta"},
	{"SOFTWARE", "SOFTWARE_BASE", "SOFTWARE_DELTA", "Software_Delta"},
	{"SAM", "SAM_BASE", "SAM_DELTA", "Sam_Delta"},
	{"SECURITY", "SECURITY_BASE", "SECURITY_DELTA", "Security_Delta"},
	{"DEFAULT", "DEFAULTUSER_BASE", "DEFAULTUSER_DELTA", "DefaultUser_Delta"},
}

func exists(path string) (bool, error) {
	_, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// mergeHive merges the delta hives onto the hive at basePath, in order, and
// saves the result at mergedPath.
func mergeHive(basePath string, deltaPaths []string, mergedPath string) (err error) {
	paths := append([]string{basePath}, deltaPaths...)
	handles := make([]winapi.ORHKey, 0, len(paths))
	defer func() {
		for _, h := range handles {
			if cErr := winapi.ORCloseHive(h); cErr != nil && err == nil {
				err = fmt.Errorf("close hive: %w", cErr)
			}
		}
	}()
	for _, p := range paths {
		var h winapi.ORHKey
		if err := winapi.OROpenHive(p, &h); err != nil {
			return fmt.Errorf("open hive %s: %w", p, err)
		}
		handles = append(handles, h)
	}
	var merged winapi.ORHKey
	if err := winapi.ORMergeHives(handles, &merged); err != nil {
		return fmt.Errorf("merge hives onto %s: %w", basePath, err)
	}
	defer func() {
		if cErr := winapi.ORCloseHive(merged); cErr != nil && err == nil {
			err = fmt.Errorf("close merged hive: %w", cErr)
		}
	}()
	v := osversion.Get()
	if err := winapi.ORSaveHive(merged, mergedPath, uint32(v.MajorVersion), uint32(v.MinorVersion)); err != nil {
		return fmt.Errorf("save hive %s: %w", mergedPath, err)
	}
	return nil
}

func copyFile(src, dst string) (err error) {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	defer func() {
		if cErr := out.Close(); cErr != nil && err == nil {
			err = cErr
		}
	}()
	_, err = io.Copy(out, in)
	return err
}

// finishLayerDir writes the hives of the layer in layerPath, merged up to
// the layer, under its Hives, and the layout file and empty Files that make
// layerPath a layer HCS puts WCIFS over a scratch with.
//
// A layer's hives start from its parent's, or with no parent from the hive
// files under Windows\System32\config in volume. Its own image layer delta
// hives, already under its Hives, merge on next, then the container deltas a
// scratch volume keeps under WcSandboxState\Hives. A hive with nothing to
// merge is a hard link to the parent's. A layer with no parent and no hive
// files, which is not a Windows image, gets no hives.
func finishLayerDir(layerPath string, parentLayerPaths []string, volume string) error {
	hivesDir := filepath.Join(layerPath, wclayer.HivesPath)
	if err := os.MkdirAll(hivesDir, 0o755); err != nil {
		return err
	}
	for _, hv := range hives {
		var start string
		if len(parentLayerPaths) > 0 {
			start = filepath.Join(parentLayerPaths[0], wclayer.HivesPath, hv.base)
		} else {
			start = filepath.Join(volume, configPath, hv.name)
		}
		ok, err := exists(start)
		if err != nil {
			return err
		}
		if !ok {
			if len(parentLayerPaths) > 0 {
				return fmt.Errorf("parent layer %s has no hive %s", parentLayerPaths[0], hv.base)
			}
			continue
		}
		var deltas []string
		for _, d := range []string{
			filepath.Join(hivesDir, hv.delta),
			filepath.Join(volume, sandboxStatePath, wclayer.HivesPath, hv.sandboxDelta),
		} {
			ok, err := exists(d)
			if err != nil {
				return err
			}
			if ok {
				deltas = append(deltas, d)
			}
		}
		dst := filepath.Join(hivesDir, hv.base)
		switch {
		case len(deltas) > 0:
			err = mergeHive(start, deltas, dst)
		case len(parentLayerPaths) > 0:
			err = os.Link(start, dst)
		default:
			err = copyFile(start, dst)
		}
		if err != nil {
			return fmt.Errorf("hive %s of %s: %w", hv.base, layerPath, err)
		}
	}
	if err := os.WriteFile(filepath.Join(layerPath, layoutName), []byte(layoutContents), 0o644); err != nil {
		return err
	}
	return os.MkdirAll(filepath.Join(layerPath, filesDir), 0o755)
}
