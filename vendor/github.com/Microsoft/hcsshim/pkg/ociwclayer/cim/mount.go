//go:build windows

package cim

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Microsoft/go-winio/pkg/guid"
	"github.com/Microsoft/hcsshim/computestorage"
	hcsschema "github.com/Microsoft/hcsshim/internal/hcs/schema2"
	"github.com/Microsoft/hcsshim/internal/log"
	"github.com/Microsoft/hcsshim/internal/wclayer"
	cimlayer "github.com/Microsoft/hcsshim/internal/wclayer/cim"
	"github.com/Microsoft/hcsshim/pkg/cimfs"
)

// mountStreamName is the alternate data stream on a mount target that records
// what MountScratch or MountReadOnly mounted, so Unmount can undo it.
const mountStreamName = "hcsshim.cim-mount"

type mountRecord struct {
	Volume       string `json:"volume"`
	Scratch      string `json:"scratch,omitempty"`
	ScratchMount string `json:"scratchMount,omitempty"`
}

// ErrNotCimMount is returned by Unmount for a target that MountScratch or
// MountReadOnly did not mount.
var ErrNotCimMount = errors.New("not a CIM layer mount")

// MountScratch mounts a process-isolated container root the way the runhcs
// shim mounts one for a container: the forked layer CIM at topCimPath, the
// scratch layer in scratchPath activated, and UnionFS merging the scratch over
// the CIM contents. It returns the root directory of the mounted volume, a
// \\?\Volume{...}\ path, and records the mount on the directory target for
// Unmount.
//
// The root is not bound into target: on Windows Server 2022, bind filter
// mappings that reach UnionFS scratch or CimFS volumes crash or hang the
// system within tens of mounts.
//
// UnionFS records only the paths deleted in its last session on a scratch, and
// fails to attach again to a scratch without that record. MountScratch and
// Unmount record every path the scratch hides, so that the scratch can be
// mounted again, by MountScratch or for a container.
func MountScratch(ctx context.Context, scratchPath, topCimPath, target string) (root string, err error) {
	cleanup := []func() error{}
	defer func() {
		if err != nil {
			for i := len(cleanup) - 1; i >= 0; i-- {
				if cErr := cleanup[i](); cErr != nil {
					log.G(ctx).WithError(cErr).Warn("undo CIM scratch mount")
				}
			}
		}
	}()

	volume, err := mountCim(topCimPath)
	if err != nil {
		return "", err
	}
	cleanup = append(cleanup, func() error { return cimfs.Unmount(volume) })

	if err := wclayer.ActivateLayer(ctx, scratchPath); err != nil {
		return "", err
	}
	cleanup = append(cleanup, func() error { return wclayer.DeactivateLayer(ctx, scratchPath) })

	mountPath, err := wclayer.GetLayerMountPath(ctx, scratchPath)
	if err != nil {
		return "", err
	}
	if err := cimlayer.WriteUnionState(mountPath, volume); err != nil {
		return "", err
	}
	layerData, err := unionLayerData(volume)
	if err != nil {
		return "", err
	}
	if err := computestorage.AttachOverlayFilter(ctx, mountPath, layerData); err != nil {
		return "", err
	}
	cleanup = append(cleanup, func() error { return computestorage.DetachOverlayFilter(ctx, mountPath, hcsschema.UnionFS) })

	root = strings.TrimSuffix(mountPath, `\`) + `\`
	return root, record(target, mountRecord{Volume: volume, Scratch: scratchPath, ScratchMount: mountPath})
}

// MountReadOnly mounts the forked layer CIM at cimPath, which holds the merged
// view of the layer and all of its parents, and returns the root of its
// contents. It records the mount on the directory target for Unmount.
func MountReadOnly(ctx context.Context, cimPath, target string) (root string, err error) {
	cleanup := []func() error{}
	defer func() {
		if err != nil {
			for i := len(cleanup) - 1; i >= 0; i-- {
				if cErr := cleanup[i](); cErr != nil {
					log.G(ctx).WithError(cErr).Warn("undo CIM read-only mount")
				}
			}
		}
	}()

	volume, err := mountCim(cimPath)
	if err != nil {
		return "", err
	}
	cleanup = append(cleanup, func() error { return cimfs.Unmount(volume) })
	root = filepath.Join(volume, "Files") + `\`
	return root, record(target, mountRecord{Volume: volume})
}

// Root returns the root directory that MountScratch or MountReadOnly returned
// for target, while the mount lasts.
func Root(target string) (string, error) {
	r, err := readRecord(target)
	if err != nil {
		return "", err
	}
	if r.Scratch != "" {
		return strings.TrimSuffix(r.ScratchMount, `\`) + `\`, nil
	}
	return filepath.Join(r.Volume, "Files") + `\`, nil
}

// Unmount undoes MountScratch or MountReadOnly at target. Volumes of the
// mount that are gone are left out.
func Unmount(ctx context.Context, target string) error {
	target = filepath.Clean(target)
	r, err := readRecord(target)
	if err != nil {
		return err
	}
	if r.Scratch != "" {
		if err := computestorage.DetachOverlayFilter(ctx, r.ScratchMount, hcsschema.UnionFS); err != nil {
			if reachable(r.ScratchMount) {
				return err
			}
			log.G(ctx).WithError(err).WithField("scratch", r.Scratch).Info("scratch volume is gone, as after a host restart")
		} else {
			if err := cimlayer.WriteUnionState(r.ScratchMount, r.Volume); err != nil {
				return err
			}
			if err := wclayer.DeactivateLayer(ctx, r.Scratch); err != nil {
				return err
			}
		}
	}
	if err := cimfs.Unmount(r.Volume); err != nil {
		if reachable(r.Volume) {
			return err
		}
		log.G(ctx).WithError(err).WithField("volume", r.Volume).Info("CIM volume is gone, as after a host restart")
	}
	return os.Remove(target + ":" + mountStreamName)
}

// reachable reports whether the volume at path is still mounted. A host
// restart takes down every CIM volume and scratch activation, while the mount
// records on the targets stay.
func reachable(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func mountCim(cimPath string) (string, error) {
	g, err := guid.NewV4()
	if err != nil {
		return "", err
	}
	return cimfs.Mount(cimPath, g, 0)
}

// unionLayerData describes the mounted CIM volume as the UnionFS parent of a
// scratch layer. Container contents are under the CIM's Files directory.
func unionLayerData(volume string) (computestorage.LayerData, error) {
	id, err := cimlayer.LayerID(volume)
	if err != nil {
		return computestorage.LayerData{}, err
	}
	return computestorage.LayerData{
		FilterType: hcsschema.UnionFS,
		Layers:     []hcsschema.Layer{{Id: id, Path: filepath.Join(volume, "Files")}},
	}, nil
}

func readRecord(target string) (mountRecord, error) {
	var r mountRecord
	target = filepath.Clean(target)
	b, err := os.ReadFile(target + ":" + mountStreamName)
	if errors.Is(err, os.ErrNotExist) {
		return r, fmt.Errorf("%s: %w", target, ErrNotCimMount)
	} else if err != nil {
		return r, err
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return r, fmt.Errorf("%s: mount record: %w", target, err)
	}
	return r, nil
}

// record stores r on the directory target, creating it if needed.
func record(target string, r mountRecord) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(target, 0o755); err != nil {
		return err
	}
	return os.WriteFile(filepath.Clean(target)+":"+mountStreamName, b, 0o600)
}
