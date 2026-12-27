//go:build windows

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

// Package vhdx is a snapshotter that keeps Windows container layers as a
// chain of differencing VHDXs, as overlayfs keeps Linux layers as a stack of
// directories: a committed snapshot's VHDX is a child of its parent's, so its
// volume holds the image up to it, and an active or view snapshot is one more
// child that copies a block from its parents on its first write to it. Every
// snapshot is a layer directory: its VHDX, its registry hives merged up to
// it, the layout file and an empty Files, which make the top layer directory
// the one layer HCS puts WCIFS over a container scratch with.
package vhdx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/Microsoft/hcsshim"
	ocivhdx "github.com/Microsoft/hcsshim/pkg/ociwclayer/vhdx"
	"github.com/containerd/errdefs"
	"github.com/containerd/log"
	"github.com/containerd/platforms"
	"github.com/containerd/plugin"
	"github.com/containerd/plugin/registry"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/containerd/v2/core/snapshots/storage"
	"github.com/containerd/containerd/v2/plugins"
	"github.com/containerd/containerd/v2/plugins/snapshots/windows"
)

// MountType is the type of the mounts of this snapshotter: the Source is the
// snapshot's layer directory, holding its scratch VHDX, and the
// parentLayerPaths option names its parent layer directories highest first.
const MountType = mount.VHDXMountType

// DefaultMaxChainDepth caps the number of differencing VHDX hops above a
// standalone dynamic VHDX. Unpacked layers flatten when their parent chain
// reaches DefaultMaxChainDepth-1 so container scratches stay at or below
// DefaultMaxChainDepth without copying blocks on pod startup.
const DefaultMaxChainDepth = 8

// Config configures the vhdx snapshotter plugin.
type Config struct {
	RootPath           string `toml:"root_path"`
	DefaultSizeInBytes uint64 `toml:"default_size_in_bytes"`
	MaxChainDepth      *int   `toml:"max_chain_depth"`
}

func init() {
	registry.Register(&plugin.Registration{
		Type:   plugins.SnapshotPlugin,
		ID:     "vhdx",
		Config: &Config{},
		InitFn: func(ic *plugin.InitContext) (any, error) {
			ic.Meta.Platforms = []ocispec.Platform{platforms.DefaultSpec()}
			cfg, ok := ic.Config.(*Config)
			if !ok {
				return nil, fmt.Errorf("invalid vhdx snapshotter configuration")
			}
			root := cfg.RootPath
			if root == "" {
				root = ic.Properties[plugins.PropertyRootDir]
			}
			return NewSnapshotterWithConfig(root, *cfg)
		},
	})
}

type snapshotter struct {
	root               string
	ms                 *storage.MetaStore
	defaultSizeInBytes uint64
	maxChainDepth      int
}

// NewSnapshotter returns a snapshotter that keeps its snapshots under root
// using the default size and chain depth limits.
func NewSnapshotter(root string) (snapshots.Snapshotter, error) {
	return NewSnapshotterWithConfig(root, Config{})
}

// NewSnapshotterWithConfig returns a snapshotter configured with cfg.
func NewSnapshotterWithConfig(root string, cfg Config) (snapshots.Snapshotter, error) {
	if err := os.MkdirAll(filepath.Join(root, "snapshots"), 0o700); err != nil {
		return nil, err
	}
	ms, err := storage.NewMetaStore(filepath.Join(root, "metadata.db"))
	if err != nil {
		return nil, err
	}
	defaultSize := cfg.DefaultSizeInBytes
	if defaultSize == 0 {
		defaultSize = ocivhdx.DefaultSizeInBytes
	}
	maxDepth := DefaultMaxChainDepth
	if cfg.MaxChainDepth != nil {
		maxDepth = *cfg.MaxChainDepth
	}
	return &snapshotter{
		root:               root,
		ms:                 ms,
		defaultSizeInBytes: defaultSize,
		maxChainDepth:      maxDepth,
	}, nil
}

func (s *snapshotter) snapshotDir(id string) string {
	return filepath.Join(s.root, "snapshots", id)
}

func (s *snapshotter) parentPaths(ids []string) []string {
	paths := make([]string, 0, len(ids))
	for _, id := range ids {
		paths = append(paths, s.snapshotDir(id))
	}
	return paths
}

func (s *snapshotter) Stat(ctx context.Context, key string) (info snapshots.Info, err error) {
	err = s.ms.WithTransaction(ctx, false, func(ctx context.Context) error {
		_, info, _, err = storage.GetInfo(ctx, key)
		return err
	})
	return info, err
}

func (s *snapshotter) Update(ctx context.Context, info snapshots.Info, fieldpaths ...string) (_ snapshots.Info, err error) {
	err = s.ms.WithTransaction(ctx, true, func(ctx context.Context) error {
		info, err = storage.UpdateInfo(ctx, info, fieldpaths...)
		return err
	})
	return info, err
}

// usage is what the files of a layer directory take: an active snapshot's
// scratch holds only the blocks it wrote, and a committed one's VHDX only
// the blocks of its layer.
func usage(dir string) (snapshots.Usage, error) {
	var u snapshots.Usage
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		u.Inodes++
		if !d.IsDir() {
			u.Size += fi.Size()
		}
		return nil
	})
	return u, err
}

func (s *snapshotter) Usage(ctx context.Context, key string) (_ snapshots.Usage, err error) {
	var (
		id string
		u  snapshots.Usage
		in snapshots.Info
	)
	if err := s.ms.WithTransaction(ctx, false, func(ctx context.Context) error {
		id, in, u, err = storage.GetInfo(ctx, key)
		return err
	}); err != nil {
		return snapshots.Usage{}, err
	}
	if in.Kind == snapshots.KindActive {
		return usage(s.snapshotDir(id))
	}
	return u, nil
}

func (s *snapshotter) Prepare(ctx context.Context, key, parent string, opts ...snapshots.Opt) ([]mount.Mount, error) {
	return s.createSnapshot(ctx, snapshots.KindActive, key, parent, opts)
}

func (s *snapshotter) View(ctx context.Context, key, parent string, opts ...snapshots.Opt) ([]mount.Mount, error) {
	return s.createSnapshot(ctx, snapshots.KindView, key, parent, opts)
}

func (s *snapshotter) Mounts(ctx context.Context, key string) (_ []mount.Mount, err error) {
	var sn storage.Snapshot
	if err := s.ms.WithTransaction(ctx, false, func(ctx context.Context) error {
		sn, err = storage.GetSnapshot(ctx, key)
		return err
	}); err != nil {
		return nil, fmt.Errorf("failed to get snapshot mount: %w", err)
	}
	return s.mounts(sn), nil
}

// Commit makes the scratch of key a layer. A snapshot the differ unpacked an
// image layer into already is one.
func (s *snapshotter) Commit(ctx context.Context, name, key string, opts ...snapshots.Opt) error {
	return s.ms.WithTransaction(ctx, true, func(ctx context.Context) error {
		id, _, _, err := storage.GetInfo(ctx, key)
		if err != nil {
			return err
		}
		sn, err := storage.GetSnapshot(ctx, key)
		if err != nil {
			return err
		}
		dir := s.snapshotDir(id)
		if _, err := os.Stat(filepath.Join(dir, ocivhdx.LayerVHDXName)); errors.Is(err, os.ErrNotExist) {
			if err := ocivhdx.CommitScratch(ctx, dir, s.parentPaths(sn.ParentIDs)); err != nil {
				return fmt.Errorf("failed to commit the scratch of %s: %w", key, err)
			}
		} else if err != nil {
			return err
		}
		u, err := usage(dir)
		if err != nil {
			return err
		}
		if _, err := storage.CommitActive(ctx, key, name, u, opts...); err != nil {
			return fmt.Errorf("failed to commit snapshot %s: %w", key, err)
		}
		return nil
	})
}

// Remove abandons the snapshot identified by key and removes the layer
// directories no snapshot holds any longer.
func (s *snapshotter) Remove(ctx context.Context, key string) (err error) {
	var removals []string
	defer func() {
		if err == nil {
			s.removeDirs(ctx, removals)
		}
	}()
	return s.ms.WithTransaction(ctx, true, func(ctx context.Context) error {
		if _, _, err = storage.Remove(ctx, key); err != nil {
			return fmt.Errorf("failed to remove snapshot %s: %w", key, err)
		}
		removals, err = s.cleanupDirectories(ctx)
		return err
	})
}

func (s *snapshotter) Walk(ctx context.Context, fn snapshots.WalkFunc, fs ...string) error {
	return s.ms.WithTransaction(ctx, false, func(ctx context.Context) error {
		return storage.WalkInfo(ctx, fn, fs...)
	})
}

// Cleanup removes the layer directories no snapshot holds.
func (s *snapshotter) Cleanup(ctx context.Context) error {
	var dirs []string
	if err := s.ms.WithTransaction(ctx, true, func(ctx context.Context) (err error) {
		dirs, err = s.cleanupDirectories(ctx)
		return err
	}); err != nil {
		return err
	}
	s.removeDirs(ctx, dirs)
	return nil
}

func (s *snapshotter) cleanupDirectories(ctx context.Context) ([]string, error) {
	ids, err := storage.IDMap(ctx)
	if err != nil {
		return nil, err
	}
	es, err := os.ReadDir(filepath.Join(s.root, "snapshots"))
	if err != nil {
		return nil, err
	}
	var dirs []string
	for _, e := range es {
		if _, ok := ids[e.Name()]; !ok {
			dirs = append(dirs, s.snapshotDir(e.Name()))
		}
	}
	return dirs, nil
}

// removeDirs removes layer directories. A scratch a host restart or a crash
// left attached is deactivated first.
func (s *snapshotter) removeDirs(ctx context.Context, dirs []string) {
	for _, dir := range dirs {
		if err := removeLayerDir(dir); err != nil {
			log.G(ctx).WithError(err).WithField("path", dir).Warn("failed to remove snapshot directory")
		}
	}
}

func removeLayerDir(dir string) error {
	home, id := filepath.Split(dir)
	if _, err := os.Stat(filepath.Join(dir, ocivhdx.ScratchVHDXName)); err == nil {
		if err := hcsshim.DeactivateLayer(hcsshim.DriverInfo{HomeDir: home}, id); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.L.WithError(err).WithField("path", dir).Debug("deactivate a scratch before removing it")
		}
	}
	if err := os.Chmod(filepath.Join(dir, ocivhdx.LayerVHDXName), 0o644); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.RemoveAll(dir)
}

func (s *snapshotter) createSnapshot(ctx context.Context, kind snapshots.Kind, key, parent string, opts []snapshots.Opt) (_ []mount.Mount, err error) {
	var (
		sn       storage.Snapshot
		td, path string
	)
	defer func() {
		if err != nil {
			for _, d := range []string{td, path} {
				if d != "" {
					if rErr := removeLayerDir(d); rErr != nil {
						log.G(ctx).WithError(rErr).WithField("path", d).Warn("failed to remove snapshot directory")
					}
				}
			}
		}
	}()
	if err := s.ms.WithTransaction(ctx, true, func(ctx context.Context) (err error) {
		if sn, err = storage.CreateSnapshot(ctx, kind, key, parent, opts...); err != nil {
			return fmt.Errorf("failed to create snapshot: %w", err)
		}
		// Read-only views over a committed parent mount the parent's layer.vhdx
		// directly read-only with zero sandbox.vhdx allocation or extra diff hop.
		if kind == snapshots.KindView && len(sn.ParentIDs) > 0 {
			return nil
		}
		snapshotsDir := filepath.Join(s.root, "snapshots")
		if td, err = os.MkdirTemp(snapshotsDir, "new-"); err != nil {
			return fmt.Errorf("failed to create snapshot directory: %w", err)
		}
		var info snapshots.Info
		for _, o := range opts {
			if err := o(&info); err != nil {
				return err
			}
		}
		if _, ok := info.Labels[windows.UVMScratchLabel]; ok {
			return fmt.Errorf("vhdx snapshots hold no Utility VM scratch: %w", errdefs.ErrNotImplemented)
		}
		size, err := windows.RequestedScratchSize(ctx, info)
		if err != nil {
			return err
		}
		if size == 0 {
			size = s.defaultSizeInBytes
		}
		maxDepth := s.maxChainDepth
		if maxDepth > 1 && strings.HasPrefix(key, snapshots.UnpackKeyPrefix) {
			maxDepth--
		}
		scratchOpts := ocivhdx.ScratchOptions{
			SizeInBytes:   size,
			MaxChainDepth: maxDepth,
		}
		if err := ocivhdx.CreateScratchWithOptions(ctx, td, s.parentPaths(sn.ParentIDs), scratchOpts); err != nil {
			return fmt.Errorf("failed to create the scratch of %s: %w", key, err)
		}
		path = s.snapshotDir(sn.ID)
		if err := os.Rename(td, path); err != nil {
			return fmt.Errorf("failed to rename: %w", err)
		}
		td = ""
		return nil
	}); err != nil {
		return nil, err
	}
	return s.mounts(sn), nil
}

func (s *snapshotter) mounts(sn storage.Snapshot) []mount.Mount {
	options := []string{"rw"}
	source := s.snapshotDir(sn.ID)
	if sn.Kind == snapshots.KindView {
		options[0] = "ro"
		if len(sn.ParentIDs) > 0 {
			source = s.snapshotDir(sn.ParentIDs[0])
		}
	}
	if len(sn.ParentIDs) > 0 {
		parents, _ := json.Marshal(s.parentPaths(sn.ParentIDs))
		options = append(options, mount.ParentLayerPathsFlag+string(parents))
	}
	return []mount.Mount{{Type: MountType, Source: source, Options: options}}
}

func (s *snapshotter) Close() error {
	return s.ms.Close()
}
