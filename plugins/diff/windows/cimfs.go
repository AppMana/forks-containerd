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

package windows

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Microsoft/go-winio"
	"github.com/Microsoft/hcsshim/pkg/cimfs"
	"github.com/Microsoft/hcsshim/pkg/ociwclayer"
	ocicimlayer "github.com/Microsoft/hcsshim/pkg/ociwclayer/cim"
	"github.com/containerd/containerd/v2/core/content"
	"github.com/containerd/containerd/v2/core/diff"
	"github.com/containerd/containerd/v2/core/metadata"
	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/internal/cimlayer"
	"github.com/containerd/containerd/v2/plugins"
	"github.com/containerd/errdefs"
	"github.com/containerd/log"
	"github.com/containerd/platforms"
	"github.com/containerd/plugin"
	"github.com/containerd/plugin/registry"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

func init() {
	registry.Register(&plugin.Registration{
		Type: plugins.DiffPlugin,
		ID:   "cimfs",
		Requires: []plugin.Type{
			plugins.MetadataPlugin,
		},
		InitFn: func(ic *plugin.InitContext) (any, error) {
			md, err := ic.GetSingle(plugins.MetadataPlugin)
			if err != nil {
				return nil, err
			}

			if !cimfs.IsCimFSSupported() {
				return nil, fmt.Errorf("host windows version doesn't support CimFS: %w", plugin.ErrSkipPlugin)
			}
			ic.Meta.Platforms = append(ic.Meta.Platforms, platforms.DefaultSpec())
			return NewCimDiff(md.(*metadata.DB).ContentStore())
		},
	})

	registry.Register(&plugin.Registration{
		Type: plugins.DiffPlugin,
		ID:   "blockcim",
		Requires: []plugin.Type{
			plugins.MetadataPlugin,
		},
		InitFn: func(ic *plugin.InitContext) (any, error) {
			if !cimfs.IsBlockCimSupported() {
				return nil, fmt.Errorf("host OS version doesn't support block CIMs: %w", plugin.ErrSkipPlugin)
			}

			md, err := ic.GetSingle(plugins.MetadataPlugin)
			if err != nil {
				return nil, err
			}

			ic.Meta.Platforms = append(ic.Meta.Platforms, platforms.DefaultSpec())
			return NewBlockCimDiff(md.(*metadata.DB).ContentStore())
		},
	})
}


// cimDiff does filesystem comparison and application
// for CimFS specific layer diffs.
type cimDiff struct {
	store content.Store
}

// NewCimDiff is the Windows cim container layer implementation
// for comparing and applying filesystem layers
func NewCimDiff(store content.Store) (CompareApplier, error) {
	return cimDiff{
		store: store,
	}, nil
}

// Apply applies the content associated with the provided digests onto the
// provided mounts. Archive content will be extracted and decompressed if
// necessary.
func (c cimDiff) Apply(ctx context.Context, desc ocispec.Descriptor, mounts []mount.Mount, opts ...diff.ApplyOpt) (d ocispec.Descriptor, err error) {
	if len(mounts) != 1 {
		return emptyDesc, fmt.Errorf("number of mounts should always be 1 for CimFS layers: %w", errdefs.ErrInvalidArgument)
	} else if mounts[0].Type != mount.CimFSMountType {
		return emptyDesc, fmt.Errorf("cimDiff does not support layer type %s: %w", mounts[0].Type, errdefs.ErrNotImplemented)
	}

	m := mounts[0]
	parentLayerPaths, err := m.GetParentPaths()
	if err != nil {
		return emptyDesc, err
	}
	parentLayerCimPaths, err := mount.GetParentCimPaths(&m)
	if err != nil {
		return emptyDesc, err
	}
	cimPath, err := mount.GetCimPath(&m)
	if err != nil {
		return emptyDesc, err
	}

	applyFunc := func(fCtx context.Context, r io.Reader) (int64, error) {
		var n int64
		err := cimlayer.Do(fCtx, func() error {
			var importErr error
			n, importErr = ocicimlayer.ImportCimLayerFromTar(fCtx, r, m.Source, cimPath, parentLayerPaths, parentLayerCimPaths)
			return importErr
		})
		return n, err
	}

	return applyLayerStream(ctx, desc, c.store, applyFunc, opts...)
}

// Compare creates a diff between the given mounts and uploads the result
// to the content store. The upper mount is either a writable snapshot over
// exactly the layers of the lower mount, whose scratch is exported, or a view
// of a committed scratch snapshot over exactly the layers of the lower mount,
// whose layer is the one the scratch was committed from.
func (c cimDiff) Compare(ctx context.Context, lower, upper []mount.Mount, opts ...diff.Opt) (d ocispec.Descriptor, err error) {
	t1 := time.Now()
	var config diff.Config
	for _, opt := range opts {
		if err := opt(&config); err != nil {
			return emptyDesc, err
		}
	}
	write, err := cimLayerDiff(lower, upper)
	if err != nil {
		return emptyDesc, err
	}
	desc, err := writeLayerDiff(ctx, c.store, config, func(w io.Writer) error { return write(ctx, w) })
	if err != nil {
		return emptyDesc, err
	}
	log.G(ctx).WithFields(log.Fields{
		"d":     time.Since(t1),
		"dgst":  desc.Digest,
		"size":  desc.Size,
		"media": desc.MediaType,
	}).Debug("diff created")
	return desc, nil
}

// cimLayerDiff returns the function that writes the uncompressed layer by
// which the CimFS mount upper differs from the CimFS mount lower.
func cimLayerDiff(lower, upper []mount.Mount) (func(context.Context, io.Writer) error, error) {
	if len(upper) != 1 || upper[0].Type != mount.CimFSMountType {
		return nil, fmt.Errorf("upper is not a CimFS mount: %w", errdefs.ErrNotImplemented)
	}
	var lowerParents []string
	switch {
	case len(lower) == 0:
	case len(lower) == 1 && lower[0].Type == mount.CimFSMountType && lower[0].ReadOnly():
		var err error
		if lowerParents, err = lower[0].GetParentPaths(); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("lower is not a read-only CimFS mount: %w", errdefs.ErrNotImplemented)
	}
	u := upper[0]
	upperParents, err := u.GetParentPaths()
	if err != nil {
		return nil, err
	}
	upperCims, err := mount.GetParentCimPaths(&u)
	if err != nil {
		return nil, err
	}

	if !u.ReadOnly() {
		if len(upperParents) == 0 || !samePaths(upperParents, lowerParents) {
			return nil, fmt.Errorf("writable upper is not over the layers of lower: %w", errdefs.ErrNotImplemented)
		}
		return func(ctx context.Context, w io.Writer) error {
			return winio.RunWithPrivileges([]string{winio.SeBackupPrivilege, winio.SeRestorePrivilege}, func() error {
				return ociwclayer.ExportCimScratchToTar(ctx, w, u.Source, upperCims[0])
			})
		}, nil
	}

	if len(upperParents) == 0 || !samePaths(upperParents[1:], lowerParents) {
		return nil, fmt.Errorf("upper is not one layer over lower: %w", errdefs.ErrNotImplemented)
	}
	tarPath := cimlayer.TarPath(upperParents[0])
	if _, err := os.Stat(tarPath); errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("layer %s was not committed from a scratch: %w", upperParents[0], errdefs.ErrNotImplemented)
	} else if err != nil {
		return nil, err
	}
	return func(ctx context.Context, w io.Writer) error {
		f, err := os.Open(tarPath)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(w, f)
		return err
	}, nil
}

func samePaths(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !strings.EqualFold(filepath.Clean(a[i]), filepath.Clean(b[i])) {
			return false
		}
	}
	return true
}

// blockCIMDiff does filesystem comparison and application
// for blocked CIMs.
type blockCIMDiff struct {
	store content.Store
}

// NewBlockCimDiff is the Windows blocked cim container layer implementation for comparing
// and applying filesystem layers
func NewBlockCimDiff(store content.Store) (CompareApplier, error) {
	return blockCIMDiff{
		store: store,
	}, nil
}

// parseBlockCIMMount parses the mount returned by the BlockCIM snapshotter and returns
func parseBlockCIMMount(m *mount.Mount) (*cimfs.BlockCIM, []*cimfs.BlockCIM, error) {
	var parentPaths []string

	for _, option := range m.Options {
		if val, ok := strings.CutPrefix(option, mount.ParentLayerCimPathsFlag); ok {
			err := json.Unmarshal([]byte(val), &parentPaths)
			if err != nil {
				return nil, nil, err
			}
		} else if val, ok = strings.CutPrefix(option, mount.BlockCIMTypeFlag); ok {
			// only support single file for extraction for now
			if val != mount.BlockCIMTypeFile {
				return nil, nil, fmt.Errorf("extraction doesn't support layer type `%s`", val)
			}
		}
	}

	var (
		parentLayers    []*cimfs.BlockCIM
		extractionLayer *cimfs.BlockCIM
	)

	extractionLayer = &cimfs.BlockCIM{
		Type:      cimfs.BlockCIMTypeSingleFile,
		BlockPath: filepath.Dir(m.Source),
		CimName:   filepath.Base(m.Source),
	}
	for _, p := range parentPaths {
		parentLayers = append(parentLayers, &cimfs.BlockCIM{
			Type:      cimfs.BlockCIMTypeSingleFile,
			BlockPath: filepath.Dir(p),
			CimName:   filepath.Base(p),
		})
	}
	return extractionLayer, parentLayers, nil
}

// Apply applies the content associated with the provided digests onto the
// provided mounts. Archive content will be extracted and decompressed if
// necessary.
func (c blockCIMDiff) Apply(ctx context.Context, desc ocispec.Descriptor, mounts []mount.Mount, opts ...diff.ApplyOpt) (d ocispec.Descriptor, err error) {
	if len(mounts) != 1 {
		return emptyDesc, fmt.Errorf("number of mounts should always be 1 for CimFS layers: %w", errdefs.ErrInvalidArgument)
	} else if mounts[0].Type != mount.BlockCIMMountType {
		return emptyDesc, fmt.Errorf("blockCIMDiff does not support layer type %s: %w", mounts[0].Type, errdefs.ErrNotImplemented)
	}

	m := mounts[0]

	log.G(ctx).WithField("mount", m).Info("applying blockCIM diff")

	layer, parentLayers, err := parseBlockCIMMount(&m)
	if err != nil {
		return emptyDesc, err
	}

	enableLayerIntegrity := mount.GetEnableLayerIntegrity(&m)
	appendVHDFooter := mount.GetAppendVHDFooter(&m)

	// Build import options based on mount configuration
	var importOpts []ocicimlayer.BlockCIMLayerImportOpt
	importOpts = append(importOpts, ocicimlayer.WithParentLayers(parentLayers))

	if appendVHDFooter {
		importOpts = append(importOpts, ocicimlayer.WithVHDFooter())
	}

	if enableLayerIntegrity {
		importOpts = append(importOpts, ocicimlayer.WithLayerIntegrity())
	}

	applyFunc := func(ctx context.Context, r io.Reader) (int64, error) {
		var n int64
		err := cimlayer.Do(ctx, func() error {
			var importErr error
			n, importErr = ocicimlayer.ImportBlockCIMLayerWithOpts(ctx, r, layer, importOpts...)
			return importErr
		})
		return n, err
	}

	return applyLayerStream(ctx, desc, c.store, applyFunc, opts...)
}

// Compare creates a diff between the given mounts and uploads the result
// to the content store.
func (c blockCIMDiff) Compare(ctx context.Context, lower, upper []mount.Mount, opts ...diff.Opt) (d ocispec.Descriptor, err error) {
	// support for generating layer diff of cimfs layers will be added later.
	return emptyDesc, errdefs.ErrNotImplemented
}
