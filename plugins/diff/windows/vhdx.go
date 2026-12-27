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
	"bufio"
	"context"
	"fmt"
	"io"
	"time"

	"github.com/Microsoft/go-winio"
	ocivhdx "github.com/Microsoft/hcsshim/pkg/ociwclayer/vhdx"
	"github.com/containerd/errdefs"
	"github.com/containerd/log"
	"github.com/containerd/platforms"
	"github.com/containerd/plugin"
	"github.com/containerd/plugin/registry"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/containerd/containerd/v2/core/content"
	"github.com/containerd/containerd/v2/core/diff"
	"github.com/containerd/containerd/v2/core/metadata"
	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/plugins"
)

func init() {
	registry.Register(&plugin.Registration{
		Type: plugins.DiffPlugin,
		ID:   "vhdx",
		Requires: []plugin.Type{
			plugins.MetadataPlugin,
		},
		InitFn: func(ic *plugin.InitContext) (any, error) {
			md, err := ic.GetSingle(plugins.MetadataPlugin)
			if err != nil {
				return nil, err
			}
			ic.Meta.Platforms = append(ic.Meta.Platforms, platforms.DefaultSpec())
			return NewVHDXDiff(md.(*metadata.DB).ContentStore())
		},
	})
}

// layerApplyFunc extracts an uncompressed layer stream.
type layerApplyFunc func(context.Context, io.Reader) (int64, error)

// vhdxDiff applies and compares layers of the vhdx snapshotter.
type vhdxDiff struct {
	store content.Store
}

// NewVHDXDiff returns the differ of the vhdx snapshotter's layers.
func NewVHDXDiff(store content.Store) (CompareApplier, error) {
	return vhdxDiff{store: store}, nil
}

// Apply extracts the layer desc into the scratch of the writable vhdx mount
// and commits the scratch as the layer's VHDX.
func (v vhdxDiff) Apply(ctx context.Context, desc ocispec.Descriptor, mounts []mount.Mount, opts ...diff.ApplyOpt) (ocispec.Descriptor, error) {
	if len(mounts) != 1 || mounts[0].Type != mount.VHDXMountType {
		return emptyDesc, fmt.Errorf("vhdxDiff does not support these mounts: %w", errdefs.ErrNotImplemented)
	}
	m := mounts[0]
	if m.ReadOnly() {
		return emptyDesc, fmt.Errorf("vhdxDiff cannot apply a layer to a read-only mount: %w", errdefs.ErrInvalidArgument)
	}
	parents, err := m.GetParentPaths()
	if err != nil {
		return emptyDesc, err
	}
	if err := winio.EnableProcessPrivileges([]string{winio.SeBackupPrivilege, winio.SeRestorePrivilege}); err != nil {
		return emptyDesc, err
	}
	return applyLayerStream(ctx, desc, v.store, func(ctx context.Context, r io.Reader) (n int64, err error) {
		err = winio.RunWithPrivileges([]string{winio.SeSecurityPrivilege}, func() error {
			n, err = ocivhdx.ImportLayerFromTar(ctx, r, m.Source, parents)
			return err
		})
		return n, err
	}, opts...)
}

// Compare writes the changes from the lower vhdx mount, the parent's, to
// the upper one as a layer. With no lower mount the layer holds all of the
// upper one.
func (v vhdxDiff) Compare(ctx context.Context, lower, upper []mount.Mount, opts ...diff.Opt) (d ocispec.Descriptor, err error) {
	t1 := time.Now()
	if len(upper) != 1 || upper[0].Type != mount.VHDXMountType || len(lower) > 1 || (len(lower) == 1 && lower[0].Type != mount.VHDXMountType) {
		return emptyDesc, fmt.Errorf("vhdxDiff does not support these mounts: %w", errdefs.ErrNotImplemented)
	}
	var config diff.Config
	for _, opt := range opts {
		if err := opt(&config); err != nil {
			return emptyDesc, err
		}
	}
	if err := winio.EnableProcessPrivileges([]string{winio.SeBackupPrivilege}); err != nil {
		return emptyDesc, err
	}
	write := func(upperRoot, lowerRoot string) error {
		d, err = writeLayerDiff(ctx, v.store, config, func(w io.Writer) error {
			return ocivhdx.WriteLayerDiff(ctx, w, upperRoot, lowerRoot, upper[0].Source)
		})
		return err
	}
	err = mount.WithReadonlyTempMount(ctx, upper, func(upperRoot string) error {
		if len(lower) == 0 {
			return write(upperRoot, "")
		}
		return mount.WithReadonlyTempMount(ctx, lower, func(lowerRoot string) error {
			return write(upperRoot, lowerRoot)
		})
	})
	if err != nil {
		return emptyDesc, err
	}
	log.G(ctx).WithFields(log.Fields{
		"d":     time.Since(t1),
		"dgst":  d.Digest,
		"size":  d.Size,
		"media": d.MediaType,
	}).Debug("diff created")
	return d, nil
}

// applyLayerStream applies the uncompressed layer stream of desc with
// applyFunc and returns the descriptor of the stream it applied.
func applyLayerStream(ctx context.Context, desc ocispec.Descriptor, store content.Store, applyFunc layerApplyFunc, opts ...diff.ApplyOpt) (_ ocispec.Descriptor, err error) {
	var config diff.ApplyConfig
	for _, o := range opts {
		if err := o(ctx, desc, &config); err != nil {
			return emptyDesc, fmt.Errorf("failed to apply config opt: %w", err)
		}
	}

	t1 := time.Now()
	defer func() {
		if err == nil {
			log.G(ctx).WithFields(log.Fields{
				"d":      time.Since(t1),
				"digest": desc.Digest,
				"size":   desc.Size,
				"media":  desc.MediaType,
			}).Debug("diff applied")
		}
	}()

	ra, err := store.ReaderAt(ctx, desc)
	if err != nil {
		return emptyDesc, fmt.Errorf("failed to get reader from content store: %w", err)
	}
	defer ra.Close()

	processor := diff.NewProcessorChain(desc.MediaType, bufio.NewReaderSize(content.NewReader(ra), 4<<20))
	for {
		if processor, err = diff.GetProcessor(ctx, processor, config.ProcessorPayloads); err != nil {
			return emptyDesc, fmt.Errorf("failed to get stream processor for %s: %w", desc.MediaType, err)
		}
		if processor.MediaType() == ocispec.MediaTypeImageLayer {
			break
		}
	}
	defer processor.Close()

	digester := digest.Canonical.Digester()
	rc := &readCounter{
		r: io.TeeReader(processor, digester.Hash()),
	}

	if _, err = applyFunc(ctx, rc); err != nil {
		return emptyDesc, err
	}

	// Read any trailing data
	if _, err := io.Copy(io.Discard, rc); err != nil {
		return emptyDesc, err
	}

	return ocispec.Descriptor{
		MediaType: ocispec.MediaTypeImageLayer,
		Size:      rc.c,
		Digest:    digester.Digest(),
	}, nil
}
