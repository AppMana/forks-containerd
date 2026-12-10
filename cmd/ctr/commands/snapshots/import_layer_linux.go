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

package snapshots

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/containerd/errdefs"
	digest "github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/identity"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/urfave/cli/v2"
	"golang.org/x/sys/unix"

	"github.com/containerd/containerd/v2/cmd/ctr/commands"
	"github.com/containerd/containerd/v2/core/content"
	"github.com/containerd/containerd/v2/core/diff/apply"
	"github.com/containerd/containerd/v2/core/leases"
	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/containerd/v2/defaults"
	"github.com/containerd/containerd/v2/plugins/content/local"
)

func init() {
	Command.Subcommands = append(Command.Subcommands, &cli.Command{
		Name:        "import-layer",
		Usage:       "Prepare a leased snapshot from a verified local uncompressed OCI layer",
		ArgsUsage:   "[flags] <expected-diff-id> <tar-file>",
		Description: "Runs on the containerd host and uses the selected snapshotter's host mounts. Use - for an already open regular file on standard input. The parent is the chain ID of the previous layers in the authenticated image config. The private staging clone must be on the same reflink-capable filesystem as the tar.",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "parent", Usage: "Parent chain ID, omit for the first layer"},
			&cli.StringFlag{Name: "clone-dir", Usage: "Trusted directory for a private copy-on-write staging clone", Value: os.TempDir()},
			&cli.DurationFlag{Name: "lease-duration", Usage: "Keep the prepared snapshot available for this long", Value: time.Hour},
		},
		Action: importLocalLayer,
	})
}

func importLocalLayer(c *cli.Context) error {
	if c.NArg() != 2 || c.Duration("lease-duration") <= 0 {
		return errors.New("provide a positive lease duration, an expected diff ID and a regular tar file")
	}
	expected, err := digest.Parse(c.Args().First())
	if err != nil {
		return err
	}
	parent := c.String("parent")
	chain := expected
	if parent != "" {
		p, err := digest.Parse(parent)
		if err != nil {
			return err
		}
		chain = identity.ChainID([]digest.Digest{p, expected})
	}
	name := c.String("snapshotter")
	if name == "" {
		name = defaults.DefaultSnapshotter
	}
	client, ctx, cancel, err := commands.NewClient(c)
	if err != nil {
		return err
	}
	defer client.Close()
	defer cancel()
	ctx, release, err := client.WithLease(ctx, leases.WithRandomID(), leases.WithExpiration(c.Duration("lease-duration")))
	if err != nil {
		return err
	}
	retained := false
	defer func() {
		if !retained {
			_ = release(context.WithoutCancel(ctx))
		}
	}()
	lease, _ := leases.FromContext(ctx)
	sn := client.SnapshotService(name)
	if _, err = sn.Stat(ctx, chain.String()); errdefs.IsNotFound(err) {
		if err = prepareLocalLayer(ctx, sn, "local-layer-"+lease, parent, chain, expected, c.Args().Get(1), c.String("clone-dir")); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	// Also acquire a lease when a concurrent unpack/import won the race.
	if err = client.LeasesService().AddResource(ctx, leases.Lease{ID: lease}, leases.Resource{Type: "snapshots/" + name, ID: chain.String()}); err != nil {
		return err
	}
	info, err := sn.Stat(ctx, chain.String())
	if err != nil {
		return err
	}
	if info.Kind != snapshots.KindCommitted || info.Parent != parent {
		return errors.New("snapshot at expected chain ID has an incompatible parent or kind")
	}
	retained = true
	_, err = fmt.Fprintln(c.App.Writer, chain, lease)
	return err
}

type localLayerProvider string

func (p localLayerProvider) ReaderAt(context.Context, ocispec.Descriptor) (content.ReaderAt, error) {
	return local.OpenReader(string(p))
}

func prepareLocalLayer(ctx context.Context, sn snapshots.Snapshotter, key, parent string, chain, expected digest.Digest, source, cloneDir string) error {
	clone, err := verifiedLayerClone(source, cloneDir, expected)
	if err != nil {
		return err
	}
	defer clone.Close()
	info, err := clone.Stat()
	if err != nil {
		return err
	}
	labels := map[string]string{"containerd.io/snapshot.ref": chain.String(), "containerd.io/snapshot/diff-id": expected.String()}
	if parent != "" {
		labels["containerd.io/snapshot/parent-chain-id"] = parent
	}
	opts := snapshots.WithLabels(labels)
	mounts, err := sn.Prepare(ctx, key, parent, opts)
	if errdefs.IsAlreadyExists(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer sn.Remove(context.WithoutCancel(ctx), key)
	desc := ocispec.Descriptor{MediaType: ocispec.MediaTypeImageLayer, Digest: expected, Size: info.Size()}
	provider := localLayerProvider(fmt.Sprintf("/proc/self/fd/%d", clone.Fd()))
	applied, err := apply.NewFileSystemApplier(provider).Apply(ctx, desc, mounts)
	if err != nil {
		return err
	}
	if applied.Digest != expected || applied.Size != desc.Size {
		return fmt.Errorf("applied OCI layer differs from %s", expected)
	}
	if err = sn.Commit(ctx, chain.String(), key, opts); errdefs.IsAlreadyExists(err) {
		return nil
	}
	return err
}

func verifiedLayerClone(path, dir string, expected digest.Digest) (*os.File, error) {
	source := os.Stdin
	if path != "-" {
		var err error
		source, err = os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		if err != nil {
			return nil, err
		}
		defer source.Close()
	}
	info, err := source.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("expected a regular uncompressed OCI layer")
	}
	clone, err := os.CreateTemp(dir, ".ctr-import-layer-")
	if err != nil {
		return nil, err
	}
	verified := false
	defer func() {
		if !verified {
			clone.Close()
		}
	}()
	// No producer can modify the verified inode through its original path or open descriptors.
	if err = os.Remove(clone.Name()); err != nil {
		return nil, err
	}
	const noCOW = 0x00800000 // FS_NOCOW_FL
	srcFlags, err := unix.IoctlGetInt(int(source.Fd()), unix.FS_IOC_GETFLAGS)
	if err != nil {
		return nil, err
	}
	dstFlags, err := unix.IoctlGetInt(int(clone.Fd()), unix.FS_IOC_GETFLAGS)
	if err != nil {
		return nil, err
	}
	if srcFlags&noCOW != dstFlags&noCOW {
		if err = unix.IoctlSetPointerInt(int(clone.Fd()), unix.FS_IOC_SETFLAGS, dstFlags&^noCOW|srcFlags&noCOW); err != nil {
			return nil, err
		}
	}
	if err = unix.IoctlFileClone(int(clone.Fd()), int(source.Fd())); err != nil {
		return nil, fmt.Errorf("reflink local OCI layer: %w", err)
	}
	d := expected.Algorithm().Digester()
	if _, err = io.Copy(d.Hash(), clone); err != nil {
		return nil, err
	}
	if d.Digest() != expected {
		return nil, fmt.Errorf("staged OCI layer digest %s differs from expected %s", d.Digest(), expected)
	}
	verified = true
	return clone, nil
}
