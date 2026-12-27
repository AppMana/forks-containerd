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

package server

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/leases"
	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/internal/cri/annotations"
	"github.com/containerd/errdefs"
	"github.com/containerd/log"
	"github.com/containerd/platforms"
	"github.com/opencontainers/image-spec/identity"
	imagespec "github.com/opencontainers/image-spec/specs-go/v1"
	runtime "k8s.io/cri-api/pkg/apis/runtime/v1"
	crierrors "k8s.io/cri-api/pkg/errors"
)

var dns1123Label = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)

const sharedROImageVolumeLeaseID = "cri-shared-ro-image-volumes"

type sharedROEntry struct {
	store     string
	sandboxes map[string]struct{}
}

// roImageVolumeCache maintains node-level refcounted read-only image volume
// mounts (eliminating duplicate BoltDB transactions, fdatasyncs, and kernel
// mounts across pods sharing the same RO image) and caches unpacked chainIDs.
type roImageVolumeCache struct {
	mu               sync.Mutex
	sharedRefs       map[string]*sharedROEntry
	sandboxShared    map[string]map[string]struct{}
	unpackedChainIDs map[string]string
	sharedLeaseReady bool
}

func (r *roImageVolumeCache) tryAcquireSharedRO(target, sandboxID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.sharedRefs[target]
	if !ok {
		return false
	}
	e.sandboxes[sandboxID] = struct{}{}
	if r.sandboxShared == nil {
		r.sandboxShared = make(map[string]map[string]struct{})
	}
	if r.sandboxShared[sandboxID] == nil {
		r.sandboxShared[sandboxID] = make(map[string]struct{})
	}
	r.sandboxShared[sandboxID][target] = struct{}{}
	return true
}

func (r *roImageVolumeCache) registerSharedRO(target, store, sandboxID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sharedRefs == nil {
		r.sharedRefs = make(map[string]*sharedROEntry)
	}
	e, ok := r.sharedRefs[target]
	if !ok {
		e = &sharedROEntry{store: store, sandboxes: make(map[string]struct{})}
		r.sharedRefs[target] = e
	}
	e.sandboxes[sandboxID] = struct{}{}
	if r.sandboxShared == nil {
		r.sandboxShared = make(map[string]map[string]struct{})
	}
	if r.sandboxShared[sandboxID] == nil {
		r.sandboxShared[sandboxID] = make(map[string]struct{})
	}
	r.sandboxShared[sandboxID][target] = struct{}{}
}

func (r *roImageVolumeCache) releaseSandbox(sandboxID string) []struct{ target, store string } {
	r.mu.Lock()
	defer r.mu.Unlock()
	targets := r.sandboxShared[sandboxID]
	if len(targets) == 0 {
		return nil
	}
	delete(r.sandboxShared, sandboxID)
	var toTeardown []struct{ target, store string }
	for target := range targets {
		e, ok := r.sharedRefs[target]
		if !ok {
			continue
		}
		delete(e.sandboxes, sandboxID)
		if len(e.sandboxes) == 0 {
			delete(r.sharedRefs, target)
			toTeardown = append(toTeardown, struct{ target, store string }{target: target, store: e.store})
		}
	}
	return toTeardown
}

func (r *roImageVolumeCache) getChainID(snapshotter, imageID string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.unpackedChainIDs == nil {
		return ""
	}
	return r.unpackedChainIDs[snapshotter+"\x00"+imageID]
}

func (r *roImageVolumeCache) setChainID(snapshotter, imageID, chainID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.unpackedChainIDs == nil {
		r.unpackedChainIDs = make(map[string]string)
	}
	r.unpackedChainIDs[snapshotter+"\x00"+imageID] = chainID
}

func (c *criService) mutateMounts(
	ctx context.Context,
	extraMounts []*runtime.Mount,
	snapshotter string,
	sandboxID string,
	platform imagespec.Platform,
) error {
	var leaseEnsured bool
	for _, m := range extraMounts {
		if m.GetImage() == nil {
			continue
		}
		sharedRO := m.GetReadonly() && len(m.GetUidMappings()) == 0
		mCtx := ctx
		if !sharedRO {
			if !leaseEnsured {
				if err := c.ensureLeaseExist(ctx, sandboxID); err != nil {
					return fmt.Errorf("failed to ensure lease %v for sandbox: %w", sandboxID, err)
				}
				leaseEnsured = true
			}
			mCtx = leases.WithLease(ctx, sandboxID)
		}
		err := c.mutateImageMount(mCtx, m, snapshotter, sandboxID, platform)
		if err != nil {
			return fmt.Errorf("%w: %w", crierrors.ErrImageVolumeMountFailed, err)
		}
	}
	return nil
}

func (c *criService) ensureLeaseExist(ctx context.Context, sandboxID string) error {
	leaseSvc := c.client.LeasesService()
	_, err := leaseSvc.Create(ctx, leases.WithID(sandboxID))
	if err != nil {
		if errdefs.IsAlreadyExists(err) {
			err = nil
		}
	}
	return err
}

func (c *criService) mutateImageMount(
	ctx context.Context,
	extraMount *runtime.Mount,
	snapshotter string,
	sandboxID string,
	platform imagespec.Platform,
) error {
	imageSpec := extraMount.GetImage()
	if imageSpec == nil {
		return nil
	}
	if extraMount.GetHostPath() != "" {
		return fmt.Errorf("hostpath must be empty while mount image: %+v", extraMount)
	}
	var volumeName string
	if !extraMount.GetReadonly() {
		volumeName = imageSpec.GetAnnotations()[annotations.ImageVolumeName]
		if volumeName == "" {
			return fmt.Errorf("writable image mount requires the %s image annotation: %+v", annotations.ImageVolumeName, extraMount)
		}
		if len(volumeName) > 63 || !dns1123Label.MatchString(volumeName) {
			return fmt.Errorf("image volume name %q is not a valid DNS-1123 label", volumeName)
		}
	}

	ref := imageSpec.GetImage()
	if ref == "" {
		return fmt.Errorf("image not specified in: %+v", imageSpec)
	}
	image, err := c.LocalResolve(ref)
	if err != nil {
		return fmt.Errorf("failed to resolve image %q: %w", ref, err)
	}
	containerdImage, err := c.toContainerdImage(ctx, image)
	if err != nil {
		return fmt.Errorf("failed to get image from containerd %q: %w", image.ID, err)
	}

	// This is a digest of the manifest
	imageID := containerdImage.Target().Digest.Encoded()
	snapshotter = c.ImageService.Config().SnapshotterForImage(snapshotter, imageSpec.GetAnnotations())
	sharedRO := extraMount.GetReadonly() && len(extraMount.GetUidMappings()) == 0

	target := c.getImageVolumeHostPath(sandboxID, imageID)
	if sharedRO {
		target = c.getSharedROImageVolumeHostPath(snapshotter, imageID)
	} else if volumeName != "" {
		target = c.getWritableImageVolumeHostPath(sandboxID, volumeName)
	}

	// Fast path: if another pod on this node already has this read-only image
	// volume mounted, increment its refcount and skip all BoltDB / snapshot /
	// kernel mount work.
	if sharedRO && c.roImageVolumes.tryAcquireSharedRO(target, sandboxID) {
		if imageSubPath := extraMount.GetImageSubPath(); imageSubPath != "" {
			mountPoint, err := ensureImageSubPath(target, imageSubPath)
			if err != nil {
				return fmt.Errorf("failed to ensure image subpath %q in %q: %w", imageSubPath, target, err)
			}
			target = mountPoint
		}
		extraMount.HostPath = target
		extraMount.UidMappings = nil
		extraMount.GidMappings = nil
		return nil
	}

	// Already mounted in another container on the same pod (or left mounted
	// across a restart for a shared RO volume).
	mounted, err := ensureImageVolumeMounted(target)
	if err != nil {
		return fmt.Errorf("failed to ensure %s is mounted: %w", target, err)
	}
	if !mounted {
		if sharedRO {
			c.roImageVolumes.mu.Lock()
			ready := c.roImageVolumes.sharedLeaseReady
			c.roImageVolumes.mu.Unlock()
			if !ready {
				if err := c.ensureLeaseExist(ctx, sharedROImageVolumeLeaseID); err != nil {
					return fmt.Errorf("failed to ensure shared RO image volume lease: %w", err)
				}
				c.roImageVolumes.mu.Lock()
				c.roImageVolumes.sharedLeaseReady = true
				c.roImageVolumes.mu.Unlock()
			}
			ctx = leases.WithLease(ctx, sharedROImageVolumeLeaseID)
		}

		s := c.client.SnapshotService(snapshotter)

		// Fast path: if this (snapshotter, imageID) was already unpacked and
		// its top committed snapshot still exists, skip manifest/config/unpack.
		chainID := c.roImageVolumes.getChainID(snapshotter, imageID)
		if chainID != "" {
			if _, err := s.Stat(ctx, chainID); err != nil {
				chainID = ""
			}
		}
		if chainID == "" {
			img, err := c.client.ImageService().Get(ctx, ref)
			if err != nil {
				return fmt.Errorf("failed to get image volume ref %q: %w", ref, err)
			}

			i := containerd.NewImageWithPlatform(c.client, img, platforms.Only(platform))
			if err := i.Unpack(ctx, snapshotter); err != nil {
				return fmt.Errorf("failed to unpack image volume: %w", err)
			}

			diffIDs, err := i.RootFS(ctx)
			if err != nil {
				return fmt.Errorf("failed to get diff IDs for image volume %q: %w", ref, err)
			}
			chainID = identity.ChainID(diffIDs).String()
			c.roImageVolumes.setChainID(snapshotter, imageID, chainID)
		}

		// Get snapshot options with user namespace idmap labels if needed
		snapshotOpts, err := c.getImageVolumeSnapshotOpts(ctx, extraMount)
		if err != nil {
			return fmt.Errorf("failed to get snapshot options for image volume: %w", err)
		}

		// Keep the snapshot on failure because the leased mount-manager
		// activation can back-reference it. Sandbox cleanup and GC
		// release both resources. Use View for read-only image volumes so
		// snapshotters avoid creating writable scratches (e.g. overlayfs
		// upperdir/workdir, btrfs rw subvol, or Windows 38 MiB sandbox.vhdx).
		var mounts []mount.Mount
		if extraMount.GetReadonly() && len(snapshotOpts) == 0 {
			mounts, err = s.View(ctx, target, chainID, snapshotOpts...)
		} else {
			mounts, err = s.Prepare(ctx, target, chainID, snapshotOpts...)
		}
		if err != nil {
			if errdefs.IsAlreadyExists(err) {
				mounts, err = s.Mounts(ctx, target)
			}
		}
		if err != nil {
			return fmt.Errorf("failed to prepare for image volume %q: %w", ref, err)
		}

		err = os.MkdirAll(target, 0755)
		if err != nil {
			return fmt.Errorf("failed to create directory to image volume target path %q: %w", target, err)
		}

		id := fmt.Sprintf("cri-image-mount-%s", target)
		activateOpts := []mount.ActivateOpt{
			mount.WithLabels(map[string]string{
				"containerd.io/gc.bref.snapshot." + snapshotter: target,
			}),
		}

		mm := c.client.MountManager()
		info, err := mm.Activate(ctx, id, mounts, activateOpts...)
		if err == nil {
			mounts = info.System
		} else if errdefs.IsAlreadyExists(err) {
			// Reuse an existing activation (e.g. after a restart or a
			// previous failed attempt that left state behind).
			info, err = mm.Info(ctx, id)
			if err != nil {
				return fmt.Errorf("failed to get activation info for %q: %w", target, err)
			}
			mounts = info.System
		} else if !errdefs.IsNotImplemented(err) {
			return fmt.Errorf("failed to activate mounts %q: %w", target, err)
		}

		mounts = addVolatileOptionOnImageVolumeMount(mounts)

		if err := mount.All(mounts, target); err != nil {
			if unmountErr := mount.UnmountAll(target, 0); unmountErr != nil {
				log.G(ctx).WithError(unmountErr).Errorf("failed to unmount image volume component %q", target)
			}
			return fmt.Errorf("failed to mount image volume component %q: %w", target, err)
		}
	}
	if sharedRO {
		c.roImageVolumes.registerSharedRO(target, snapshotter, sandboxID)
	}

	if imageSubPath := extraMount.GetImageSubPath(); imageSubPath != "" {
		mountPoint, err := ensureImageSubPath(target, imageSubPath)
		if err != nil {
			return fmt.Errorf("failed to ensure image subpath %q in %q: %w", imageSubPath, target, err)
		}
		target = mountPoint
	}

	extraMount.HostPath = target

	// Clear UID/GID mappings from the mount to prevent the OCI runtime from
	// attempting idmap on the bind mount. The idmap is already applied to the
	// overlay lower layers via the snapshotter when the image volume is prepared.
	// This must be done regardless of whether the image volume was already mounted
	// (e.g., by another container in the same pod).
	extraMount.UidMappings = nil
	extraMount.GidMappings = nil

	return nil
}

func (c *criService) cleanupImageMounts(
	ctx context.Context,
	sandboxID string,
) (retErr error) {
	// Release any node-shared read-only image volume mounts held by this
	// sandbox; only unmount/remove when the last referencing sandbox exits.
	for _, item := range c.roImageVolumes.releaseSandbox(sandboxID) {
		if err := mount.UnmountAll(item.target, 0); err != nil {
			return fmt.Errorf("failed to unmount shared read-only image volume %q: %w", item.target, err)
		}
		if s := c.client.SnapshotService(item.store); s != nil {
			if err := s.Remove(ctx, item.target); err != nil && !errdefs.IsNotFound(err) {
				return fmt.Errorf("failed to remove shared read-only snapshot %q: %w", item.target, err)
			}
		}
		if err := os.Remove(item.target); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("failed to remove shared read-only mount dir %q: %w", item.target, err)
		}
	}

	// Some checks to avoid affecting old pods.
	ociRuntime, err := c.getPodSandboxRuntime(sandboxID)
	if err != nil {
		log.G(ctx).WithError(err).Errorf("failed to get sandbox runtime handler %q", sandboxID)
		return nil
	}
	snapshotter := c.RuntimeSnapshotter(ctx, ociRuntime)
	targetBase := c.getImageVolumeBaseDir(sandboxID)
	entries, err := os.ReadDir(targetBase)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("failed to read directory: %w", err)
	}

	stores := make(map[string]string)
	if len(entries) > 0 {
		// Lease resources survive restarts and changes to the configured snapshotter.
		resources, err := c.client.LeasesService().ListResources(ctx, leases.Lease{ID: sandboxID})
		if err != nil && !errdefs.IsNotFound(err) {
			return fmt.Errorf("list sandbox image volume resources: %w", err)
		}
		for _, resource := range resources {
			if name, ok := strings.CutPrefix(resource.Type, "snapshots/"); ok {
				stores[resource.ID] = name
			}
		}
	}
	for _, entry := range entries {
		target := filepath.Join(targetBase, entry.Name())
		store := stores[target]
		if store == "" {
			store = snapshotter
		}
		s := c.client.SnapshotService(store)
		if s == nil {
			return fmt.Errorf("snapshotter %q unavailable for image volume %q", store, target)
		}

		err = mount.UnmountAll(target, 0)
		if err != nil {
			return fmt.Errorf("failed to unmount image volume component %q: %w", target, err)
		}
		err = s.Remove(ctx, target)
		if err != nil && !errdefs.IsNotFound(err) {
			return fmt.Errorf("failed to removing snapshot: %w", err)
		}
		err = os.Remove(target)
		if err != nil && !errdefs.IsNotFound(err) {
			return fmt.Errorf("failed to removing mounts directory: %w", err)
		}
	}

	err = os.Remove(targetBase)
	if err != nil && !errdefs.IsNotFound(err) {
		return fmt.Errorf("failed to remove directory to cleanup image volume mounts: %w", err)
	}
	return nil
}

// ensureImageSubPath ensures the subPath exists **within** the mountPoint (i.e.
// not escape outside of mountPoint) and it's a directory.
// It returns the final absolute path of `subPath`.
func ensureImageSubPath(mountPoint, subPath string) (string, error) {
	if subPath == "" {
		return mountPoint, nil
	}

	file, err := os.OpenInRoot(mountPoint, subPath)
	if err != nil {
		return "", err
	}
	defer file.Close()

	stat, err := file.Stat()
	if err != nil {
		return "", err
	}

	if !stat.IsDir() {
		// the current OCI volume source treats mounting a single file as non-goal
		// and limits the mount output to directories.
		// https://github.com/kubernetes/enhancements/tree/f3fa3a12d303a6b749efd072987a39aab159f9d5/keps/sig-node/4639-oci-volume-source#non-goals
		return "", fmt.Errorf("only directory subpath is supported, subpath: %q, mountpoint: %q ", subPath, mountPoint)
	}

	return file.Name(), nil
}
