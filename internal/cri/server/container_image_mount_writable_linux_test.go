//go:build linux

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
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strings"
	"testing"

	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/containers"
	"github.com/containerd/containerd/v2/core/content"
	"github.com/containerd/containerd/v2/core/diff"
	"github.com/containerd/containerd/v2/core/diff/apply"
	"github.com/containerd/containerd/v2/core/images"
	"github.com/containerd/containerd/v2/core/metadata"
	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/core/snapshots"
	customopts "github.com/containerd/containerd/v2/internal/cri/opts"
	imagestore "github.com/containerd/containerd/v2/internal/cri/store/image"
	sandboxstore "github.com/containerd/containerd/v2/internal/cri/store/sandbox"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/containerd/v2/pkg/oci"
	osinterface "github.com/containerd/containerd/v2/pkg/os"
	"github.com/containerd/containerd/v2/pkg/testutil"
	localcontent "github.com/containerd/containerd/v2/plugins/content/local"
	"github.com/containerd/containerd/v2/plugins/diff/walking"
	"github.com/containerd/containerd/v2/plugins/snapshots/native"
	"github.com/containerd/containerd/v2/plugins/snapshots/overlay"
	"github.com/containerd/errdefs"
	"github.com/containerd/platforms"
	"github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/identity"
	"github.com/opencontainers/image-spec/specs-go"
	imagespec "github.com/opencontainers/image-spec/specs-go/v1"
	specsruntime "github.com/opencontainers/runtime-spec/specs-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"
	runtime "k8s.io/cri-api/pkg/apis/runtime/v1"
)

const imageVolumeTestRef = "example.test/image-volume:1"

type imageVolumeTestDiff struct {
	diff.Comparer
	diff.Applier
}

type imageVolumeTestMountManager struct{}

func (imageVolumeTestMountManager) Activate(context.Context, string, []mount.Mount, ...mount.ActivateOpt) (mount.ActivationInfo, error) {
	return mount.ActivationInfo{}, errdefs.ErrNotImplemented
}

func (imageVolumeTestMountManager) Deactivate(context.Context, string) error {
	return errdefs.ErrNotImplemented
}

func (imageVolumeTestMountManager) Info(context.Context, string) (mount.ActivationInfo, error) {
	return mount.ActivationInfo{}, errdefs.ErrNotImplemented
}

func (imageVolumeTestMountManager) Update(context.Context, mount.ActivationInfo, ...string) (mount.ActivationInfo, error) {
	return mount.ActivationInfo{}, errdefs.ErrNotImplemented
}

func (imageVolumeTestMountManager) List(context.Context, ...string) ([]mount.ActivationInfo, error) {
	return nil, errdefs.ErrNotImplemented
}

type imageVolumeTestEnv struct {
	ctx         context.Context
	c           *criService
	db          *metadata.DB
	snapshotter snapshots.Snapshotter
	sandboxID   string
	imageID     string
	chainID     string
	platform    imagespec.Platform
}

func imageVolumeTestLayer(t *testing.T, large []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if large != nil {
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: "large.bin", Mode: 0644, Size: int64(len(large)), Typeflag: tar.TypeReg}))
		_, err := tw.Write(large)
		require.NoError(t, err)
	}
	for _, f := range []struct {
		name, body string
		dir        bool
	}{
		{name: "data/", dir: true},
		{name: "data/hello.txt", body: "image content\n"},
		{name: "data/keep.txt", body: "untouched\n"},
	} {
		hdr := &tar.Header{Name: f.name, Mode: 0644, Size: int64(len(f.body)), Typeflag: tar.TypeReg}
		if f.dir {
			hdr = &tar.Header{Name: f.name, Mode: 0755, Typeflag: tar.TypeDir}
		}
		require.NoError(t, tw.WriteHeader(hdr))
		if !f.dir {
			_, err := tw.Write([]byte(f.body))
			require.NoError(t, err)
		}
	}
	require.NoError(t, tw.Close())
	return buf.Bytes()
}

func writeImageVolumeTestBlob(t *testing.T, ctx context.Context, cs content.Store, mediaType string, data []byte, labels map[string]string) imagespec.Descriptor {
	t.Helper()
	desc := imagespec.Descriptor{MediaType: mediaType, Digest: digest.FromBytes(data), Size: int64(len(data))}
	require.NoError(t, content.WriteBlob(ctx, cs, desc.Digest.String(), bytes.NewReader(data), desc, content.WithLabels(labels)))
	return desc
}

func newImageVolumeTestEnv(t *testing.T) *imageVolumeTestEnv {
	return newImageVolumeTestEnvOn(t, "", nil)
}

// newImageVolumeTestEnvOn puts the overlayfs snapshotter root under
// snapshotterParent, or a temporary directory if it is "", and adds large
// to the image as /large.bin.
func newImageVolumeTestEnvOn(t *testing.T, snapshotterParent string, large []byte) *imageVolumeTestEnv {
	testutil.RequiresRoot(t)

	ctx := namespaces.WithNamespace(context.Background(), "k8s.io")
	root := t.TempDir()
	if snapshotterParent == "" {
		snapshotterParent = root
	}

	cs, err := localcontent.NewStore(filepath.Join(root, "content"))
	require.NoError(t, err)
	sn, err := overlay.NewSnapshotter(filepath.Join(snapshotterParent, "overlayfs"))
	if err != nil {
		t.Skipf("overlayfs snapshotter unavailable: %v", err)
	}
	t.Cleanup(func() { sn.Close() })
	bdb, err := bolt.Open(filepath.Join(root, "meta.db"), 0644, nil)
	require.NoError(t, err)
	t.Cleanup(func() { bdb.Close() })
	dedicated, err := native.NewSnapshotter(filepath.Join(root, "volume-store"))
	require.NoError(t, err)
	t.Cleanup(func() { dedicated.Close() })
	db := metadata.NewDB(bdb, cs, map[string]snapshots.Snapshotter{"overlayfs": sn, "native": dedicated})
	require.NoError(t, db.Init(ctx))

	client, err := containerd.New("", containerd.WithServices(
		containerd.WithContentStore(db.ContentStore()),
		containerd.WithImageStore(metadata.NewImageStore(db)),
		containerd.WithSnapshotters(db.Snapshotters()),
		containerd.WithLeasesService(metadata.NewLeaseManager(db)),
		containerd.WithDiffService(imageVolumeTestDiff{
			Comparer: walking.NewWalkingDiff(db.ContentStore()),
			Applier:  apply.NewFileSystemApplier(db.ContentStore()),
		}),
		containerd.WithMountManager(imageVolumeTestMountManager{}),
	), containerd.WithDefaultNamespace("k8s.io"))
	require.NoError(t, err)

	platform := platforms.DefaultSpec()
	layer := imageVolumeTestLayer(t, large)
	layerDesc := writeImageVolumeTestBlob(t, ctx, db.ContentStore(), imagespec.MediaTypeImageLayer, layer, nil)
	config, err := json.Marshal(imagespec.Image{
		Platform: imagespec.Platform{OS: goruntime.GOOS, Architecture: goruntime.GOARCH},
		RootFS:   imagespec.RootFS{Type: "layers", DiffIDs: []digest.Digest{layerDesc.Digest}},
	})
	require.NoError(t, err)
	configDesc := writeImageVolumeTestBlob(t, ctx, db.ContentStore(), imagespec.MediaTypeImageConfig, config, nil)
	manifest, err := json.Marshal(imagespec.Manifest{
		Versioned: specs.Versioned{SchemaVersion: 2},
		MediaType: imagespec.MediaTypeImageManifest,
		Config:    configDesc,
		Layers:    []imagespec.Descriptor{layerDesc},
	})
	require.NoError(t, err)
	manifestDesc := writeImageVolumeTestBlob(t, ctx, db.ContentStore(), imagespec.MediaTypeImageManifest, manifest, map[string]string{
		"containerd.io/gc.ref.content.config": configDesc.Digest.String(),
		"containerd.io/gc.ref.content.l.0":    layerDesc.Digest.String(),
	})
	_, err = metadata.NewImageStore(db).Create(ctx, images.Image{Name: imageVolumeTestRef, Target: manifestDesc})
	require.NoError(t, err)

	c := newTestCRIService()
	c.config.StateDir = filepath.Join(root, "state")
	c.config.RootDir = filepath.Join(root, "root")
	c.client = client
	c.os = osinterface.RealOS{}
	c.ImageService = &imageVolumeTestImageService{
		snapshotter: "overlayfs",
		images: map[string]imagestore.Image{
			imageVolumeTestRef: {ID: configDesc.Digest.String(), References: []string{imageVolumeTestRef}},
		},
	}

	sandboxID := "image-volume-sandbox"
	require.NoError(t, c.sandboxStore.Add(sandboxstore.NewSandbox(
		sandboxstore.Metadata{ID: sandboxID, Name: "image-volume", Config: &runtime.PodSandboxConfig{}},
		sandboxstore.Status{State: sandboxstore.StateReady},
	)))

	env := &imageVolumeTestEnv{
		ctx:         ctx,
		c:           c,
		db:          db,
		snapshotter: db.Snapshotter("overlayfs"),
		sandboxID:   sandboxID,
		imageID:     manifestDesc.Digest.Encoded(),
		chainID:     identity.ChainID([]digest.Digest{layerDesc.Digest}).String(),
		platform:    platform,
	}
	t.Cleanup(func() {
		_ = c.cleanupImageMounts(ctx, sandboxID)
		base := c.getImageVolumeBaseDir(sandboxID)
		entries, _ := os.ReadDir(base)
		for _, e := range entries {
			mount.UnmountAll(filepath.Join(base, e.Name()), 0)
		}
	})
	return env
}

func (e *imageVolumeTestEnv) mutate(t *testing.T, mounts ...*runtime.Mount) {
	t.Helper()
	require.NoError(t, e.c.mutateMounts(e.ctx, mounts, "overlayfs", e.sandboxID, e.platform))
}

func readImageVolumeFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	require.NoError(t, err)
	return string(b)
}

func overlayUpperDir(t *testing.T, mounts []mount.Mount) string {
	t.Helper()
	for _, m := range mounts {
		for _, o := range m.Options {
			if dir, ok := strings.CutPrefix(o, "upperdir="); ok {
				return dir
			}
		}
	}
	t.Fatalf("no upperdir in %+v", mounts)
	return ""
}

func TestImageVolumeWritableMountKeys(t *testing.T) {
	e := newImageVolumeTestEnv(t)

	ro := imageVolumeMount("/ro", true, "")
	roNamed := imageVolumeMount("/ro-named", true, "data")
	rwA := imageVolumeMount("/a", false, "a")
	rwB := imageVolumeMount("/b", false, "b")
	e.mutate(t, ro, roNamed, rwA, rwB)

	// A second container in the same pod mounts volume "a" again.
	rwASecond := imageVolumeMount("/a-again", false, "a")
	e.mutate(t, rwASecond)

	shared := e.c.getSharedROImageVolumeHostPath("overlayfs", e.imageID)
	assert.Equal(t, shared, ro.HostPath, "read-only mounts use the node-shared per-image key")
	assert.Equal(t, shared, roNamed.HostPath, "read-only mounts use the node-shared per-image key")
	assert.True(t, ro.Readonly)
	assert.True(t, roNamed.Readonly)

	assert.False(t, rwA.Readonly)
	assert.False(t, rwB.Readonly)
	assert.NotEqual(t, shared, rwA.HostPath, "writable mounts must not share the read-only key")
	assert.NotEqual(t, shared, rwB.HostPath, "writable mounts must not share the read-only key")
	assert.NotEqual(t, rwA.HostPath, rwB.HostPath, "each writable volume gets its own key")
	assert.Equal(t, rwA.HostPath, rwASecond.HostPath, "containers mounting the same writable volume share it")
	assert.Equal(t, filepath.Join(e.c.getImageVolumeBaseDir(e.sandboxID), "volume-a"), rwA.HostPath)
	assert.Equal(t, filepath.Join(e.c.getImageVolumeBaseDir(e.sandboxID), "volume-b"), rwB.HostPath)

	roInfo, err := e.snapshotter.Stat(e.ctx, shared)
	require.NoError(t, err, shared)
	assert.Equal(t, snapshots.KindView, roInfo.Kind, shared)
	assert.Equal(t, e.chainID, roInfo.Parent, shared)
	roMI, err := mount.Lookup(shared)
	require.NoError(t, err)
	assert.Equal(t, shared, roMI.Mountpoint)

	for _, key := range []string{rwA.HostPath, rwB.HostPath} {
		info, err := e.snapshotter.Stat(e.ctx, key)
		require.NoError(t, err, key)
		assert.Equal(t, snapshots.KindActive, info.Kind, key)
		assert.Equal(t, e.chainID, info.Parent, key)
		mi, err := mount.Lookup(key)
		require.NoError(t, err)
		assert.Equal(t, key, mi.Mountpoint)
		assert.Equal(t, "overlay", mi.FSType)
	}

	assert.Equal(t, "image content\n", readImageVolumeFile(t, filepath.Join(rwA.HostPath, "data/hello.txt")))
	require.NoError(t, os.WriteFile(filepath.Join(rwA.HostPath, "data/hello.txt"), []byte("modified\n"), 0644))
	require.NoError(t, os.WriteFile(filepath.Join(rwA.HostPath, "data/new.txt"), []byte("new\n"), 0644))
	require.NoError(t, os.Remove(filepath.Join(rwA.HostPath, "data/keep.txt")))

	assert.Equal(t, "modified\n", readImageVolumeFile(t, filepath.Join(rwASecond.HostPath, "data/hello.txt")))
	assert.Equal(t, "new\n", readImageVolumeFile(t, filepath.Join(rwASecond.HostPath, "data/new.txt")))
	for _, other := range []string{shared, rwB.HostPath} {
		assert.Equal(t, "image content\n", readImageVolumeFile(t, filepath.Join(other, "data/hello.txt")), other)
		assert.Equal(t, "untouched\n", readImageVolumeFile(t, filepath.Join(other, "data/keep.txt")), other)
		_, err := os.Stat(filepath.Join(other, "data/new.txt"))
		assert.True(t, os.IsNotExist(err), other)
	}

	spec := &oci.Spec{Linux: &specsruntime.Linux{}}
	config := &runtime.ContainerConfig{Mounts: []*runtime.Mount{ro, rwA}}
	require.NoError(t, customopts.WithMounts(osinterface.RealOS{}, config, nil, "", nil)(e.ctx, nil, &containers.Container{}, spec))
	options := map[string][]string{}
	for _, m := range spec.Mounts {
		options[m.Destination] = m.Options
	}
	assert.True(t, slices.Contains(options["/ro"], "ro"), "read-only image mount is read-only in the container: %v", options["/ro"])
	assert.True(t, slices.Contains(options["/a"], "rw"), "writable image mount is writable in the container: %v", options["/a"])
	assert.Equal(t, shared, specSource(spec, "/ro"))
	assert.Equal(t, rwA.HostPath, specSource(spec, "/a"))
}

func specSource(spec *oci.Spec, destination string) string {
	for _, m := range spec.Mounts {
		if m.Destination == destination {
			return m.Source
		}
	}
	return ""
}

func TestImageVolumeWritableSubPath(t *testing.T) {
	e := newImageVolumeTestEnv(t)

	rw := imageVolumeMount("/data", false, "a")
	rw.ImageSubPath = "data"
	e.mutate(t, rw)

	volumeRoot := filepath.Dir(rw.HostPath)
	assert.Equal(t, "data", filepath.Base(rw.HostPath))
	assert.NotEqual(t, e.c.getImageVolumeHostPath(e.sandboxID, e.imageID), volumeRoot)
	require.NoError(t, os.WriteFile(filepath.Join(rw.HostPath, "new.txt"), []byte("new\n"), 0644))

	ro := imageVolumeMount("/ro", true, "")
	e.mutate(t, ro)
	_, err := os.Stat(filepath.Join(ro.HostPath, "data/new.txt"))
	assert.True(t, os.IsNotExist(err))
}

func TestCleanupImageMountsRemovesWritableSnapshots(t *testing.T) {
	e := newImageVolumeTestEnv(t)

	ro := imageVolumeMount("/ro", true, "")
	rwA := imageVolumeMount("/a", false, "a")
	rwB := imageVolumeMount("/b", false, "b")
	e.mutate(t, ro, rwA, rwB)

	keys := []string{ro.HostPath, rwA.HostPath, rwB.HostPath}
	roMounts, err := e.snapshotter.Mounts(e.ctx, ro.HostPath)
	require.NoError(t, err)
	assert.Equal(t, "bind", roMounts[0].Type, "read-only single-layer view should bind directly without overlayfs upperdir")
	var upperDirs []string
	for _, key := range []string{rwA.HostPath, rwB.HostPath} {
		mounts, err := e.snapshotter.Mounts(e.ctx, key)
		require.NoError(t, err)
		upperDirs = append(upperDirs, overlayUpperDir(t, mounts))
	}
	require.NoError(t, os.WriteFile(filepath.Join(rwA.HostPath, "data/new.txt"), make([]byte, 1<<20), 0644))

	require.NoError(t, e.c.cleanupImageMounts(e.ctx, e.sandboxID))

	for _, key := range keys {
		_, err := e.snapshotter.Stat(e.ctx, key)
		assert.True(t, errdefs.IsNotFound(err), "snapshot %s should be removed, got %v", key, err)
		_, err = os.Stat(key)
		assert.True(t, os.IsNotExist(err), "mount point %s should be removed", key)
	}
	_, err = os.Stat(e.c.getImageVolumeBaseDir(e.sandboxID))
	assert.True(t, os.IsNotExist(err))

	_, err = e.db.GarbageCollect(e.ctx)
	require.NoError(t, err)
	for _, dir := range upperDirs {
		_, err := os.Stat(dir)
		assert.True(t, os.IsNotExist(err), "upperdir %s should be reclaimed", dir)
	}
	_, err = e.snapshotter.Stat(e.ctx, e.chainID)
	assert.NoError(t, err, "the image's own snapshot stays")
}

func TestImageVolumeSharedROFastPath(t *testing.T) {
	e := newImageVolumeTestEnv(t)

	ro1 := imageVolumeMount("/ro", true, "")
	require.NoError(t, e.c.mutateMounts(e.ctx, []*runtime.Mount{ro1}, "overlayfs", "sandbox-1", platforms.DefaultSpec()))

	ro2 := imageVolumeMount("/ro", true, "")
	require.NoError(t, e.c.mutateMounts(e.ctx, []*runtime.Mount{ro2}, "overlayfs", "sandbox-2", platforms.DefaultSpec()))

	assert.Equal(t, ro1.HostPath, ro2.HostPath, "separate sandboxes share one node-level RO mount")
	assert.Equal(t, "image content\n", readImageVolumeFile(t, filepath.Join(ro1.HostPath, "data/hello.txt")))

	// Removing sandbox-1 must keep the shared RO mount alive for sandbox-2.
	require.NoError(t, e.c.cleanupImageMounts(e.ctx, "sandbox-1"))
	assert.Equal(t, "image content\n", readImageVolumeFile(t, filepath.Join(ro2.HostPath, "data/hello.txt")))

	// Removing the last referencing sandbox unmounts and removes the shared snapshot.
	require.NoError(t, e.c.cleanupImageMounts(e.ctx, "sandbox-2"))
	_, err := e.snapshotter.Stat(e.ctx, ro1.HostPath)
	assert.True(t, errdefs.IsNotFound(err), "shared RO snapshot should be removed after last sandbox exits")
	_, err = os.Stat(ro1.HostPath)
	assert.True(t, os.IsNotExist(err), "shared RO mount dir should be removed after last sandbox exits")
}

func TestImageVolumeSeparateStoreCleanup(t *testing.T) {
	e := newImageVolumeTestEnv(t)
	service := e.c.ImageService.(*imageVolumeTestImageService)
	service.volumeStore = "native"
	rw := imageVolumeMount("/workspace", false, "workspace")
	rw.Image.Annotations["io.kubernetes.cri.image-volume"] = "true"
	e.mutate(t, rw)
	volumeStore := e.db.Snapshotter("native")
	_, err := volumeStore.Stat(e.ctx, rw.HostPath)
	require.NoError(t, err)
	_, err = e.snapshotter.Stat(e.ctx, e.chainID)
	require.ErrorIs(t, err, errdefs.ErrNotFound)
	require.NoError(t, os.WriteFile(filepath.Join(rw.HostPath, "data/hello.txt"), []byte("private"), 0644))
	ro := imageVolumeMount("/baseline", true, "")
	ro.Image.Annotations = map[string]string{"io.kubernetes.cri.image-volume": "true"}
	e.mutate(t, ro)
	require.Equal(t, "image content\n", readImageVolumeFile(t, filepath.Join(ro.HostPath, "data/hello.txt")))
	service.volumeStore = ""
	require.NoError(t, e.c.cleanupImageMounts(e.ctx, e.sandboxID))
	for _, key := range []string{rw.HostPath, ro.HostPath} {
		_, err = volumeStore.Stat(e.ctx, key)
		require.ErrorIs(t, err, errdefs.ErrNotFound)
	}
}
