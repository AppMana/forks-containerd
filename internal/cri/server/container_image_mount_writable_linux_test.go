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
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"testing"

	introspectionapi "github.com/containerd/containerd/api/services/introspection/v1"
	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/containers"
	"github.com/containerd/containerd/v2/core/content"
	"github.com/containerd/containerd/v2/core/diff"
	"github.com/containerd/containerd/v2/core/diff/apply"
	"github.com/containerd/containerd/v2/core/images"
	"github.com/containerd/containerd/v2/core/introspection"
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
	"github.com/containerd/containerd/v2/plugins"
	localcontent "github.com/containerd/containerd/v2/plugins/content/local"
	"github.com/containerd/containerd/v2/plugins/diff/walking"
	"github.com/containerd/containerd/v2/plugins/snapshots/overlay"
	"github.com/containerd/containerd/v2/plugins/snapshots/reflink"
	"github.com/containerd/continuity/testutil/loopback"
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
	"golang.org/x/sys/unix"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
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

// imageVolumeTestIntrospection reports the snapshot plugins of a test
// daemon: every snapshotter in the metadata store as loaded, plus any plugin
// that failed to initialise.
type imageVolumeTestIntrospection struct {
	introspection.Service
	plugins []*introspectionapi.Plugin
}

func (i imageVolumeTestIntrospection) Plugins(context.Context, ...string) (*introspectionapi.PluginsResponse, error) {
	return &introspectionapi.PluginsResponse{Plugins: i.plugins}, nil
}

type imageVolumeTestEnv struct {
	ctx         context.Context
	c           *criService
	db          *metadata.DB
	snapshotter snapshots.Snapshotter
	// writable is the snapshotter holding writable image volumes, nil when
	// the test daemon has none.
	writable   snapshots.Snapshotter
	writableFS string
	sandboxID  string
	imageID    string
	chainID    string
	platform   imagespec.Platform
}

func imageVolumeTestLayer(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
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

// imageVolumeLoopFS mounts a new loop device formatted by mkfs.
func imageVolumeLoopFS(t *testing.T, mkfs ...string) string {
	t.Helper()
	if _, err := exec.LookPath(mkfs[0]); err != nil {
		t.Skipf("%s not installed: %v", mkfs[0], err)
	}
	loop, err := loopback.New(512 << 20)
	require.NoError(t, err)
	t.Cleanup(func() { loop.Close() })
	out, err := exec.Command(mkfs[0], append(mkfs[1:], loop.Device)...).CombinedOutput()
	require.NoError(t, err, "%v: %s", mkfs, out)
	dir := t.TempDir()
	out, err = exec.Command("mount", loop.Device, dir).CombinedOutput()
	require.NoError(t, err, "mount: %s", out)
	t.Cleanup(func() { mount.UnmountAll(dir, unix.MNT_DETACH) })
	return dir
}

var imageVolumeWritableFilesystems = map[string][]string{
	"xfs":   {"mkfs.xfs", "-f", "-m", "reflink=1"},
	"btrfs": {"mkfs.btrfs", "-f"},
	"ext4":  {"mkfs.ext4", "-F", "-q"},
}

type imageVolumeTestOptions struct {
	// writableFS is the filesystem under the reflink snapshotter's root, or
	// "" for a daemon without the reflink snapshotter.
	writableFS string
	// writableSnapshotter is image_volume_writable_snapshotter.
	writableSnapshotter string
}

func forEachWritableFS(t *testing.T, test func(t *testing.T, e *imageVolumeTestEnv)) {
	for _, fs := range []string{"xfs", "btrfs"} {
		t.Run(fs, func(t *testing.T) {
			test(t, newImageVolumeTestEnvWith(t, imageVolumeTestOptions{writableFS: fs, writableSnapshotter: "reflink"}))
		})
	}
}

func newImageVolumeTestEnv(t *testing.T) *imageVolumeTestEnv {
	return newImageVolumeTestEnvWith(t, imageVolumeTestOptions{writableFS: "xfs", writableSnapshotter: "reflink"})
}

func newImageVolumeTestEnvWith(t *testing.T, o imageVolumeTestOptions) *imageVolumeTestEnv {
	testutil.RequiresRoot(t)

	ctx := namespaces.WithNamespace(context.Background(), "k8s.io")
	root := t.TempDir()

	cs, err := localcontent.NewStore(filepath.Join(root, "content"))
	require.NoError(t, err)
	sn, err := overlay.NewSnapshotter(filepath.Join(root, "overlayfs"))
	if err != nil {
		t.Skipf("overlayfs snapshotter unavailable: %v", err)
	}
	t.Cleanup(func() { sn.Close() })
	bdb, err := bolt.Open(filepath.Join(root, "meta.db"), 0644, nil)
	require.NoError(t, err)
	t.Cleanup(func() { bdb.Close() })
	snapshotters := map[string]snapshots.Snapshotter{"overlayfs": sn}
	loaded := []*introspectionapi.Plugin{{Type: plugins.SnapshotPlugin.String(), ID: "overlayfs"}}
	if o.writableFS != "" {
		reflinkRoot := filepath.Join(imageVolumeLoopFS(t, imageVolumeWritableFilesystems[o.writableFS]...), "reflink")
		rsn, err := reflink.NewSnapshotter(reflinkRoot)
		if err == nil {
			t.Cleanup(func() { rsn.Close() })
			snapshotters["reflink"] = rsn
			loaded = append(loaded, &introspectionapi.Plugin{Type: plugins.SnapshotPlugin.String(), ID: "reflink"})
		} else {
			loaded = append(loaded, &introspectionapi.Plugin{
				Type:    plugins.SnapshotPlugin.String(),
				ID:      "reflink",
				InitErr: &rpcstatus.Status{Message: err.Error()},
			})
		}
	}
	db := metadata.NewDB(bdb, cs, snapshotters)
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
		containerd.WithIntrospectionService(imageVolumeTestIntrospection{plugins: loaded}),
	), containerd.WithDefaultNamespace("k8s.io"))
	require.NoError(t, err)

	platform := platforms.DefaultSpec()
	layer := imageVolumeTestLayer(t)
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
	c.config.ImageVolumeWritableSnapshotter = o.writableSnapshotter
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
		writable:    db.Snapshotter("reflink"),
		writableFS:  o.writableFS,
		sandboxID:   sandboxID,
		imageID:     manifestDesc.Digest.Encoded(),
		chainID:     identity.ChainID([]digest.Digest{layerDesc.Digest}).String(),
		platform:    platform,
	}
	t.Cleanup(func() {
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

// writableMountFSType is what a writable image volume is mounted as: a bind
// of the cloned tree on XFS, the snapshot subvolume on btrfs.
func (e *imageVolumeTestEnv) writableMountFSType() string {
	return e.writableFS
}

func TestImageVolumeWritableMountKeys(t *testing.T) {
	forEachWritableFS(t, func(t *testing.T, e *imageVolumeTestEnv) {
		ro := imageVolumeMount("/ro", true, "")
		roNamed := imageVolumeMount("/ro-named", true, "data")
		rwA := imageVolumeMount("/a", false, "a")
		rwB := imageVolumeMount("/b", false, "b")
		e.mutate(t, ro, roNamed, rwA, rwB)

		// A second container in the same pod mounts volume "a" again.
		rwASecond := imageVolumeMount("/a-again", false, "a")
		e.mutate(t, rwASecond)

		shared := e.c.getImageVolumeHostPath(e.sandboxID, e.imageID)
		assert.Equal(t, shared, ro.HostPath, "read-only mounts use the shared per-image key")
		assert.Equal(t, shared, roNamed.HostPath, "read-only mounts use the shared per-image key")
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

		info, err := e.snapshotter.Stat(e.ctx, shared)
		require.NoError(t, err)
		assert.Equal(t, snapshots.KindActive, info.Kind)
		assert.Equal(t, e.chainID, info.Parent)
		mi, err := mount.Lookup(shared)
		require.NoError(t, err)
		assert.Equal(t, shared, mi.Mountpoint)
		assert.Equal(t, "overlay", mi.FSType, "read-only image volumes stay on the runtime snapshotter")

		for _, key := range []string{rwA.HostPath, rwB.HostPath} {
			_, err := e.snapshotter.Stat(e.ctx, key)
			assert.True(t, errdefs.IsNotFound(err), "writable volume %s must not be an overlayfs snapshot: %v", key, err)
			info, err := e.writable.Stat(e.ctx, key)
			require.NoError(t, err, key)
			assert.Equal(t, snapshots.KindActive, info.Kind, key)
			assert.Equal(t, e.chainID, info.Parent, key)
			mi, err := mount.Lookup(key)
			require.NoError(t, err)
			assert.Equal(t, key, mi.Mountpoint)
			assert.Equal(t, e.writableMountFSType(), mi.FSType, key)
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
	})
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
	forEachWritableFS(t, func(t *testing.T, e *imageVolumeTestEnv) {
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
	})
}

func TestCleanupImageMountsRemovesWritableSnapshots(t *testing.T) {
	forEachWritableFS(t, func(t *testing.T, e *imageVolumeTestEnv) {
		ro := imageVolumeMount("/ro", true, "")
		rwA := imageVolumeMount("/a", false, "a")
		rwB := imageVolumeMount("/b", false, "b")
		e.mutate(t, ro, rwA, rwB)
		require.NoError(t, os.WriteFile(filepath.Join(rwA.HostPath, "data/new.txt"), make([]byte, 1<<20), 0644))
		for _, key := range []string{rwA.HostPath, rwB.HostPath} {
			_, err := e.writable.Stat(e.ctx, key)
			require.NoError(t, err, "writable volume %s lives in the writable snapshotter", key)
		}

		require.NoError(t, e.c.cleanupImageMounts(e.ctx, e.sandboxID))

		for key, sn := range map[string]snapshots.Snapshotter{ro.HostPath: e.snapshotter, rwA.HostPath: e.writable, rwB.HostPath: e.writable} {
			_, err := sn.Stat(e.ctx, key)
			assert.True(t, errdefs.IsNotFound(err), "snapshot %s should be removed, got %v", key, err)
			_, err = os.Stat(key)
			assert.True(t, os.IsNotExist(err), "mount point %s should be removed", key)
		}
		_, err := os.Stat(e.c.getImageVolumeBaseDir(e.sandboxID))
		assert.True(t, os.IsNotExist(err))

		_, err = e.db.GarbageCollect(e.ctx)
		require.NoError(t, err)
		_, err = e.snapshotter.Stat(e.ctx, e.chainID)
		assert.NoError(t, err, "the image's own snapshot stays")
	})
}

// requireNoWritableVolume checks that a refused writable mount left no
// mount point and no snapshot behind.
func (e *imageVolumeTestEnv) requireNoWritableVolume(t *testing.T, name string) {
	t.Helper()
	key := e.c.getWritableImageVolumeHostPath(e.sandboxID, name)
	_, err := os.Stat(key)
	assert.True(t, os.IsNotExist(err), "refused volume left %s", key)
	for _, sn := range []snapshots.Snapshotter{e.snapshotter, e.writable} {
		if sn == nil {
			continue
		}
		_, err := sn.Stat(e.ctx, key)
		assert.True(t, errdefs.IsNotFound(err), "refused volume left snapshot %s: %v", key, err)
	}
}

func TestImageVolumeWritableRefusals(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts imageVolumeTestOptions
		err  []string
	}{
		{
			name: "copy-up snapshotter",
			opts: imageVolumeTestOptions{writableFS: "xfs", writableSnapshotter: "overlayfs"},
			err:  []string{`image_volume_writable_snapshotter is "overlayfs"`, "copies files up", "reflink"},
		},
		{
			name: "native snapshotter",
			opts: imageVolumeTestOptions{writableFS: "xfs", writableSnapshotter: "native"},
			err:  []string{`image_volume_writable_snapshotter is "native"`, "copies files up"},
		},
		{
			name: "reflink snapshotter not built in",
			opts: imageVolumeTestOptions{writableSnapshotter: "reflink"},
			err:  []string{"reflink snapshotter", "does not have"},
		},
		{
			name: "reflink snapshotter on a filesystem without reflink",
			opts: imageVolumeTestOptions{writableFS: "ext4", writableSnapshotter: "reflink"},
			err:  []string{"reflink snapshotter", "failed to load", "is on ext4 without reflink support"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newImageVolumeTestEnvWith(t, tc.opts)
			err := e.c.mutateMounts(e.ctx, []*runtime.Mount{imageVolumeMount("/rw", false, "a")}, "overlayfs", e.sandboxID, e.platform)
			require.Error(t, err)
			for _, want := range tc.err {
				assert.Contains(t, err.Error(), want)
			}
			e.requireNoWritableVolume(t, "a")

			ro := imageVolumeMount("/ro", true, "")
			e.mutate(t, ro)
			assert.Equal(t, "image content\n", readImageVolumeFile(t, filepath.Join(ro.HostPath, "data/hello.txt")), "read-only image volumes still work")
		})
	}
}

func TestImageVolumeWritableRefusesUserNamespaces(t *testing.T) {
	e := newImageVolumeTestEnv(t)
	mappings := []*runtime.IDMapping{{ContainerId: 0, HostId: 65536, Length: 65536}}
	rw := imageVolumeMount("/rw", false, "a")
	rw.UidMappings, rw.GidMappings = mappings, mappings
	err := e.c.mutateMounts(e.ctx, []*runtime.Mount{rw}, "overlayfs", e.sandboxID, e.platform)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "writable image volumes do not support user namespaces")
	e.requireNoWritableVolume(t, "a")
}
