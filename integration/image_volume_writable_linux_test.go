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

package integration

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/containerd/v2/integration/images"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/errdefs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	criruntime "k8s.io/cri-api/pkg/apis/runtime/v1"
)

func WithWritableImageVolumeMount(image, volumeName, containerPath string) ContainerOpts {
	return func(c *criruntime.ContainerConfig) {
		containerPath, _ = filepath.Abs(containerPath)
		c.Mounts = append(c.Mounts, &criruntime.Mount{
			ContainerPath: containerPath,
			Image: &criruntime.ImageSpec{
				Image:       image,
				Annotations: map[string]string{"io.kubernetes.cri.image-volume-name": volumeName},
			},
			Readonly:       false,
			SelinuxRelabel: true,
		})
	}
}

func execOutput(t *testing.T, cnID string, cmd ...string) string {
	t.Helper()
	stdout, stderr, err := runtimeService.ExecSync(cnID, cmd, 0)
	require.NoError(t, err, "%v: %s", cmd, stderr)
	return string(stdout)
}

// reflinkFS is the filesystem the test daemon's reflink snapshotter root is
// on, as the CI job that set it up states in IMAGE_VOLUME_REFLINK_FS. The
// tests that depend on it skip when it is unset.
func reflinkFS(t *testing.T, want ...string) string {
	t.Helper()
	fs := os.Getenv("IMAGE_VOLUME_REFLINK_FS")
	if fs == "" {
		t.Skip("IMAGE_VOLUME_REFLINK_FS is not set")
	}
	if !slices.Contains(want, fs) {
		t.Skipf("the reflink snapshotter root is on %s, this test needs %v", fs, want)
	}
	return fs
}

func TestImageVolumeWritable(t *testing.T) {
	fs := reflinkFS(t, "xfs", "btrfs")
	ctx := namespaces.WithNamespace(context.Background(), "k8s.io")
	image := images.Get(images.Alpine)
	pullImagesByCRI(t, imageService, image)

	roSn := containerdClient.SnapshotService("overlayfs")
	rwSn := containerdClient.SnapshotService("reflink")

	writer := newPodTCtx(t, runtimeService, t.Name()+"-writer", "image-volume")
	writerStopped := false
	defer func() {
		if !writerStopped {
			writer.stop(true)
		}
	}()

	first := writer.createContainer("first", image, criruntime.ContainerState_CONTAINER_RUNNING,
		WithCommand("sleep", "1d"),
		WithWritableImageVolumeMount(image, "scratch", "/scratch"),
		WithWritableImageVolumeMount(image, "other", "/other"),
		WithImageVolumeMount(image, "", "/ro"))
	second := writer.createContainer("second", image, criruntime.ContainerState_CONTAINER_RUNNING,
		WithCommand("sleep", "1d"),
		WithWritableImageVolumeMount(image, "scratch", "/scratch-again"))

	execOutput(t, first, "sh", "-c", "echo modified > /scratch/etc/os-release && echo new > /scratch/new.txt && rm /scratch/etc/hostname")
	// Build tools create directories, replace image files by renaming a
	// temporary file over them (from another filesystem too, where rename
	// fails with EXDEV and mv copies and unlinks), and create then delete.
	execOutput(t, first, "sh", "-ec", `
mkdir /scratch/Resources
echo created > /scratch/Resources/run.json
echo renamed > /scratch/etc/.passwd.tmp
mv -f /scratch/etc/.passwd.tmp /scratch/etc/passwd
echo moved > /tmp/group.tmp
mv -f /tmp/group.tmp /scratch/etc/group
echo x > /scratch/transient && rm /scratch/transient`)

	assert.Equal(t, "modified\n", execOutput(t, second, "cat", "/scratch-again/etc/os-release"))
	assert.Equal(t, "new\n", execOutput(t, second, "cat", "/scratch-again/new.txt"))
	assert.Equal(t, "created\n", execOutput(t, second, "cat", "/scratch-again/Resources/run.json"))
	assert.Equal(t, "renamed\n", execOutput(t, second, "cat", "/scratch-again/etc/passwd"))
	assert.Equal(t, "moved\n", execOutput(t, second, "cat", "/scratch-again/etc/group"))
	assert.Equal(t, "missing\n", execOutput(t, second, "sh", "-c", "test -e /scratch-again/transient || test -e /scratch-again/etc/.passwd.tmp || echo missing"))
	for _, dir := range []string{"/other", "/ro"} {
		assert.Contains(t, execOutput(t, first, "cat", dir+"/etc/os-release"), "Alpine Linux", dir)
		assert.Equal(t, "missing\n", execOutput(t, first, "sh", "-c", "test -e "+dir+"/new.txt || test -e "+dir+"/Resources || echo missing"), dir)
		assert.Equal(t, "present\n", execOutput(t, first, "sh", "-c", "test -e "+dir+"/etc/hostname && echo present"), dir)
		assert.Contains(t, execOutput(t, first, "cat", dir+"/etc/passwd"), "root:x:0:0", dir)
		assert.Contains(t, execOutput(t, first, "cat", dir+"/etc/group"), "root:x:0:", dir)
	}

	_, _, err := runtimeService.ExecSync(first, []string{"touch", "/ro/denied"}, 0)
	require.ErrorContains(t, err, "Read-only file system")

	reader := newPodTCtx(t, runtimeService, t.Name()+"-reader", "image-volume")
	defer reader.stop(true)
	readerCn := reader.createContainer("reader", image, criruntime.ContainerState_CONTAINER_RUNNING,
		WithCommand("sleep", "1d"),
		WithImageVolumeMount(image, "", "/ro"))
	assert.Contains(t, execOutput(t, readerCn, "cat", "/ro/etc/os-release"), "Alpine Linux")
	assert.Equal(t, "missing\n", execOutput(t, readerCn, "sh", "-c", "test -e /ro/new.txt || echo missing"))

	entries, err := os.ReadDir(writer.imageVolumeDir())
	require.NoError(t, err)
	require.Len(t, entries, 3, "one read-only and two writable image volumes")

	// Every image volume and the directory holding its data, which must be
	// gone once the pod is.
	type volume struct {
		sn      snapshots.Snapshotter
		dataDir string
	}
	volumes := map[string]volume{}
	for _, e := range entries {
		key := filepath.Join(writer.imageVolumeDir(), e.Name())
		mi, err := mount.Lookup(key)
		require.NoError(t, err)
		assert.Equal(t, key, mi.Mountpoint)
		if !strings.HasPrefix(e.Name(), "volume-") {
			assert.Equal(t, "overlay", mi.FSType, "read-only volume %s", key)
			mounts, err := roSn.Mounts(ctx, key)
			require.NoError(t, err)
			for _, m := range mounts {
				for _, o := range m.Options {
					if dir, ok := strings.CutPrefix(o, "upperdir="); ok {
						volumes[key] = volume{roSn, dir}
					}
				}
			}
			continue
		}
		assert.Equal(t, fs, mi.FSType, "writable volume %s", key)
		_, err = roSn.Stat(ctx, key)
		assert.True(t, errdefs.IsNotFound(err), "writable volume %s is not an overlayfs snapshot: %v", key, err)
		info, err := rwSn.Stat(ctx, key)
		require.NoError(t, err)
		assert.Equal(t, snapshots.KindActive, info.Kind)
		mounts, err := rwSn.Mounts(ctx, key)
		require.NoError(t, err)
		require.Len(t, mounts, 1)
		v := volume{sn: rwSn}
		if mounts[0].Type == "bind" {
			v.dataDir = mounts[0].Source
		}
		volumes[key] = v
	}
	require.Len(t, volumes, 3)

	writer.stop(true)
	writerStopped = true

	require.Eventually(t, func() bool {
		for key, v := range volumes {
			if _, err := v.sn.Stat(ctx, key); !errdefs.IsNotFound(err) {
				return false
			}
			if v.dataDir == "" {
				continue
			}
			if _, err := os.Stat(v.dataDir); !os.IsNotExist(err) {
				return false
			}
		}
		_, err := os.Stat(writer.imageVolumeDir())
		return os.IsNotExist(err)
	}, 30*time.Second, 500*time.Millisecond, "snapshots and data directories of %v should be reclaimed", volumes)

	assert.Contains(t, execOutput(t, readerCn, "cat", "/ro/etc/os-release"), "Alpine Linux")
}

func TestImageVolumeWritableRefused(t *testing.T) {
	fs := reflinkFS(t, "ext4")
	image := images.Get(images.Alpine)
	pullImagesByCRI(t, imageService, image)

	pod := newPodTCtx(t, runtimeService, t.Name(), "image-volume")
	defer pod.stop(true)

	cfg := ContainerConfig("writable", image, WithCommand("sleep", "1d"), WithWritableImageVolumeMount(image, "scratch", "/scratch"))
	_, err := runtimeService.CreateContainer(pod.id, cfg, pod.cfg)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "writable image volumes use the reflink snapshotter, which failed to load")
	assert.Contains(t, err.Error(), "is on "+fs+" without reflink support")
	_, err = os.Stat(filepath.Join(pod.imageVolumeDir(), "volume-scratch"))
	assert.True(t, os.IsNotExist(err), "a refused writable volume leaves no mount point")

	reader := pod.createContainer("reader", image, criruntime.ContainerState_CONTAINER_RUNNING,
		WithCommand("sleep", "1d"),
		WithImageVolumeMount(image, "", "/ro"))
	assert.Contains(t, execOutput(t, reader, "cat", "/ro/etc/os-release"), "Alpine Linux")
}
