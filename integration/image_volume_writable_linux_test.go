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
	"strings"
	"testing"
	"time"

	"github.com/containerd/containerd/v2/core/mount"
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

func TestImageVolumeWritable(t *testing.T) {
	ctx := namespaces.WithNamespace(context.Background(), "k8s.io")
	image := images.Get(images.Alpine)
	pullImagesByCRI(t, imageService, image)

	snSrv := containerdClient.SnapshotService("overlayfs")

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
	require.Len(t, entries, 2, "two writable image volumes (read-only volume is node-shared)")

	keys := map[string]string{}
	for _, e := range entries {
		key := filepath.Join(writer.imageVolumeDir(), e.Name())
		mounts, err := snSrv.Mounts(ctx, key)
		require.NoError(t, err)
		for _, m := range mounts {
			for _, o := range m.Options {
				if dir, ok := strings.CutPrefix(o, "upperdir="); ok {
					keys[key] = dir
				}
			}
		}
		mi, err := mount.Lookup(key)
		require.NoError(t, err)
		assert.Equal(t, key, mi.Mountpoint)
	}
	require.Len(t, keys, 2)

	writer.stop(true)
	writerStopped = true

	require.Eventually(t, func() bool {
		for key, upper := range keys {
			if _, err := snSrv.Stat(ctx, key); !errdefs.IsNotFound(err) {
				return false
			}
			if _, err := os.Stat(upper); !os.IsNotExist(err) {
				return false
			}
		}
		_, err := os.Stat(writer.imageVolumeDir())
		return os.IsNotExist(err)
	}, 30*time.Second, 500*time.Millisecond, "snapshots and upper directories of %v should be reclaimed", keys)

	assert.Contains(t, execOutput(t, readerCn, "cat", "/ro/etc/os-release"), "Alpine Linux")
}
