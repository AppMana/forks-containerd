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
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/containerd/containerd/v2/pkg/testutil"
	"github.com/containerd/containerd/v2/pkg/testutil/clonetest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// TestImageVolumeWritableCopyUpClones writes 4 KiB into a 64 MiB image
// file through a writable image volume on each filesystem writable volumes
// run on, and requires the volume's copy of the file to share every other
// extent with the image and the device to write a small fraction of it.
func TestImageVolumeWritableCopyUpClones(t *testing.T) {
	testutil.RequiresRoot(t)
	large := make([]byte, 64<<20)
	_, err := rand.Read(large)
	require.NoError(t, err)
	for name, newFS := range clonetest.CloningFilesystems() {
		t.Run(name, func(t *testing.T) {
			fs := newFS(t)
			e := newImageVolumeTestEnvOn(t, fs.Dir, large)
			rw := imageVolumeMount("/rw", false, "a")
			ro := imageVolumeMount("/ro", true, "")
			e.mutate(t, rw, ro)

			mounts, err := e.snapshotter.Mounts(e.ctx, rw.HostPath)
			require.NoError(t, err)
			upper := overlayUpperDir(t, mounts)

			unix.Sync()
			before := clonetest.BytesWritten(t, fs.Device)
			f, err := os.OpenFile(filepath.Join(rw.HostPath, "large.bin"), os.O_WRONLY, 0)
			require.NoError(t, err)
			_, err = f.WriteAt(make([]byte, 4096), 32<<20)
			require.NoError(t, err)
			require.NoError(t, f.Close())
			unix.Sync()
			written := clonetest.BytesWritten(t, fs.Device) - before

			shared, total := clonetest.SharedBytes(t, filepath.Join(upper, "large.bin"))
			t.Logf("first 4 KiB write: device wrote %d bytes, volume file shares %d of %d bytes", written, shared, total)
			assert.Equal(t, uint64(len(large)), total)
			assert.LessOrEqual(t, total-shared, uint64(128<<10), "copy-up did not clone")
			assert.Less(t, written, uint64(8<<20), "copy-up copied the file")

			image, err := os.ReadFile(filepath.Join(ro.HostPath, "large.bin"))
			require.NoError(t, err)
			assert.Equal(t, large, image, "the write reached the image")
		})
	}
}
