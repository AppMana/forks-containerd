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

package overlay

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/containerd/v2/pkg/testutil"
	"github.com/containerd/containerd/v2/pkg/testutil/clonetest"
	"golang.org/x/sys/unix"
)

const (
	cloneTestFileSize = 256 << 20
	cloneTestWriteAt  = 128 << 20
	cloneTestWrite    = 4096
	// cloneTestMaxWritten bounds what the device may write for one 4 KiB
	// write into a cloned file: the new block, metadata and the log. A full
	// copy-up writes the whole 256 MiB.
	cloneTestMaxWritten = 16 << 20
)

func writeRandomFile(t *testing.T, path string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	buf := make([]byte, 1<<20)
	for i := 0; i < cloneTestFileSize/len(buf); i++ {
		if _, err := rand.Read(buf); err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(buf); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Sync(); err != nil {
		t.Fatal(err)
	}
}

// writeThrough writes 4 KiB into the middle of the lower file through the
// overlay mount and returns the bytes the device wrote for it.
func writeThrough(t *testing.T, fs clonetest.FS, merged string) uint64 {
	t.Helper()
	unix.Sync()
	before := clonetest.BytesWritten(t, fs.Device)
	f, err := os.OpenFile(filepath.Join(merged, "large"), os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt(make([]byte, cloneTestWrite), cloneTestWriteAt); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	unix.Sync()
	return clonetest.BytesWritten(t, fs.Device) - before
}

func requireCloned(t *testing.T, upper string, written uint64) {
	t.Helper()
	shared, total := clonetest.SharedBytes(t, upper)
	t.Logf("copy-up wrote %d bytes; upper file shares %d of %d bytes", written, shared, total)
	if total != cloneTestFileSize {
		t.Fatalf("upper file maps %d bytes, want %d", total, cloneTestFileSize)
	}
	if owned := total - shared; owned > 128<<10 {
		t.Errorf("upper file owns %d bytes after a %d byte write; copy-up did not clone", owned, cloneTestWrite)
	}
	if written > cloneTestMaxWritten {
		t.Errorf("device wrote %d bytes for a %d byte write; copy-up copied the file", written, cloneTestWrite)
	}
}

// TestOverlayCopyUpClones checks that overlay copy-up of a large file
// clones its extents rather than copying them on every filesystem writable
// image volumes run on, with a plain overlay mount, with volatile, with the
// layers in different btrfs subvolumes and through the snapshotter.
func TestOverlayCopyUpClones(t *testing.T) {
	testutil.RequiresRoot(t)
	for name, newFS := range clonetest.CloningFilesystems() {
		t.Run(name, func(t *testing.T) {
			modes := []string{"mount", "mount-volatile", "snapshotter"}
			if strings.HasPrefix(name, "btrfs") {
				modes = append(modes, "subvolumes")
			}
			for _, mode := range modes {
				t.Run(mode, func(t *testing.T) {
					fs := newFS(t)
					switch mode {
					case "mount", "mount-volatile":
						// upper and work share a directory, as in a snapshot:
						// overlay needs them on one filesystem, and in the
						// subvolumes mode that directory is its own subvolume.
						lower, layer := filepath.Join(fs.Dir, "lower"), filepath.Join(fs.Dir, "layer")
						upper, work := filepath.Join(layer, "fs"), filepath.Join(layer, "work")
						for _, d := range []string{lower, layer} {
							if mode == "subvolumes" {
								if out, err := exec.Command("btrfs", "subvolume", "create", d).CombinedOutput(); err != nil {
									t.Fatalf("btrfs subvolume create: %s: %v", out, err)
								}
							} else if err := os.Mkdir(d, 0755); err != nil {
								t.Fatal(err)
							}
						}
						for _, d := range []string{upper, work} {
							if err := os.Mkdir(d, 0755); err != nil {
								t.Fatal(err)
							}
						}
						writeRandomFile(t, filepath.Join(lower, "large"))
						opts := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s", lower, upper, work)
						if mode == "mount-volatile" {
							opts += ",volatile"
						}
						merged := t.TempDir()
						if err := unix.Mount("overlay", merged, "overlay", 0, opts); err != nil {
							t.Fatalf("mount overlay %s: %v", opts, err)
						}
						defer unix.Unmount(merged, unix.MNT_DETACH)
						written := writeThrough(t, fs, merged)
						requireCloned(t, filepath.Join(upper, "large"), written)
					case "snapshotter":
						ctx := namespaces.WithNamespace(context.Background(), "testsuite")
						sn, err := NewSnapshotter(filepath.Join(fs.Dir, "overlayfs"))
						if err != nil {
							t.Fatal(err)
						}
						defer sn.Close()
						mounts, err := sn.Prepare(ctx, "layer-active", "")
						if err != nil {
							t.Fatal(err)
						}
						layer := t.TempDir()
						if err := mount.All(mounts, layer); err != nil {
							t.Fatal(err)
						}
						writeRandomFile(t, filepath.Join(layer, "large"))
						if err := mount.UnmountAll(layer, 0); err != nil {
							t.Fatal(err)
						}
						if err := sn.Commit(ctx, "layer", "layer-active"); err != nil {
							t.Fatal(err)
						}
						mounts, err = sn.Prepare(ctx, "volume", "layer")
						if err != nil {
							t.Fatal(err)
						}
						merged := t.TempDir()
						if err := mount.All(mounts, merged); err != nil {
							t.Fatal(err)
						}
						defer mount.UnmountAll(merged, unix.MNT_DETACH)
						written := writeThrough(t, fs, merged)
						var upper string
						for _, o := range mounts[0].Options {
							if d, ok := strings.CutPrefix(o, "upperdir="); ok {
								upper = d
							}
						}
						if upper == "" {
							t.Fatalf("no upperdir in %+v", mounts)
						}
						requireCloned(t, filepath.Join(upper, "large"), written)
					}
				})
			}
		})
	}
}

// TestOverlayCopyUpOnExt4Copies records why ext4 nodes need the XFS image:
// ext4 cannot clone, so copy-up writes the whole file.
func TestOverlayCopyUpOnExt4Copies(t *testing.T) {
	testutil.RequiresRoot(t)
	fs := clonetest.LoopFS(t, 1<<30, "", "mkfs.ext4", "-F", "-q")
	lower, upper, work := filepath.Join(fs.Dir, "lower"), filepath.Join(fs.Dir, "upper"), filepath.Join(fs.Dir, "work")
	for _, d := range []string{lower, upper, work} {
		if err := os.Mkdir(d, 0755); err != nil {
			t.Fatal(err)
		}
	}
	writeRandomFile(t, filepath.Join(lower, "large"))
	merged := t.TempDir()
	if err := unix.Mount("overlay", merged, "overlay", 0, fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s", lower, upper, work)); err != nil {
		t.Fatal(err)
	}
	defer unix.Unmount(merged, unix.MNT_DETACH)
	if written := writeThrough(t, fs, merged); written < cloneTestFileSize {
		t.Fatalf("ext4 copy-up wrote %d bytes, expected a full %d byte copy", written, cloneTestFileSize)
	}
}
