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
	"strconv"
	"strings"
	"testing"
	"unsafe"

	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/containerd/v2/pkg/testutil"
	"github.com/containerd/continuity/testutil/loopback"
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

// cloneFS is a filesystem for the copy-up tests: dir is where the overlay
// layers go and device is the block device whose writes are counted.
type cloneFS struct {
	dir, device string
}

func loopMkfs(t *testing.T, size int64, mountOpts string, mkfs ...string) cloneFS {
	t.Helper()
	if _, err := exec.LookPath(mkfs[0]); err != nil {
		t.Skipf("%s not installed: %v", mkfs[0], err)
	}
	loop, err := loopback.New(size)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { loop.Close() })
	if out, err := exec.Command(mkfs[0], append(mkfs[1:], loop.Device)...).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s: %v", mkfs, out, err)
	}
	dir := t.TempDir()
	if err := unix.Mount(loop.Device, dir, fsTypeOf(mkfs[0]), 0, mountOpts); err != nil {
		t.Fatalf("mount %s -o %q: %v", loop.Device, mountOpts, err)
	}
	t.Cleanup(func() { mount.UnmountAll(dir, unix.MNT_DETACH) })
	return cloneFS{dir: dir, device: loop.Device}
}

func fsTypeOf(mkfs string) string {
	return strings.TrimPrefix(mkfs, "mkfs.")
}

// xfsImageOnExt4 is the ext4 node layout: a sparse XFS image file on ext4,
// loop-mounted.
func xfsImageOnExt4(t *testing.T) cloneFS {
	host := loopMkfs(t, 1<<30, "", "mkfs.ext4", "-F", "-q")
	img := filepath.Join(host.dir, "overlayfs.xfs")
	if err := os.WriteFile(img, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(img, 4<<30); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("mkfs.xfs", "-q", "-f", "-m", "reflink=1", "-n", "ftype=1", img).CombinedOutput(); err != nil {
		t.Fatalf("mkfs.xfs: %s: %v", out, err)
	}
	dir := t.TempDir()
	if err := mount.All([]mount.Mount{{Type: "xfs", Source: img, Options: []string{"loop"}}}, dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mount.UnmountAll(dir, unix.MNT_DETACH) })
	// The writes that matter land on the ext4 device under the image.
	return cloneFS{dir: dir, device: host.device}
}

func cloneFilesystems() map[string]func(*testing.T) cloneFS {
	return map[string]func(*testing.T) cloneFS{
		"btrfs": func(t *testing.T) cloneFS { return loopMkfs(t, 1<<30, "", "mkfs.btrfs", "-f", "-q") },
		"btrfs-compress-zstd-3": func(t *testing.T) cloneFS {
			return loopMkfs(t, 1<<30, "compress=zstd:3,discard=async", "mkfs.btrfs", "-f", "-q")
		},
		"xfs":               func(t *testing.T) cloneFS { return loopMkfs(t, 1<<30, "", "mkfs.xfs", "-f", "-q", "-m", "reflink=1") },
		"xfs-image-on-ext4": xfsImageOnExt4,
	}
}

// sectorsWritten reads the sectors the block device has written.
func sectorsWritten(t *testing.T, device string) uint64 {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("/sys/block", filepath.Base(device), "stat"))
	if err != nil {
		t.Fatal(err)
	}
	f := strings.Fields(string(b))
	n, err := strconv.ParseUint(f[6], 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

const (
	fsIocFiemap        = 0xC020660B
	fiemapExtentLast   = 0x1
	fiemapExtentShared = 0x2000
	fiemapFlagSync     = 0x1
	fiemapExtents      = 64
)

type fiemapExtent struct {
	Logical, Physical, Length uint64
	_                         [2]uint64
	Flags                     uint32
	_                         [3]uint32
}

type fiemap struct {
	Start, Length               uint64
	Flags, MappedExtents, Count uint32
	_                           uint32
	Extents                     [fiemapExtents]fiemapExtent
}

// sharedBytes is how many bytes of path the filesystem reports as shared
// with another file, and how many it maps in all.
func sharedBytes(t *testing.T, path string) (shared, total uint64) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var start uint64
	for {
		m := fiemap{Start: start, Length: ^uint64(0), Flags: fiemapFlagSync, Count: fiemapExtents}
		if _, _, errno := unix.Syscall(unix.SYS_IOCTL, f.Fd(), fsIocFiemap, uintptr(unsafe.Pointer(&m))); errno != 0 {
			t.Fatalf("FIEMAP %s: %v", path, errno)
		}
		if m.MappedExtents == 0 {
			return
		}
		for _, e := range m.Extents[:m.MappedExtents] {
			total += e.Length
			if e.Flags&fiemapExtentShared != 0 {
				shared += e.Length
			}
			start = e.Logical + e.Length
			if e.Flags&fiemapExtentLast != 0 {
				return
			}
		}
	}
}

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
func writeThrough(t *testing.T, fs cloneFS, merged string) uint64 {
	t.Helper()
	unix.Sync()
	before := sectorsWritten(t, fs.device)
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
	return (sectorsWritten(t, fs.device) - before) * 512
}

func requireCloned(t *testing.T, upper string, written uint64) {
	t.Helper()
	shared, total := sharedBytes(t, upper)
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
	for name, newFS := range cloneFilesystems() {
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
						lower, layer := filepath.Join(fs.dir, "lower"), filepath.Join(fs.dir, "layer")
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
						sn, err := NewSnapshotter(filepath.Join(fs.dir, "overlayfs"))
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
	fs := loopMkfs(t, 1<<30, "", "mkfs.ext4", "-F", "-q")
	lower, upper, work := filepath.Join(fs.dir, "lower"), filepath.Join(fs.dir, "upper"), filepath.Join(fs.dir, "work")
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
