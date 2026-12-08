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

// Package clonetest makes loop-mounted filesystems and measures whether
// files share extents, for tests of copy-on-write behaviour.
package clonetest

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"unsafe"

	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/continuity/testutil/loopback"
	"golang.org/x/sys/unix"
)

// FS is a mounted test filesystem: Dir is its root and Device the block
// device whose writes count against it.
type FS struct {
	Dir, Device string
}

// LoopFS formats a new loop device of size bytes with mkfs and mounts it
// with mountOpts.
func LoopFS(t testing.TB, size int64, mountOpts string, mkfs ...string) FS {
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
	if err := unix.Mount(loop.Device, dir, strings.TrimPrefix(filepath.Base(mkfs[0]), "mkfs."), 0, mountOpts); err != nil {
		t.Fatalf("mount %s -o %q: %v", loop.Device, mountOpts, err)
	}
	t.Cleanup(func() { mount.UnmountAll(dir, unix.MNT_DETACH) })
	return FS{Dir: dir, Device: loop.Device}
}

// XFSImageOnExt4 is the layout of an ext4 node: a sparse XFS image with
// reflink=1 on ext4, loop-mounted with direct I/O. Device is the ext4
// device, which takes the image's writes.
func XFSImageOnExt4(t testing.TB) FS {
	t.Helper()
	host := LoopFS(t, 1<<30, "", "mkfs.ext4", "-F", "-q")
	img := filepath.Join(host.Dir, "overlayfs.xfs")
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
	if err := mount.All([]mount.Mount{{Type: "xfs", Source: img, Options: []string{"loop", "direct-io"}}}, dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mount.UnmountAll(dir, unix.MNT_DETACH) })
	return FS{Dir: dir, Device: host.Device}
}

// CloningFilesystems are the filesystems writable image volumes run on,
// where overlay copy-up must clone.
func CloningFilesystems() map[string]func(testing.TB) FS {
	return map[string]func(testing.TB) FS{
		"btrfs": func(t testing.TB) FS { return LoopFS(t, 1<<30, "", "mkfs.btrfs", "-f", "-q") },
		"btrfs-compress-zstd-3": func(t testing.TB) FS {
			return LoopFS(t, 1<<30, "compress=zstd:3,discard=async", "mkfs.btrfs", "-f", "-q")
		},
		"xfs":               func(t testing.TB) FS { return LoopFS(t, 1<<30, "", "mkfs.xfs", "-f", "-q", "-m", "reflink=1") },
		"xfs-image-on-ext4": XFSImageOnExt4,
	}
}

// BytesWritten is how many bytes device has written.
func BytesWritten(t testing.TB, device string) uint64 {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("/sys/block", filepath.Base(device), "stat"))
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.ParseUint(strings.Fields(string(b))[6], 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return n * 512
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

// SharedBytes is how many bytes of path the filesystem reports as shared
// with another file, and how many it maps in all.
func SharedBytes(t testing.TB, path string) (shared, total uint64) {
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
