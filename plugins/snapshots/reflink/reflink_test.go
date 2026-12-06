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

package reflink

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/containerd/v2/core/snapshots/testsuite"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/containerd/v2/pkg/testutil"
	"github.com/containerd/continuity/testutil/loopback"
	"golang.org/x/sys/unix"
)

// loopFS formats a loop device with mkfs and mounts it at a new directory.
func loopFS(t testing.TB, size int64, mkfs ...string) string {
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
	if out, err := exec.Command("mount", loop.Device, dir).CombinedOutput(); err != nil {
		t.Fatalf("mount %s: %s: %v", loop.Device, out, err)
	}
	t.Cleanup(func() {
		if err := mount.UnmountAll(dir, unix.MNT_DETACH); err != nil {
			t.Errorf("unmount %s: %v", dir, err)
		}
	})
	return dir
}

func xfsReflink(t testing.TB) string {
	return loopFS(t, 512<<20, "mkfs.xfs", "-f", "-m", "reflink=1")
}

func btrfsFS(t testing.TB) string {
	return loopFS(t, 512<<20, "mkfs.btrfs", "-f")
}

func suiteOn(fs func(testing.TB) string) func(t *testing.T) func(context.Context, string) (snapshots.Snapshotter, func() error, error) {
	return func(t *testing.T) func(context.Context, string) (snapshots.Snapshotter, func() error, error) {
		return func(ctx context.Context, root string) (snapshots.Snapshotter, func() error, error) {
			sn, err := NewSnapshotter(filepath.Join(fs(t), "snapshots"))
			if err != nil {
				return nil, nil, err
			}
			return sn, sn.Close, nil
		}
	}
}

func TestReflinkSnapshotterXFS(t *testing.T) {
	testutil.RequiresRoot(t)
	testsuite.SnapshotterSuite(t, "ReflinkXFS", suiteOn(xfsReflink)(t))
}

func TestReflinkSnapshotterBtrfs(t *testing.T) {
	testutil.RequiresRoot(t)
	testsuite.SnapshotterSuite(t, "ReflinkBtrfs", suiteOn(btrfsFS)(t))
}

func TestReflinkRefusesFilesystemsThatCannotClone(t *testing.T) {
	testutil.RequiresRoot(t)
	for _, c := range []struct {
		name, fs string
		root     func(testing.TB) string
	}{
		{"ext4", "ext4", func(t testing.TB) string { return loopFS(t, 256<<20, "mkfs.ext4", "-F", "-q") }},
		{"xfs-reflink-0", "xfs", func(t testing.TB) string { return loopFS(t, 512<<20, "mkfs.xfs", "-f", "-m", "reflink=0") }},
		{"tmpfs", "tmpfs", func(t testing.TB) string {
			dir := t.TempDir()
			if err := unix.Mount("tmpfs", dir, "tmpfs", 0, "size=64m"); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { unix.Unmount(dir, unix.MNT_DETACH) })
			return dir
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			root := filepath.Join(c.root(t), "snapshots")
			sn, err := NewSnapshotter(root)
			if err == nil {
				sn.Close()
				t.Fatal("snapshotter loaded on a filesystem that cannot clone")
			}
			if !errors.Is(err, ErrNoReflink) {
				t.Fatalf("got %v, want ErrNoReflink", err)
			}
			for _, want := range []string{root, c.fs} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not name %q", err, want)
				}
			}
		})
	}
}

const (
	fsIocFiemap          = 0xC020660B
	fiemapExtentLast     = 0x1
	fiemapExtentShared   = 0x2000
	fiemapFlagSync       = 0x1
	fiemapExtentsPerCall = 64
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
	Extents                     [fiemapExtentsPerCall]fiemapExtent
}

// sharedBytes is how many bytes of path's extents the filesystem reports as
// shared with another file.
func sharedBytes(t *testing.T, path string) (shared, total uint64) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var start uint64
	for {
		m := fiemap{Start: start, Length: ^uint64(0), Flags: fiemapFlagSync, Count: fiemapExtentsPerCall}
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

type entry struct {
	mode       os.FileMode
	uid, gid   uint32
	rdev       uint64
	mtime      int64
	link       string
	xattrs     map[string]string
	content    []byte
	inodeGroup string
}

func xattrs(t *testing.T, path string) map[string]string {
	t.Helper()
	m := map[string]string{}
	sz, err := unix.Llistxattr(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, sz)
	if sz, err = unix.Llistxattr(path, buf); err != nil {
		t.Fatal(err)
	}
	for _, k := range strings.Split(strings.TrimRight(string(buf[:sz]), "\x00"), "\x00") {
		if k == "" {
			continue
		}
		v := make([]byte, 4096)
		n, err := unix.Lgetxattr(path, k, v)
		if err != nil {
			t.Fatal(err)
		}
		m[k] = string(v[:n])
	}
	return m
}

// tree records everything a clone must keep, keyed by path relative to root.
// Hard links share an inodeGroup named after the first path of the inode.
func tree(t *testing.T, root string) map[string]entry {
	t.Helper()
	out := map[string]entry{}
	inodes := map[uint64]string{}
	err := filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		st := fi.Sys().(*syscall.Stat_t)
		e := entry{mode: fi.Mode(), uid: st.Uid, gid: st.Gid, mtime: st.Mtim.Nano(), xattrs: xattrs(t, p)}
		switch {
		case fi.Mode()&os.ModeSymlink != 0:
			e.link, _ = os.Readlink(p)
		case fi.Mode()&(os.ModeDevice|os.ModeCharDevice) != 0:
			e.rdev = st.Rdev
		case fi.Mode().IsRegular():
			if fi.Size() <= 1<<20 {
				e.content, _ = os.ReadFile(p)
			}
			if first, ok := inodes[st.Ino]; ok {
				e.inodeGroup = first
			} else {
				inodes[st.Ino], e.inodeGroup = rel, rel
			}
		}
		if fi.IsDir() {
			e.mtime = 0
		}
		out[rel] = e
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// populate fills dir with every kind of entry a container image holds.
func populate(t *testing.T, dir string) {
	t.Helper()
	big := make([]byte, 64<<20)
	if _, err := rand.Read(big); err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(dir, "data", "sub"), 0750))
	must(os.WriteFile(filepath.Join(dir, "data", "large.bin"), big, 0644))
	must(os.WriteFile(filepath.Join(dir, "data", "hello.txt"), []byte("image content\n"), 0644))
	must(os.Link(filepath.Join(dir, "data", "hello.txt"), filepath.Join(dir, "data", "sub", "hello-link.txt")))
	must(os.Symlink("../hello.txt", filepath.Join(dir, "data", "sub", "hello-sym")))
	must(unix.Mkfifo(filepath.Join(dir, "data", "fifo"), 0600))
	must(unix.Mknod(filepath.Join(dir, "data", "null"), unix.S_IFCHR|0666, int(unix.Mkdev(1, 3))))
	must(os.WriteFile(filepath.Join(dir, "data", "setuid"), []byte("#!/bin/sh\n"), 0755))
	must(os.Lchown(filepath.Join(dir, "data", "setuid"), 1234, 5678))
	must(os.Chmod(filepath.Join(dir, "data", "setuid"), 0755|os.ModeSetuid))
	must(os.Lchown(filepath.Join(dir, "data", "sub"), 1234, 5678))
	must(os.Lchown(filepath.Join(dir, "data", "sub", "hello-sym"), 4321, 8765))
	must(unix.Lsetxattr(filepath.Join(dir, "data", "hello.txt"), "user.origin", []byte("image"), 0))
	must(unix.Lsetxattr(filepath.Join(dir, "data", "sub"), "trusted.marker", []byte("dir"), 0))
	// security.capability v2: cap_net_bind_service, effective.
	capability := []byte{0, 0, 0, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	must(unix.Lsetxattr(filepath.Join(dir, "data", "large.bin"), "security.capability", capability, 0))
	old := time.Date(2020, 1, 2, 3, 4, 5, 6789, time.UTC)
	for _, p := range []string{"data/large.bin", "data/hello.txt", "data/setuid", "data/fifo", "data/null"} {
		must(os.Chtimes(filepath.Join(dir, p), old, old))
	}
	must(unix.Lutimes(filepath.Join(dir, "data", "sub", "hello-sym"), []unix.Timeval{unix.NsecToTimeval(old.UnixNano()), unix.NsecToTimeval(old.UnixNano())}))
}

// activeDir is the directory holding a snapshot: the bind source for the
// clone backend, a mount of the subvolume for btrfs.
func activeDir(t *testing.T, mounts []mount.Mount) string {
	t.Helper()
	if len(mounts) != 1 {
		t.Fatalf("mounts %+v", mounts)
	}
	if mounts[0].Type == "bind" {
		return mounts[0].Source
	}
	dir := t.TempDir()
	if err := mount.All(mounts, dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := mount.UnmountAll(dir, unix.MNT_DETACH); err != nil {
			t.Errorf("unmount %s: %v", dir, err)
		}
	})
	return dir
}

func cloneCase(t *testing.T, fs func(testing.TB) string) (sn snapshots.Snapshotter, parentDir, childDir string, ctx context.Context) {
	t.Helper()
	ctx = namespaces.WithNamespace(context.Background(), "testsuite")
	sn, err := NewSnapshotter(filepath.Join(fs(t), "snapshots"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sn.Close() })
	m, err := sn.Prepare(ctx, "base-active", "")
	if err != nil {
		t.Fatal(err)
	}
	parentDir = activeDir(t, m)
	populate(t, parentDir)
	if err := sn.Commit(ctx, "base", "base-active"); err != nil {
		t.Fatal(err)
	}
	m, err = sn.View(ctx, "base-view", "base")
	if err != nil {
		t.Fatal(err)
	}
	parentDir = activeDir(t, m)
	m, err = sn.Prepare(ctx, "volume-scratch", "base")
	if err != nil {
		t.Fatal(err)
	}
	return sn, parentDir, activeDir(t, m), ctx
}

func requireSameTree(t *testing.T, parentDir, childDir string) {
	t.Helper()
	parent, child := tree(t, parentDir), tree(t, childDir)
	for k, pe := range parent {
		ce, ok := child[k]
		if !ok {
			t.Errorf("%s missing from the clone", k)
			continue
		}
		if fmt.Sprintf("%+v", pe) != fmt.Sprintf("%+v", ce) {
			t.Errorf("%s differs:\nparent %+v\nclone  %+v", k, pe, ce)
		}
	}
	for k := range child {
		if _, ok := parent[k]; !ok {
			t.Errorf("%s only in the clone", k)
		}
	}
}

func TestReflinkXFSCloneSharesExtentsAndKeepsEverything(t *testing.T) {
	testutil.RequiresRoot(t)
	_, parentDir, childDir, _ := cloneCase(t, xfsReflink)
	requireSameTree(t, parentDir, childDir)
	large := filepath.Join(childDir, "data", "large.bin")
	if shared, total := sharedBytes(t, large); total != 64<<20 || shared != total {
		t.Fatalf("clone shares %d of %d bytes, want all %d", shared, total, 64<<20)
	}
	before, err := os.ReadFile(filepath.Join(parentDir, "data", "large.bin"))
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(large, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt(bytes.Repeat([]byte{0xAB}, 4096), 32<<20); err != nil {
		t.Fatal(err)
	}
	if err := f.Sync(); err != nil {
		t.Fatal(err)
	}
	f.Close()
	after, err := os.ReadFile(filepath.Join(parentDir, "data", "large.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("a write to the clone changed the parent")
	}
	if shared, total := sharedBytes(t, large); total-shared != 4096 {
		t.Fatalf("after a 4 KiB write the clone owns %d bytes, want 4096", total-shared)
	}
	if err := os.Rename(filepath.Join(childDir, "data", "sub"), filepath.Join(childDir, "data", "moved")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(parentDir, "data", "sub", "hello-sym")); err != nil {
		t.Fatalf("renaming in the clone touched the parent: %v", err)
	}
}

func TestReflinkBtrfsPrepareIsASubvolumeSnapshot(t *testing.T) {
	testutil.RequiresRoot(t)
	_, parentDir, childDir, _ := cloneCase(t, btrfsFS)
	requireSameTree(t, parentDir, childDir)
	var st unix.Stat_t
	if err := unix.Stat(childDir, &st); err != nil {
		t.Fatal(err)
	}
	if st.Ino != 256 {
		t.Fatalf("%s has inode %d; a btrfs subvolume root has 256", childDir, st.Ino)
	}
	if shared, total := sharedBytes(t, filepath.Join(childDir, "data", "large.bin")); total != 64<<20 || shared != total {
		t.Fatalf("snapshot shares %d of %d bytes", shared, total)
	}
}

func TestReflinkXFSCloneFailureFailsPrepareWithoutCopying(t *testing.T) {
	testutil.RequiresRoot(t)
	ctx := namespaces.WithNamespace(context.Background(), "testsuite")
	sn, err := NewSnapshotter(filepath.Join(xfsReflink(t), "snapshots"))
	if err != nil {
		t.Fatal(err)
	}
	defer sn.Close()
	m, err := sn.Prepare(ctx, "base-active", "")
	if err != nil {
		t.Fatal(err)
	}
	dir := activeDir(t, m)
	if err := os.WriteFile(filepath.Join(dir, "elsewhere"), nil, 0644); err != nil {
		t.Fatal(err)
	}
	other := t.TempDir()
	if err := unix.Mount("tmpfs", other, "tmpfs", 0, "size=16m"); err != nil {
		t.Fatal(err)
	}
	defer unix.Unmount(other, unix.MNT_DETACH)
	if err := os.WriteFile(filepath.Join(other, "f"), []byte("on another filesystem"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mount(filepath.Join(other, "f"), filepath.Join(dir, "elsewhere"), "", unix.MS_BIND, ""); err != nil {
		t.Fatal(err)
	}
	defer unix.Unmount(filepath.Join(dir, "elsewhere"), unix.MNT_DETACH)
	if err := sn.Commit(ctx, "base", "base-active"); err != nil {
		t.Fatal(err)
	}
	_, err = sn.Prepare(ctx, "volume-scratch", "base")
	if !errors.Is(err, unix.EXDEV) {
		t.Fatalf("Prepare over a file it cannot clone: %v, want EXDEV", err)
	}
	if _, err := sn.Stat(ctx, "volume-scratch"); err == nil {
		t.Fatal("a failed Prepare left its snapshot")
	}
	entries, err := os.ReadDir(filepath.Join(filepath.Dir(dir)))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("a failed Prepare left directories: %v", entries)
	}
}
