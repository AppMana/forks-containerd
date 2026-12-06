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
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/core/snapshots"
	"golang.org/x/sys/unix"
)

// ErrNoReflink is returned for a snapshot root on a filesystem that cannot
// clone file extents.
var ErrNoReflink = errors.New("without reflink support; writable image volumes need btrfs or XFS with reflink=1")

// NewSnapshotter returns a snapshotter whose active snapshots are
// copy-on-write clones of their parent made by the filesystem holding root:
// btrfs subvolume snapshots on btrfs, and FICLONE of every file on a
// filesystem that clones extents, such as XFS with reflink=1. It refuses any
// other filesystem; it never copies file data.
func NewSnapshotter(root string) (snapshots.Snapshotter, error) {
	if err := os.MkdirAll(root, 0700); err != nil {
		return nil, err
	}
	m, err := mount.Lookup(root)
	if err != nil {
		return nil, err
	}
	var st unix.Statfs_t
	if err := unix.Statfs(root, &st); err != nil {
		return nil, fmt.Errorf("statfs %s: %w", root, err)
	}
	if st.Type == unix.BTRFS_SUPER_MAGIC {
		return newBtrfs(root)
	}
	if err := probeClone(root); err != nil {
		return nil, fmt.Errorf("snapshot root %s is on %s %w (FICLONE: %v)", root, m.FSType, ErrNoReflink, err)
	}
	return newCloneSnapshotter(root)
}

// probeClone clones a one-block file inside root.
func probeClone(root string) error {
	dir, err := os.MkdirTemp(root, "reflink-probe-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	src, err := os.Create(filepath.Join(dir, "src"))
	if err != nil {
		return err
	}
	defer src.Close()
	if _, err := src.Write(make([]byte, 4096)); err != nil {
		return err
	}
	if err := src.Sync(); err != nil {
		return err
	}
	dst, err := os.Create(filepath.Join(dir, "dst"))
	if err != nil {
		return err
	}
	defer dst.Close()
	return unix.IoctlFileClone(int(dst.Fd()), int(src.Fd()))
}
