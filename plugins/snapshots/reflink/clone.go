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
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

type inode struct {
	dev, ino uint64
}

// cloneTree makes dst, an existing empty directory, a copy of src in which
// every regular file is a FICLONE of its source, sharing its extents. It
// keeps hard links, symlinks, device nodes, FIFOs, sockets, ownership, mode,
// timestamps and every extended attribute. A file it cannot clone fails the
// whole clone; file data is never copied.
func cloneTree(dst, src string) error {
	var st unix.Stat_t
	if err := unix.Lstat(src, &st); err != nil {
		return err
	}
	if err := cloneDir(dst, src, map[inode]string{}); err != nil {
		return err
	}
	return copyMetadata(dst, src, &st)
}

func cloneDir(dst, src string, links map[inode]string) error {
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, e := range entries {
		s, d := filepath.Join(src, e.Name()), filepath.Join(dst, e.Name())
		var st unix.Stat_t
		if err := unix.Lstat(s, &st); err != nil {
			return err
		}
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFDIR:
			if err := unix.Mkdir(d, 0700); err != nil {
				return fmt.Errorf("mkdir %s: %w", d, err)
			}
			if err := cloneDir(d, s, links); err != nil {
				return err
			}
		case unix.S_IFREG:
			if st.Nlink > 1 {
				key := inode{st.Dev, st.Ino}
				if first, ok := links[key]; ok {
					if err := unix.Link(first, d); err != nil {
						return fmt.Errorf("link %s to %s: %w", d, first, err)
					}
					continue
				}
				links[key] = d
			}
			if err := cloneFile(d, s); err != nil {
				return err
			}
		case unix.S_IFLNK:
			target, err := os.Readlink(s)
			if err != nil {
				return err
			}
			if err := unix.Symlink(target, d); err != nil {
				return fmt.Errorf("symlink %s: %w", d, err)
			}
		case unix.S_IFIFO, unix.S_IFCHR, unix.S_IFBLK, unix.S_IFSOCK:
			if err := unix.Mknod(d, st.Mode, int(st.Rdev)); err != nil {
				return fmt.Errorf("mknod %s: %w", d, err)
			}
		default:
			return fmt.Errorf("%s has unknown file type %o", s, st.Mode&unix.S_IFMT)
		}
		if err := copyMetadata(d, s, &st); err != nil {
			return err
		}
	}
	return nil
}

func cloneFile(dst, src string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer out.Close()
	if err := unix.IoctlFileClone(int(out.Fd()), int(in.Fd())); err != nil {
		return fmt.Errorf("FICLONE %s to %s: %w", src, dst, err)
	}
	return out.Close()
}

// copyMetadata gives dst the ownership, mode, extended attributes and
// timestamps of src. Ownership goes first because chown clears set-id bits
// and file capabilities.
func copyMetadata(dst, src string, st *unix.Stat_t) error {
	if err := unix.Lchown(dst, int(st.Uid), int(st.Gid)); err != nil {
		return fmt.Errorf("chown %s: %w", dst, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFLNK {
		if err := unix.Chmod(dst, st.Mode&07777); err != nil {
			return fmt.Errorf("chmod %s: %w", dst, err)
		}
	}
	if err := copyXattrs(dst, src); err != nil {
		return err
	}
	ts := []unix.Timespec{st.Atim, st.Mtim}
	if err := unix.UtimesNanoAt(unix.AT_FDCWD, dst, ts, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return fmt.Errorf("set times on %s: %w", dst, err)
	}
	return nil
}

func copyXattrs(dst, src string) error {
	size, err := unix.Llistxattr(src, nil)
	if err != nil {
		return fmt.Errorf("list xattrs of %s: %w", src, err)
	}
	if size == 0 {
		return nil
	}
	names := make([]byte, size)
	if size, err = unix.Llistxattr(src, names); err != nil {
		return fmt.Errorf("list xattrs of %s: %w", src, err)
	}
	for _, name := range strings.Split(strings.TrimRight(string(names[:size]), "\x00"), "\x00") {
		n, err := unix.Lgetxattr(src, name, nil)
		if err != nil {
			return fmt.Errorf("read xattr %s of %s: %w", name, src, err)
		}
		value := make([]byte, n)
		if n, err = unix.Lgetxattr(src, name, value); err != nil {
			return fmt.Errorf("read xattr %s of %s: %w", name, src, err)
		}
		if err := unix.Lsetxattr(dst, name, value[:n], 0); err != nil {
			return fmt.Errorf("set xattr %s on %s: %w", name, dst, err)
		}
	}
	return nil
}
