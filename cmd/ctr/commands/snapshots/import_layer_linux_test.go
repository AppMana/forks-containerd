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

package snapshots

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/containerd/containerd/v2/core/mount"
	digest "github.com/opencontainers/go-digest"
	"golang.org/x/sys/unix"
)

func TestVerifiedLayerClone(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "stage")
	original := []byte("original content")
	if err := os.WriteFile(source, original, 0600); err != nil {
		t.Fatal(err)
	}
	clone, err := verifiedLayerClone(source, dir, digest.FromBytes(original))
	if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOTTY) {
		t.Skip("filesystem does not support reflinks")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer clone.Close()
	if err := os.WriteFile(source, []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := clone.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	contents, err := io.ReadAll(clone)
	if err != nil || string(contents) != string(original) {
		t.Fatalf("private clone = %q, err = %v", contents, err)
	}
	if _, err := verifiedLayerClone(source, dir, digest.FromBytes(original)); err == nil {
		t.Fatal("accepted incorrect digest")
	}
}

func TestVerifiedLayerRejectsSpecialFile(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo")
	if err := unix.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	target := filepath.Join(dir, "regular")
	if err := os.WriteFile(target, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{fifo, link} {
		if _, err := verifiedLayerClone(path, dir, digest.FromBytes(nil)); err == nil {
			t.Errorf("accepted %s", path)
		}
	}
}

func TestLocalBtrfsMountRequiresWritableSubvolume(t *testing.T) {
	for _, m := range [][]mount.Mount{
		nil,
		{{Type: "bind", Source: "/"}},
		{{Type: "btrfs", Options: []string{"subvolid=8", "ro"}}},
		{{Type: "btrfs", Options: []string{"subvolid=0"}}},
		{{Type: "btrfs", Options: []string{"subvolid=/bad"}}},
	} {
		if _, err := localBtrfsMount(m, t.TempDir()); err == nil {
			t.Errorf("accepted invalid prepare response %+v", m)
		}
	}
}
