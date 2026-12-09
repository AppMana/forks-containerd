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

package archive

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

type cloneTestFile struct {
	name string
	data []byte
}

// writeCloneTestTar writes a tar whose regular file data starts on 4096-byte
// boundaries when aligned, padding each file's PAX header with a comment
// record, and returns its path.
func writeCloneTestTar(t *testing.T, dir string, aligned bool, files []cloneTestFile) string {
	t.Helper()
	var out bytes.Buffer
	tw := tar.NewWriter(&out)
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: "d/", Mode: 0o755, Format: tar.FormatPAX}); err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		hdr := &tar.Header{Typeflag: tar.TypeReg, Name: f.name, Mode: 0o644, Size: int64(len(f.data)), Format: tar.FormatPAX}
		if aligned {
			if err := tw.Flush(); err != nil {
				t.Fatal(err)
			}
			pos := out.Len()
			found := false
			for k := 1; k <= 8192 && !found; k++ {
				var probe bytes.Buffer
				p := tar.NewWriter(&probe)
				h := *hdr
				h.PAXRecords = map[string]string{"comment": strings.Repeat("0", k)}
				if err := p.WriteHeader(&h); err != nil {
					t.Fatal(err)
				}
				if (pos+probe.Len())%4096 == 0 {
					hdr.PAXRecords = h.PAXRecords
					found = true
				}
			}
			if !found {
				t.Fatal("no PAX padding aligns the file data")
			}
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(f.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "layer.tar")
	if err := os.WriteFile(path, out.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func requireReflink(t *testing.T, dir string) {
	t.Helper()
	src, err := os.CreateTemp(dir, "probe")
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	if _, err := src.Write(make([]byte, 4096)); err != nil {
		t.Fatal(err)
	}
	dst, err := os.CreateTemp(dir, "probe")
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	if err := unix.IoctlFileClone(int(dst.Fd()), int(src.Fd())); err != nil {
		t.Skipf("%s does not reflink: %v", dir, err)
	}
}

func cloneTestFiles() []cloneTestFile {
	big := bytes.Repeat([]byte("0123456789abcdef"), 3*4096/16+77) // 3 blocks and a tail
	exact := bytes.Repeat([]byte{7}, 8192)
	return []cloneTestFile{
		{"d/big.bin", big},
		{"d/exact.bin", exact},
		{"d/small.txt", []byte("under one block\n")},
		{"d/empty", nil},
	}
}

func applyClone(t *testing.T, layer string, stats *CloneStats) string {
	t.Helper()
	src, err := os.Open(layer)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	root := filepath.Join(filepath.Dir(layer), "root")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Apply(context.Background(), root, src, WithCloneFrom(src, stats), WithNoSameOwner()); err != nil {
		t.Fatal(err)
	}
	// The stream must be consumed exactly as without cloning.
	if rest, err := io.ReadAll(src); err != nil || len(rest) != 0 {
		t.Fatalf("Apply left %d bytes unread: %v", len(rest), err)
	}
	return root
}

func requireFiles(t *testing.T, root string, files []cloneTestFile) {
	t.Helper()
	for _, f := range files {
		got, err := os.ReadFile(filepath.Join(root, f.name))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, f.data) {
			t.Fatalf("%s: %d bytes differ from the layer's %d", f.name, len(got), len(f.data))
		}
	}
}

// Block-aligned file data is cloned from the layer blob: whole blocks
// shared, the tail copied.
func TestApplyClonesAlignedFileData(t *testing.T) {
	dir := t.TempDir()
	requireReflink(t, dir)
	files := cloneTestFiles()
	var stats CloneStats
	root := applyClone(t, writeCloneTestTar(t, dir, true, files), &stats)
	requireFiles(t, root, files)
	if stats.Files != 2 || stats.Bytes != 3*4096+8192 {
		t.Fatalf("cloned %d files, %d bytes; want 2 files, %d bytes", stats.Files, stats.Bytes, 3*4096+8192)
	}
}

// Unaligned file data is copied, and the result is the same.
func TestApplyCopiesUnalignedFileData(t *testing.T) {
	dir := t.TempDir()
	files := cloneTestFiles()
	var stats CloneStats
	root := applyClone(t, writeCloneTestTar(t, dir, false, files), &stats)
	requireFiles(t, root, files)
}

// A clone source on a filesystem without reflink falls back to copying.
func TestApplyCopiesWhenCloneFails(t *testing.T) {
	dir := t.TempDir()
	files := cloneTestFiles()
	layer := writeCloneTestTar(t, dir, true, files)
	src, err := os.Open(layer)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	// A pipe has no extents to clone from.
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()
	pw.Close()
	root := filepath.Join(dir, "root")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	var stats CloneStats
	if _, err := Apply(context.Background(), root, src, WithCloneFrom(pr, &stats), WithNoSameOwner()); err != nil {
		t.Fatal(err)
	}
	requireFiles(t, root, files)
	if stats.Files != 0 || stats.Fallbacks == 0 {
		t.Fatalf("stats %+v: want no clones and a fallback", stats)
	}
}

func TestCloneRequiresContiguousFileData(t *testing.T) {
	for _, key := range []string{"GNU.sparse.map", "GNU.sparse.major", "GNU.sparse.size"} {
		hdr := tar.Header{Typeflag: tar.TypeReg, PAXRecords: map[string]string{key: "1"}}
		if contiguousFileData(&hdr) {
			t.Fatalf("sparse entry with %s eligible for cloning", key)
		}
	}
}
