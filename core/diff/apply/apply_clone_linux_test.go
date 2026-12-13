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

package apply

import (
	"archive/tar"
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/containerd/containerd/v2/core/content"
	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/plugins/content/local"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

// alignedLayer is an uncompressed layer whose one file's data starts on a
// 4096-byte boundary, padded with a PAX comment record.
func alignedLayer(t *testing.T, data []byte) []byte {
	t.Helper()
	uid, gid := os.Getuid(), os.Getgid()
	hdr := &tar.Header{Typeflag: tar.TypeReg, Name: "big.bin", Mode: 0o644, Size: int64(len(data)), Uid: uid, Gid: gid, Format: tar.FormatPAX}
	for k := 1; k <= 8192; k++ {
		var probe bytes.Buffer
		h := *hdr
		h.PAXRecords = map[string]string{"comment": strings.Repeat("0", k)}
		if err := tar.NewWriter(&probe).WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if probe.Len()%4096 == 0 {
			hdr.PAXRecords = h.PAXRecords
			break
		}
	}
	var out bytes.Buffer
	tw := tar.NewWriter(&out)
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// Applying an uncompressed layer from the local content store clones its
// block-aligned file data from the blob onto the snapshot.
func TestApplyClonesFromTheContentStore(t *testing.T) {
	dir := t.TempDir()
	probeSrc, probeDst := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	if err := os.WriteFile(probeSrc, make([]byte, 4096), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("cp", "--reflink=always", probeSrc, probeDst).CombinedOutput(); err != nil {
		t.Skipf("%s does not reflink: %s", dir, out)
	}
	store, err := local.NewStore(filepath.Join(dir, "content"))
	if err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte("snapshot bytes. "), 64*1024/16)
	layer := alignedLayer(t, data)
	desc := ocispec.Descriptor{MediaType: ocispec.MediaTypeImageLayer, Digest: digest.FromBytes(layer), Size: int64(len(layer))}
	ctx := context.Background()
	if err := content.WriteBlob(ctx, store, "layer", bytes.NewReader(layer), desc); err != nil {
		t.Fatal(err)
	}
	upper, lower, work := filepath.Join(dir, "upper"), filepath.Join(dir, "lower"), filepath.Join(dir, "work")
	for _, d := range []string{upper, lower, work} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	applied, err := NewFileSystemApplier(store).Apply(ctx, desc, []mount.Mount{{Type: "overlay", Source: "overlay",
		Options: []string{"workdir=" + work, "upperdir=" + upper, "lowerdir=" + lower}}})
	if err != nil {
		t.Fatal(err)
	}
	if applied.Digest != desc.Digest {
		t.Fatalf("applied %s, want %s", applied.Digest, desc.Digest)
	}
	got, err := os.ReadFile(filepath.Join(upper, "big.bin"))
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("snapshot file differs from the layer: %v", err)
	}
	f, err := os.Open(filepath.Join(upper, "big.bin"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if !shared(t, f) {
		out, _ := exec.Command("filefrag", "-v", f.Name()).CombinedOutput()
		t.Fatalf("snapshot file shares no extent with the blob:\n%s", out)
	}
}

// shared reports whether FIEMAP flags any extent of f as shared.
func shared(t *testing.T, f *os.File) bool {
	t.Helper()
	if err := f.Sync(); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("filefrag", "-v", f.Name()).CombinedOutput()
	if err != nil {
		t.Fatalf("filefrag: %s %v", out, err)
	}
	return strings.Contains(string(out), "shared")
}
