//go:build windows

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

package mount_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Microsoft/go-winio"
	ocivhdx "github.com/Microsoft/hcsshim/pkg/ociwclayer/vhdx"

	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/pkg/testutil"
)

// A vhdx mount binds the volume of the snapshot's scratch to the target,
// read-write or read-only, and Mounted tells a bound target from one a host
// restart left unbound.
func TestVHDXMount(t *testing.T) {
	testutil.RequiresRoot(t)
	if err := winio.EnableProcessPrivileges([]string{winio.SeBackupPrivilege, winio.SeRestorePrivilege}); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	layer := filepath.Join(root, "1")
	if err := ocivhdx.CreateScratch(context.Background(), layer, nil, 0); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "target")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	mounted := func() bool {
		t.Helper()
		ok, err := mount.Mounted(target)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if mounted() {
		t.Fatal("an empty directory counts as mounted")
	}

	m := mount.Mount{Type: mount.VHDXMountType, Source: layer, Options: []string{"rw"}}
	if err := m.Mount(target); err != nil {
		t.Fatal(err)
	}
	if !mounted() {
		t.Error("a mounted target does not count as mounted")
	}
	if err := os.WriteFile(filepath.Join(target, "f.txt"), []byte("f"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := mount.UnmountAll(target, 0); err != nil {
		t.Fatal(err)
	}
	if mounted() {
		t.Error("an unmounted target counts as mounted")
	}
	if _, err := os.Stat(filepath.Join(target, "f.txt")); !os.IsNotExist(err) {
		t.Errorf("the file written through the mount is in the target directory: %v", err)
	}

	m.Options = []string{"ro"}
	if err := m.Mount(target); err != nil {
		t.Fatal(err)
	}
	defer mount.UnmountAll(target, 0) //nolint:errcheck
	if b, err := os.ReadFile(filepath.Join(target, "f.txt")); err != nil || string(b) != "f" {
		t.Errorf("read the file back through a read-only mount: %q, %v", b, err)
	}
	if err := os.WriteFile(filepath.Join(target, "g.txt"), []byte("g"), 0o644); err == nil {
		t.Error("wrote through a read-only mount")
	}
}
