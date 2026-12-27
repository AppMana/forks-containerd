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

package windows_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Microsoft/go-winio"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	bolt "go.etcd.io/bbolt"

	"github.com/containerd/containerd/v2/core/metadata"
	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/containerd/v2/pkg/testutil"
	"github.com/containerd/containerd/v2/plugins/content/local"
	"github.com/containerd/containerd/v2/plugins/diff/windows"
	"github.com/containerd/containerd/v2/plugins/snapshots/vhdx"
)

// The vhdx differ writes what changed in a vhdx snapshot as a layer, and
// applies layers to make a chain that holds the same files.
func TestVHDXDiff(t *testing.T) {
	testutil.RequiresRoot(t)
	if err := winio.EnableProcessPrivileges([]string{winio.SeBackupPrivilege, winio.SeRestorePrivilege, winio.SeSecurityPrivilege}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	root := t.TempDir()
	sn, err := vhdx.NewSnapshotter(filepath.Join(root, "snapshots"))
	if err != nil {
		t.Fatal(err)
	}
	defer sn.Close()
	cs, err := local.NewStore(filepath.Join(root, "content"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := bolt.Open(filepath.Join(root, "metadata.db"), 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx = namespaces.WithNamespace(ctx, "vhdx-diff")
	d, err := windows.NewVHDXDiff(metadata.NewDB(db, cs, nil).ContentStore())
	if err != nil {
		t.Fatal(err)
	}

	// change mounts the snapshot and changes its files.
	change := func(mounts []mount.Mount, write map[string]string, remove ...string) {
		t.Helper()
		if err := mount.WithTempMount(ctx, mounts, func(root string) error {
			for name, data := range write {
				p := filepath.Join(root, name)
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					return err
				}
				if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
					return err
				}
			}
			for _, name := range remove {
				if err := os.RemoveAll(filepath.Join(root, name)); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	prepare := func(key, parent string) []mount.Mount {
		t.Helper()
		m, err := sn.Prepare(ctx, key, parent)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	commit := func(name, key string) {
		t.Helper()
		if err := sn.Commit(ctx, name, key); err != nil {
			t.Fatal(err)
		}
	}

	upper := prepare("base-active", "")
	change(upper, map[string]string{"a.txt": "a", `dir\c.txt`: "c", "keep.txt": "keep"})
	base, err := d.Compare(ctx, nil, upper)
	if err != nil {
		t.Fatalf("compare the base layer: %v", err)
	}
	commit("base", "base-active")

	upper = prepare("top-active", "base")
	lower, err := sn.View(ctx, "base-view", "base")
	if err != nil {
		t.Fatal(err)
	}
	change(upper, map[string]string{"a.txt": "a2", `new\b.txt`: "b"}, "dir")
	top, err := d.Compare(ctx, lower, upper)
	if err != nil {
		t.Fatalf("compare the top layer: %v", err)
	}

	var parent string
	for i, desc := range []ocispec.Descriptor{base, top} {
		key, name := "apply-active-"+string(rune('0'+i)), "apply-"+string(rune('0'+i))
		if _, err := d.Apply(ctx, desc, prepare(key, parent)); err != nil {
			t.Fatalf("apply layer %d: %v", i, err)
		}
		commit(name, key)
		parent = name
	}
	view, err := sn.View(ctx, "applied", parent)
	if err != nil {
		t.Fatal(err)
	}
	if err := mount.WithReadonlyTempMount(ctx, view, func(root string) error {
		for name, want := range map[string]string{"a.txt": "a2", "keep.txt": "keep", `new\b.txt`: "b"} {
			if got, err := os.ReadFile(filepath.Join(root, name)); err != nil || string(got) != want {
				t.Errorf("%s = %q, %v; want %q", name, got, err, want)
			}
		}
		if _, err := os.Stat(filepath.Join(root, "dir")); !os.IsNotExist(err) {
			t.Errorf("dir survived its whiteout: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
