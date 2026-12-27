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

package vhdx

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Microsoft/go-winio"

	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/containerd/v2/core/snapshots/testsuite"
	"github.com/containerd/containerd/v2/pkg/testutil"
)

func newSnapshotter(ctx context.Context, root string) (snapshots.Snapshotter, func() error, error) {
	sn, err := NewSnapshotter(root)
	if err != nil {
		return nil, nil, err
	}
	return sn, sn.Close, nil
}

func requirePrivileges(t *testing.T) {
	t.Helper()
	testutil.RequiresRoot(t)
	if err := winio.EnableProcessPrivileges([]string{winio.SeBackupPrivilege, winio.SeRestorePrivilege, winio.SeSecurityPrivilege}); err != nil {
		t.Fatal(err)
	}
}

func TestVHDX(t *testing.T) {
	requirePrivileges(t)
	testsuite.SnapshotterSuite(t, "VHDX", newSnapshotter)
}

// Every snapshot is a layer directory: an active or view snapshot holds a
// scratch over its parent's layer VHDX, and the mount names the parents
// highest first.
func TestVHDXMounts(t *testing.T) {
	requirePrivileges(t)
	ctx := context.Background()
	root := t.TempDir()
	sn, err := NewSnapshotter(root)
	if err != nil {
		t.Fatal(err)
	}
	defer sn.Close()

	ms, err := sn.Prepare(ctx, "base-active", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 1 || ms[0].Type != MountType {
		t.Fatalf("mounts %+v", ms)
	}
	if _, err := os.Stat(filepath.Join(ms[0].Source, "sandbox.vhdx")); err != nil {
		t.Fatalf("the base snapshot has no scratch: %v", err)
	}
	if err := sn.Commit(ctx, "base", "base-active"); err != nil {
		t.Fatal(err)
	}
	base := ms[0].Source
	if _, err := os.Stat(filepath.Join(base, "layer.vhdx")); err != nil {
		t.Fatalf("the committed base has no layer VHDX: %v", err)
	}

	ms, err = sn.Prepare(ctx, "top-active", "base")
	if err != nil {
		t.Fatal(err)
	}
	if err := sn.Commit(ctx, "top", "top-active"); err != nil {
		t.Fatal(err)
	}
	top := ms[0].Source

	ms, err = sn.View(ctx, "view", "top")
	if err != nil {
		t.Fatal(err)
	}
	if !ms[0].ReadOnly() {
		t.Errorf("view mount options %v", ms[0].Options)
	}
	parents, err := ms[0].GetParentPaths()
	if err != nil {
		t.Fatal(err)
	}
	want, _ := json.Marshal([]string{top, base})
	got, _ := json.Marshal(parents)
	if string(got) != string(want) {
		t.Errorf("parents %s, want %s", got, want)
	}
	if err := sn.Remove(ctx, "view"); err != nil {
		t.Fatal(err)
	}
	if err := sn.Remove(ctx, "top"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(top); !os.IsNotExist(err) {
		t.Errorf("removed snapshot %s is still there: %v", top, err)
	}

}
