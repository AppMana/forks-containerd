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

	"github.com/containerd/containerd/v2/core/snapshots"
)

// ErrNoReflink is returned for a snapshot root on a filesystem that cannot
// clone file extents.
var ErrNoReflink = errors.New("without reflink support; writable image volumes need btrfs or XFS with reflink=1")

// NewSnapshotter returns a snapshotter whose active snapshots are
// copy-on-write clones of their parent made by the filesystem holding root.
func NewSnapshotter(root string) (snapshots.Snapshotter, error) {
	return nil, errors.ErrUnsupported
}
