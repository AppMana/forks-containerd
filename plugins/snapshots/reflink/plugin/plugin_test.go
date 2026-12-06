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

package plugin

import (
	"errors"
	"fmt"
	"testing"

	"github.com/containerd/containerd/v2/plugins/snapshots/reflink"
	"github.com/containerd/plugin"
)

func TestARootWithoutReflinkSkipsThePlugin(t *testing.T) {
	err := initError(fmt.Errorf("snapshot root /r is on ext4 %w", reflink.ErrNoReflink))
	if !plugin.IsSkipPlugin(err) || !errors.Is(err, reflink.ErrNoReflink) {
		t.Fatalf("%v: want a skip that keeps ErrNoReflink", err)
	}
	other := errors.New("permission denied")
	if err := initError(other); plugin.IsSkipPlugin(err) || err != other {
		t.Fatalf("%v: other errors fail the plugin unchanged", err)
	}
}
