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

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/containerd/containerd/v2/plugins"
	"github.com/containerd/containerd/v2/plugins/snapshots/reflink"
	"github.com/containerd/platforms"
	"github.com/containerd/plugin"
	"github.com/containerd/plugin/registry"
)

// Config represents configuration for the reflink plugin.
type Config struct {
	// Root directory for the plugin
	RootPath string `toml:"root_path"`
}

func init() {
	registry.Register(&plugin.Registration{
		ID:     "reflink",
		Type:   plugins.SnapshotPlugin,
		Config: &Config{},
		InitFn: func(ic *plugin.InitContext) (any, error) {
			ic.Meta.Platforms = []ocispec.Platform{platforms.DefaultSpec()}

			config, ok := ic.Config.(*Config)
			if !ok {
				return nil, errors.New("invalid reflink configuration")
			}

			root := ic.Properties[plugins.PropertyRootDir]
			if len(config.RootPath) != 0 {
				root = config.RootPath
			}

			ic.Meta.Exports[plugins.SnapshotterRootDir] = root
			sn, err := reflink.NewSnapshotter(root)
			if err != nil {
				return nil, initError(err)
			}
			return sn, nil
		},
	})
}

// initError skips the plugin, as btrfs does off btrfs, when its root cannot
// clone: most hosts never use writable image volumes, so that is not a
// failure. The message stays in the plugin's init error for CRI to quote.
func initError(err error) error {
	if errors.Is(err, reflink.ErrNoReflink) {
		return fmt.Errorf("%w: %w", err, plugin.ErrSkipPlugin)
	}
	return err
}
