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

package server

import (
	"context"
	"strings"
	"testing"

	criconfig "github.com/containerd/containerd/v2/internal/cri/config"
	imagestore "github.com/containerd/containerd/v2/internal/cri/store/image"
	"github.com/containerd/errdefs"
	"github.com/containerd/platforms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	runtime "k8s.io/cri-api/pkg/apis/runtime/v1"
)

const testImageVolumeNameAnnotation = "io.kubernetes.cri.image-volume-name"

type imageVolumeTestImageService struct {
	fakeImageService
	snapshotter string
	volumeStore string
	images      map[string]imagestore.Image
}

func (s *imageVolumeTestImageService) RuntimeSnapshotter(context.Context, criconfig.Runtime) string {
	return s.snapshotter
}

func (s *imageVolumeTestImageService) Config() criconfig.ImageConfig {
	return criconfig.ImageConfig{ImageVolumeSnapshotter: s.volumeStore}
}

func (s *imageVolumeTestImageService) LocalResolve(refOrID string) (imagestore.Image, error) {
	img, ok := s.images[refOrID]
	if !ok {
		return imagestore.Image{}, errdefs.ErrNotFound
	}
	return img, nil
}

func imageVolumeMount(containerPath string, readonly bool, volumeName string) *runtime.Mount {
	spec := &runtime.ImageSpec{Image: "example.test/image-volume:1"}
	if volumeName != "" {
		spec.Annotations = map[string]string{testImageVolumeNameAnnotation: volumeName}
	}
	return &runtime.Mount{
		ContainerPath: containerPath,
		Readonly:      readonly,
		Image:         spec,
	}
}

func TestMutateImageMountValidation(t *testing.T) {
	for _, tc := range []struct {
		name  string
		mount *runtime.Mount
		// resolved means the mount passed validation and mutateImageMount
		// went on to resolve the image, which the empty image service
		// reports as not found.
		resolved bool
		err      string
	}{
		{
			name:     "read-only image mount",
			mount:    imageVolumeMount("/ro", true, ""),
			resolved: true,
		},
		{
			name:     "read-only image mount ignores the volume name",
			mount:    imageVolumeMount("/ro", true, "data"),
			resolved: true,
		},
		{
			name:     "writable image mount with a volume name",
			mount:    imageVolumeMount("/rw", false, "data"),
			resolved: true,
		},
		{
			name:  "writable image mount without a volume name",
			mount: imageVolumeMount("/rw", false, ""),
			err:   "writable image mount requires the " + testImageVolumeNameAnnotation + " image annotation",
		},
		{
			name:  "writable image mount with a volume name that is not a DNS label",
			mount: imageVolumeMount("/rw", false, "../escape"),
			err:   `image volume name "../escape" is not a valid DNS-1123 label`,
		},
		{
			name:  "writable image mount with an uppercase volume name",
			mount: imageVolumeMount("/rw", false, "Data"),
			err:   `image volume name "Data" is not a valid DNS-1123 label`,
		},
		{
			name:     "writable image mount with a 63 character volume name",
			mount:    imageVolumeMount("/rw", false, strings.Repeat("a", 63)),
			resolved: true,
		},
		{
			name:  "writable image mount with a 64 character volume name",
			mount: imageVolumeMount("/rw", false, strings.Repeat("a", 64)),
			err:   "is not a valid DNS-1123 label",
		},
		{
			name: "image mount with a host path",
			mount: &runtime.Mount{
				ContainerPath: "/rw",
				HostPath:      "/var/lib/data",
				Image:         &runtime.ImageSpec{Image: "example.test/image-volume:1"},
			},
			err: "hostpath must be empty while mount image",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newTestCRIService()
			c.ImageService = &imageVolumeTestImageService{}
			err := c.mutateImageMount(context.Background(), tc.mount, "overlayfs", "sandbox", platforms.DefaultSpec())
			require.Error(t, err)
			if tc.resolved {
				assert.True(t, errdefs.IsNotFound(err), "expected image resolution to be reached, got %v", err)
				return
			}
			assert.ErrorContains(t, err, tc.err)
		})
	}
}
