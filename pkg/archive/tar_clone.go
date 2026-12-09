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
	"context"
	"fmt"
	"io"
	"os"
	"sync/atomic"
)

// cloneBlockSize is the alignment clones need: btrfs and XFS share whole
// 4096-byte blocks.
const cloneBlockSize = 4096

// cloneSource is the tar file and the offset of the current entry's data in it.
type cloneSource struct {
	file   *os.File
	offset int64
	stats  *CloneStats
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// copyOrClone writes size bytes of src to dst. When the data starts on a
// block boundary of the clone source, it clones the whole blocks and copies
// only the tail; src is still read to the end of the cloned blocks, so the
// caller's digest covers every byte. It copies when the clone is refused.
func copyOrClone(ctx context.Context, dst *os.File, src io.Reader, size int64, clone *cloneSource) (int64, error) {
	if clone == nil || clone.file == nil || clone.offset%cloneBlockSize != 0 || size < cloneBlockSize {
		return copyBuffered(ctx, dst, src)
	}
	n := size - size%cloneBlockSize
	if err := cloneRange(dst, clone.file, clone.offset, n); err != nil {
		if clone.stats != nil {
			atomic.AddInt64(&clone.stats.Fallbacks, 1)
		}
		return copyBuffered(ctx, dst, src)
	}
	if _, err := io.CopyN(io.Discard, src, n); err != nil {
		return 0, fmt.Errorf("reading cloned data: %w", err)
	}
	if _, err := dst.Seek(n, io.SeekStart); err != nil {
		return 0, err
	}
	m, err := copyBuffered(ctx, dst, src)
	if err == nil && clone.stats != nil {
		atomic.AddInt64(&clone.stats.Files, 1)
		atomic.AddInt64(&clone.stats.Bytes, n)
	}
	return n + m, err
}
