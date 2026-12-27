//go:build windows

// Package vhdx stores Windows container image layers as a chain of
// differencing VHDXs: each layer's VHDX is a child of its parent layer's, so
// a layer's volume holds the whole image up to that layer, and a container
// scratch is a child of the top layer's VHDX. A layer directory holds the
// layer's VHDX, its registry hives merged up to it, the layout file and an
// empty Files directory; HCS takes the top layer directory as the one layer
// it puts WCIFS over a scratch with.
package vhdx

import (
	"archive/tar"
	"bufio"
	"context"
	"errors"
	"io"
	"path"
	"path/filepath"
	"strings"

	"github.com/Microsoft/go-winio"
	"github.com/Microsoft/go-winio/backuptar"
	"github.com/Microsoft/go-winio/pkg/etw"

	"github.com/Microsoft/hcsshim/internal/wclayer"
	"github.com/Microsoft/hcsshim/internal/wclayer/vhdx"
)

const (
	// LayerVHDXName is the read-only VHDX of a committed layer.
	LayerVHDXName = vhdx.LayerVHDXName
	// ScratchVHDXName is the VHDX of a writable layer.
	ScratchVHDXName = vhdx.ScratchVHDXName
	// DefaultSizeInBytes is the size of the disks of a chain, unless a
	// scratch asks for more.
	DefaultSizeInBytes = vhdx.DefaultSizeInBytes

	whiteoutPrefix = wclayer.WhiteoutPrefix
)

// ImportLayerFromTar extracts the OCI layer tar stream r as the layer at
// layerPath over parentLayerPaths, highest first, into the scratch layerPath
// holds, or a new one, and commits it: afterwards
// layerPath holds the layer's read-only VHDX and no scratch. The caller must
// hold the backup, restore and security privileges. It returns the total
// size of the layer's files, in bytes.
func ImportLayerFromTar(ctx context.Context, r io.Reader, layerPath string, parentLayerPaths []string) (n int64, err error) {
	stop := vhdx.TraceSpan("ImportLayerFromTar", etw.StringField("path", layerPath), etw.IntField("parents", len(parentLayerPaths)))
	defer func() { stop(err, etw.Int64Field("bytes", n)) }()
	w, err := vhdx.NewLayerWriter(ctx, layerPath, parentLayerPaths)
	if err != nil {
		return 0, err
	}
	n, err = writeLayerFromTar(ctx, r, w)
	if cErr := w.Close(); err == nil {
		err = cErr
	}
	if err != nil {
		return 0, err
	}
	return n, nil
}

const (
	// tarIOBufferSize is the buffer size used for reading OCI layer tars and
	// batching BackupWrite calls into the VHDX volume. Using 4 MiB instead of
	// bufio's 4 KiB default slashes NtReadFile/BackupWrite syscalls by ~128x.
	tarIOBufferSize = 4 << 20
)

func writeLayerFromTar(ctx context.Context, r io.Reader, w *vhdx.LayerWriter) (int64, error) {
	t := tar.NewReader(bufio.NewReaderSize(r, tarIOBufferSize))
	buf := bufio.NewWriterSize(w, tarIOBufferSize)
	hdr, err := t.Next()
	var total int64
	for err == nil {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		base := path.Base(hdr.Name)
		switch {
		case strings.HasPrefix(base, whiteoutPrefix):
			name := path.Join(path.Dir(hdr.Name), base[len(whiteoutPrefix):])
			if err = w.Remove(filepath.FromSlash(name)); err != nil {
				return 0, err
			}
			hdr, err = t.Next()
		case hdr.Typeflag == tar.TypeLink:
			if err = w.AddLink(filepath.FromSlash(hdr.Name), filepath.FromSlash(hdr.Linkname)); err != nil {
				return 0, err
			}
			hdr, err = t.Next()
		default:
			var (
				name     string
				size     int64
				fileInfo *winio.FileBasicInfo
			)
			if name, size, fileInfo, err = backuptar.FileInfoFromHeader(hdr); err != nil {
				return 0, err
			}
			if err = w.Add(filepath.FromSlash(name), fileInfo); err != nil {
				return 0, err
			}
			w.Preallocate(size)
			buf.Reset(w)
			hdr, err = backuptar.WriteBackupStreamFromTarFile(buf, t, hdr)
			if fErr := buf.Flush(); fErr != nil {
				return 0, fErr
			}
			total += size
		}
	}
	if !errors.Is(err, io.EOF) {
		return 0, err
	}
	return total, nil
}

// ScratchOptions configures how CreateScratchWithOptions creates a writable VHDX.
type ScratchOptions = vhdx.ScratchOptions

// CreateScratch makes the writable VHDX of scratchPath: with no parents a
// new formatted disk, otherwise a child of the top parent layer's VHDX. A
// size larger than the chain's grows the scratch and its volume.
func CreateScratch(ctx context.Context, scratchPath string, parentLayerPaths []string, sizeInBytes uint64) error {
	return vhdx.CreateScratch(ctx, scratchPath, parentLayerPaths, sizeInBytes)
}

// CreateScratchWithOptions makes the writable VHDX of scratchPath using opts.
// When opts.MaxChainDepth > 0 and the parent chain already has at least
// opts.MaxChainDepth differencing hops, the scratch is flattened into a
// standalone dynamic VHDX from the top parent.
func CreateScratchWithOptions(ctx context.Context, scratchPath string, parentLayerPaths []string, opts ScratchOptions) error {
	return vhdx.CreateScratchWithOptions(ctx, scratchPath, parentLayerPaths, opts)
}

// ChainDepth returns the number of differencing VHDX hops starting at
// parentLayerPaths[0] (highest first), capped at limit when limit > 0.
func ChainDepth(parentLayerPaths []string, limit int) (int, error) {
	return vhdx.ChainDepth(parentLayerPaths, limit)
}

// CommitScratch makes the scratch of scratchPath, over parentLayerPaths,
// highest first, a layer: its hives take the registry changes a container
// made in it and its VHDX becomes the layer's read-only VHDX.
func CommitScratch(ctx context.Context, scratchPath string, parentLayerPaths []string) error {
	return vhdx.CommitScratch(ctx, scratchPath, parentLayerPaths)
}

// WriteLayerDiff writes the OCI layer tar stream of the changes between
// lowerRoot, the volume of a layer's parent, and upperRoot, the volume of a
// scratch or layer over that parent at upperLayerPath. An empty lowerRoot
// writes all of upperRoot. The caller must hold the backup privilege.
func WriteLayerDiff(ctx context.Context, w io.Writer, upperRoot, lowerRoot, upperLayerPath string) (err error) {
	r, err := vhdx.NewDiffReader(upperRoot, lowerRoot, upperLayerPath)
	if err != nil {
		return err
	}
	defer func() {
		if cErr := r.Close(); err == nil {
			err = cErr
		}
	}()
	t := tar.NewWriter(w)
	if err := wclayer.WriteTarEntries(ctx, r, t); err != nil {
		return err
	}
	return t.Close()
}
