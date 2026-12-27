//go:build windows

package vhdx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"

	"github.com/Microsoft/hcsshim/internal/hcserror"
	"github.com/Microsoft/hcsshim/internal/safefile"
	"github.com/Microsoft/hcsshim/internal/wclayer"
	"github.com/Microsoft/hcsshim/internal/winapi"
)

// LayerWriter writes an image layer into the scratch VHDX of layerPath,
// whose volume holds the layers below already: the layer's files go into
// the volume, its whiteouts delete from the volume, and its registry hive
// deltas and Utility VM files go into layerPath. Close finishes the layer
// directory and makes the scratch the layer's VHDX.
type LayerWriter struct {
	ctx              context.Context
	layerPath        string
	parentLayerPaths []string
	disk             *attached
	volume           *os.File
	layer            *os.File

	f            *os.File
	bw           *winio.BackupFileWriter
	err          error
	hasUtilityVM bool
	volumeDirs   []dirInfo
	layerDirs    []dirInfo
}

type dirInfo struct {
	path     string
	fileInfo winio.FileBasicInfo
}

// NewLayerWriter attaches the scratch VHDX of layerPath over
// parentLayerPaths, highest first, for writing, and makes it first if
// layerPath has none.
func NewLayerWriter(ctx context.Context, layerPath string, parentLayerPaths []string) (_ *LayerWriter, err error) {
	ok, err := exists(ScratchVHDX(layerPath))
	if err != nil {
		return nil, err
	}
	if !ok {
		if err := CreateScratch(ctx, layerPath, parentLayerPaths, 0); err != nil {
			return nil, err
		}
	}
	w := &LayerWriter{ctx: ctx, layerPath: layerPath, parentLayerPaths: parentLayerPaths}
	defer func() {
		if err != nil {
			w.release() //nolint:errcheck
		}
	}()
	if w.disk, err = attach(ctx, ScratchVHDX(layerPath)); err != nil {
		return nil, err
	}
	if w.volume, err = safefile.OpenRoot(w.disk.volume); err != nil {
		return nil, err
	}
	if w.layer, err = safefile.OpenRoot(layerPath); err != nil {
		return nil, err
	}
	return w, nil
}

// route returns the root an entry of the layer goes under and its path
// there. The Files directory itself is the volume root, whose path is "".
func (w *LayerWriter) route(name string) (*os.File, string, bool, error) {
	clean := filepath.Clean(name)
	if strings.EqualFold(clean, filesDir) {
		return w.volume, "", true, nil
	}
	if rel, ok := cutPrefixFold(clean, filesDir+`\`); ok {
		return w.volume, rel, true, nil
	}
	for _, dir := range []string{wclayer.HivesPath, wclayer.UtilityVMPath} {
		if strings.EqualFold(clean, dir) || hasPrefixFold(clean, dir+`\`) {
			return w.layer, clean, false, nil
		}
	}
	return nil, "", false, fmt.Errorf("unexpected entry %s in a Windows layer", name)
}

func cutPrefixFold(s, prefix string) (string, bool) {
	if hasPrefixFold(s, prefix) {
		return s[len(prefix):], true
	}
	return s, false
}

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

func (w *LayerWriter) closeCurrentFile() error {
	if w.f == nil {
		w.bw = nil
		return nil
	}
	err := w.bw.Close()
	if cErr := w.f.Close(); err == nil {
		err = cErr
	}
	w.f, w.bw = nil, nil
	return err
}

// Add adds a file or directory. An entry already in the volume from a lower
// layer is replaced, but a directory that stays a directory keeps its
// entries and takes the layer's metadata.
func (w *LayerWriter) Add(name string, fileInfo *winio.FileBasicInfo) (err error) {
	defer func() {
		if err != nil {
			w.err = err
		}
	}()
	if err := w.closeCurrentFile(); err != nil {
		return err
	}
	root, rel, inVolume, err := w.route(name)
	if err != nil {
		return err
	}
	if rel == "" {
		// The volume root is the image's root directory, already there.
		return nil
	}
	if strings.EqualFold(filepath.Clean(name), wclayer.UtilityVMFilesPath) {
		w.hasUtilityVM = true
	}
	isDir := fileInfo.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY != 0
	mode := uint32(syscall.GENERIC_READ | syscall.GENERIC_WRITE | winio.WRITE_DAC | winio.WRITE_OWNER | winio.ACCESS_SYSTEM_SECURITY)
	disposition := uint32(winapi.FILE_CREATE)
	flags := uint32(0)
	if isDir {
		flags |= winapi.FILE_DIRECTORY_FILE
		d := dirInfo{rel, *fileInfo}
		if inVolume {
			w.volumeDirs = append(w.volumeDirs, d)
		} else {
			w.layerDirs = append(w.layerDirs, d)
		}
	}
	var f *os.File
	if len(w.parentLayerPaths) == 0 {
		// Fast path for a fresh base layer: avoid an extra LstatRelative syscall
		// per entry and only fall back if the path already exists.
		f, err = safefile.OpenRelative(rel, root, mode, syscall.FILE_SHARE_READ, disposition, flags)
		if err != nil && errors.Is(err, os.ErrExist) {
			f = nil
		} else if err != nil {
			return hcserror.New(err, "Failed to safefile.OpenRelative", name)
		}
	}
	if f == nil {
		if fi, err := safefile.LstatRelative(rel, root); err == nil {
			if isDir && fi.IsDir() && fi.Mode()&os.ModeSymlink == 0 {
				disposition = winapi.FILE_OPEN
				flags |= syscall.FILE_FLAG_OPEN_REPARSE_POINT
			} else if err := safefile.RemoveAllRelative(rel, root); err != nil {
				return fmt.Errorf("replace %s: %w", name, err)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		f, err = safefile.OpenRelative(rel, root, mode, syscall.FILE_SHARE_READ, disposition, flags)
		if err != nil {
			return hcserror.New(err, "Failed to safefile.OpenRelative", name)
		}
	}
	if err := winio.SetFileBasicInfo(f, fileInfo); err != nil {
		f.Close()
		return hcserror.New(err, "Failed to SetFileBasicInfo", name)
	}
	w.f = f
	w.bw = winio.NewBackupFileWriter(f, true)
	return nil
}

// Preallocate hints the expected byte size of the currently open regular file
// to NTFS via FileAllocationInfo so large image files allocate contiguous
// extents once instead of extending $MFT/$Bitmap repeatedly during BackupWrite.
func (w *LayerWriter) Preallocate(size int64) {
	if w.f == nil || size < (1<<20) {
		return
	}
	const fileAllocationInfo = 5
	allocSize := size
	_ = windows.SetFileInformationByHandle(
		windows.Handle(w.f.Fd()),
		fileAllocationInfo,
		(*byte)(unsafe.Pointer(&allocSize)),
		uint32(unsafe.Sizeof(allocSize)),
	)
}

// AddLink adds a hard link to target, which this layer or a lower one added.
func (w *LayerWriter) AddLink(name, target string) (err error) {
	defer func() {
		if err != nil {
			w.err = err
		}
	}()
	if err := w.closeCurrentFile(); err != nil {
		return err
	}
	root, rel, _, err := w.route(name)
	if err != nil {
		return err
	}
	troot, trel, _, err := w.route(target)
	if err != nil {
		return err
	}
	if rel == "" || trel == "" {
		return fmt.Errorf("link %s to %s links the image root", name, target)
	}
	if _, err := safefile.LstatRelative(rel, root); err == nil {
		if err := safefile.RemoveAllRelative(rel, root); err != nil {
			return fmt.Errorf("replace %s: %w", name, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if root == troot {
		return safefile.LinkRelative(trel, root, rel, root)
	}
	// The image's files are in the VHDX and the Utility VM's in the layer
	// directory, so a link between them, as the base images have from
	// UtilityVM\Files to Files, becomes a copy of the target.
	return copyForLink(troot, trel, root, rel)
}

// copyForLink copies the file trel of troot to rel of root with its backup
// stream: its data, streams and security descriptor, and its basic info.
func copyForLink(troot *os.File, trel string, root *os.File, rel string) error {
	src, err := safefile.OpenRelative(trel, troot, syscall.GENERIC_READ|winio.ACCESS_SYSTEM_SECURITY, syscall.FILE_SHARE_READ, winapi.FILE_OPEN, 0)
	if err != nil {
		return hcserror.New(err, "Failed to open link target", trel)
	}
	defer src.Close()
	info, err := winio.GetFileBasicInfo(src)
	if err != nil {
		return err
	}
	dst, err := safefile.OpenRelative(rel, root, syscall.GENERIC_READ|syscall.GENERIC_WRITE|winio.WRITE_DAC|winio.WRITE_OWNER|winio.ACCESS_SYSTEM_SECURITY,
		syscall.FILE_SHARE_READ, winapi.FILE_CREATE, 0)
	if err != nil {
		return hcserror.New(err, "Failed to create link copy", rel)
	}
	br := winio.NewBackupFileReader(src, true)
	bw := winio.NewBackupFileWriter(dst, true)
	_, err = io.CopyBuffer(bw, br, make([]byte, 1<<20))
	if cErr := br.Close(); err == nil {
		err = cErr
	}
	if cErr := bw.Close(); err == nil {
		err = cErr
	}
	if err == nil {
		err = winio.SetFileBasicInfo(dst, info)
	}
	if cErr := dst.Close(); err == nil {
		err = cErr
	}
	if err != nil {
		return fmt.Errorf("copy %s for a link to %s: %w", rel, trel, err)
	}
	return nil
}

// Remove deletes a file or directory tree that a lower layer added.
func (w *LayerWriter) Remove(name string) (err error) {
	defer func() {
		if err != nil {
			w.err = err
		}
	}()
	if err := w.closeCurrentFile(); err != nil {
		return err
	}
	root, rel, inVolume, err := w.route(name)
	if err != nil {
		return err
	}
	if !inVolume || rel == "" {
		return fmt.Errorf("whiteout %s outside the layer's files", name)
	}
	if err := safefile.RemoveAllRelative(rel, root); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("whiteout %s: %w", name, err)
	}
	return nil
}

// Write writes the backup stream of the entry Add added last. The stream of
// the Files directory itself, the volume root, is discarded.
func (w *LayerWriter) Write(b []byte) (int, error) {
	if w.bw == nil {
		return len(b), nil
	}
	n, err := w.bw.Write(b)
	if err != nil {
		w.err = err
	}
	return n, err
}

// reapplyDirectoryTimes sets the times of the directories added, children
// first, since adding entries into a directory changes its times.
func reapplyDirectoryTimes(root *os.File, dis []dirInfo) error {
	for i := len(dis) - 1; i >= 0; i-- {
		di := &dis[i]
		f, err := safefile.OpenRelative(di.path, root, syscall.GENERIC_READ|syscall.GENERIC_WRITE, syscall.FILE_SHARE_READ, winapi.FILE_OPEN, winapi.FILE_DIRECTORY_FILE|syscall.FILE_FLAG_OPEN_REPARSE_POINT)
		if err != nil {
			return err
		}
		err = winio.SetFileBasicInfo(f, &di.fileInfo)
		f.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// release closes the roots and detaches the scratch.
func (w *LayerWriter) release() error {
	var errs []error
	for _, f := range []*os.File{w.volume, w.layer} {
		if f != nil {
			if err := f.Close(); err != nil {
				errs = append(errs, err)
			}
		}
	}
	w.volume, w.layer = nil, nil
	if w.disk != nil {
		if err := w.disk.detach(); err != nil {
			errs = append(errs, err)
		}
		w.disk = nil
	}
	return errors.Join(errs...)
}

// Close finishes the layer: the directory times, the hives merged up to the
// layer, the Utility VM of a base layer, and the scratch VHDX made the
// layer's read-only VHDX.
func (w *LayerWriter) Close() (err error) {
	defer func() {
		if rErr := w.release(); err == nil {
			err = rErr
		}
	}()
	if err := w.closeCurrentFile(); err != nil {
		return err
	}
	if w.err != nil {
		return w.err
	}
	if err := reapplyDirectoryTimes(w.volume, w.volumeDirs); err != nil {
		return err
	}
	if err := reapplyDirectoryTimes(w.layer, w.layerDirs); err != nil {
		return err
	}
	if err := finishLayerDir(w.layerPath, w.parentLayerPaths, w.disk.volume); err != nil {
		return err
	}
	if w.hasUtilityVM && len(w.parentLayerPaths) == 0 {
		if err := safefile.EnsureNotReparsePointRelative(wclayer.UtilityVMPath, w.layer); err != nil {
			return err
		}
		if err := wclayer.ProcessUtilityVMImage(w.ctx, filepath.Join(w.layerPath, wclayer.UtilityVMPath)); err != nil {
			return err
		}
	}
	if err := w.release(); err != nil {
		return err
	}
	return commitVHDX(w.layerPath)
}

// commitVHDX makes the scratch VHDX of layerPath its read-only layer VHDX.
func commitVHDX(layerPath string) error {
	if err := os.Rename(ScratchVHDX(layerPath), LayerVHDX(layerPath)); err != nil {
		return err
	}
	return os.Chmod(LayerVHDX(layerPath), 0o444)
}

// CommitScratch makes the scratch of scratchPath, over parentLayerPaths, a
// layer: the hives merged with the registry changes a container made in it,
// which HCS keeps in the volume's WcSandboxState and which leave the volume,
// and the scratch VHDX made the layer's read-only VHDX.
func CommitScratch(ctx context.Context, scratchPath string, parentLayerPaths []string) (err error) {
	disk, err := attach(ctx, ScratchVHDX(scratchPath))
	if err != nil {
		return err
	}
	defer func() {
		if disk != nil {
			if dErr := disk.detach(); err == nil {
				err = dErr
			}
		}
	}()
	if err := finishLayerDir(scratchPath, parentLayerPaths, disk.volume); err != nil {
		return err
	}
	root, err := safefile.OpenRoot(disk.volume)
	if err != nil {
		return err
	}
	err = safefile.RemoveAllRelative(sandboxStatePath, root)
	if cErr := root.Close(); err == nil {
		err = cErr
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove %s from %s: %w", sandboxStatePath, scratchPath, err)
	}
	dErr := disk.detach()
	disk = nil
	if dErr != nil {
		return dErr
	}
	return commitVHDX(scratchPath)
}
