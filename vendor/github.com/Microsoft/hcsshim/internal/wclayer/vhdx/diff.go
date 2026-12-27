//go:build windows

package vhdx

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"

	"github.com/Microsoft/hcsshim/internal/wclayer"
)

// volumeState names the entries at the root of a volume that belong to the
// volume or to HCS, not to the image.
var volumeState = map[string]bool{
	"system volume information":       true,
	"$recycle.bin":                    true,
	strings.ToLower(sandboxStatePath): true,
}

type diffEntry struct {
	// name is the entry's path in the layer: under Files or Hives.
	name string
	// path is the file to read, or empty for a whiteout.
	path string
	// security includes the file's security descriptor in its stream.
	security bool
}

// DiffReader reads the changes between two volumes as the files of a layer.
type DiffReader struct {
	entries []diffEntry
	next    int
	file    *os.File
	backup  *winio.BackupFileReader
}

var _ wclayer.LayerReader = (*DiffReader)(nil)

// NewDiffReader returns a reader of the changes from lowerRoot, the volume
// of a layer's parent, to upperRoot, the volume of a scratch or layer over
// that parent at upperLayerPath. With an empty lowerRoot it reads all of
// upperRoot. A file differs when it is new, or when its file ID, size,
// attributes, last write or change time differ: two VHDXs over one parent
// share the parent's file IDs and times for the files neither changed.
//
// The registry changes of the upper layer are its delta hives: those a
// container made in upperRoot under WcSandboxState, or else those under
// upperLayerPath's Hives. The caller must hold the backup privilege.
func NewDiffReader(upperRoot, lowerRoot, upperLayerPath string) (*DiffReader, error) {
	r := &DiffReader{entries: []diffEntry{{name: filesDir, path: upperRoot, security: true}}}
	if err := r.walk(upperRoot, lowerRoot, "", lowerRoot != ""); err != nil {
		return nil, err
	}
	if err := r.addHives(upperRoot, upperLayerPath); err != nil {
		return nil, err
	}
	return r, nil
}

type fileState struct {
	basic    *winio.FileBasicInfo
	standard *winio.FileStandardInfo
	id       *winio.FileIDInfo
}

func statForBackup(path string) (*fileState, error) {
	f, err := winio.OpenForBackup(path, windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.OPEN_EXISTING)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var s fileState
	if s.basic, err = winio.GetFileBasicInfo(f); err != nil {
		return nil, fmt.Errorf("basic info of %s: %w", path, err)
	}
	if s.standard, err = winio.GetFileStandardInfo(f); err != nil {
		return nil, fmt.Errorf("standard info of %s: %w", path, err)
	}
	if s.id, err = winio.GetFileID(f); err != nil {
		return nil, fmt.Errorf("file ID of %s: %w", path, err)
	}
	return &s, nil
}

func changed(upper, lower *fileState) bool {
	return upper.id.FileID != lower.id.FileID ||
		upper.standard.Directory != lower.standard.Directory ||
		upper.standard.EndOfFile != lower.standard.EndOfFile ||
		upper.basic.FileAttributes != lower.basic.FileAttributes ||
		upper.basic.LastWriteTime != lower.basic.LastWriteTime ||
		upper.basic.ChangeTime != lower.basic.ChangeTime
}

// readNames returns the names in dir by their lower case, which NTFS
// compares them by, or none when dir does not exist.
func readNames(dir string) (map[string]string, error) {
	es, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	names := make(map[string]string, len(es))
	for _, e := range es {
		names[strings.ToLower(e.Name())] = e.Name()
	}
	return names, nil
}

// walk adds the entries of the directory rel of upperRoot that differ from
// those of lowerRoot, and whiteouts for those only lowerRoot has. With
// hasLower false, everything in rel of upperRoot is new.
func (r *DiffReader) walk(upperRoot, lowerRoot, rel string, hasLower bool) error {
	upperNames, err := readNames(filepath.Join(upperRoot, rel))
	if err != nil {
		return err
	}
	var lowerNames map[string]string
	if hasLower {
		if lowerNames, err = readNames(filepath.Join(lowerRoot, rel)); err != nil {
			return err
		}
	}
	keys := make([]string, 0, len(upperNames)+len(lowerNames))
	for k := range upperNames {
		keys = append(keys, k)
	}
	for k := range lowerNames {
		if _, ok := upperNames[k]; !ok {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		if rel == "" && volumeState[k] {
			continue
		}
		upperName, inUpper := upperNames[k]
		lowerName, inLower := lowerNames[k]
		if !inUpper {
			r.entries = append(r.entries, diffEntry{name: filepath.Join(filesDir, rel, lowerName)})
			continue
		}
		upperRel := filepath.Join(rel, upperName)
		upperPath := filepath.Join(upperRoot, upperRel)
		upper, err := statForBackup(upperPath)
		if err != nil {
			return err
		}
		var lower *fileState
		if inLower {
			if lower, err = statForBackup(filepath.Join(lowerRoot, rel, lowerName)); err != nil {
				return err
			}
		}
		entry := diffEntry{name: filepath.Join(filesDir, upperRel), path: upperPath, security: true}
		switch {
		case lower == nil:
			r.entries = append(r.entries, entry)
		case lower.standard.Directory != upper.standard.Directory || lowerName != upperName:
			r.entries = append(r.entries, diffEntry{name: filepath.Join(filesDir, rel, lowerName)}, entry)
			lower = nil
		case changed(upper, lower):
			r.entries = append(r.entries, entry)
		}
		if upper.standard.Directory {
			if err := r.walk(upperRoot, lowerRoot, upperRel, lower != nil); err != nil {
				return err
			}
		}
	}
	return nil
}

// addHives adds the upper layer's delta hives.
func (r *DiffReader) addHives(upperRoot, upperLayerPath string) error {
	sandboxHives := filepath.Join(upperRoot, sandboxStatePath, wclayer.HivesPath)
	layerHives := filepath.Join(upperLayerPath, wclayer.HivesPath)
	var hiveEntries []diffEntry
	dir := ""
	for _, hv := range hives {
		for _, c := range []struct{ dir, name string }{{sandboxHives, hv.sandboxDelta}, {layerHives, hv.delta}} {
			p := filepath.Join(c.dir, c.name)
			if _, err := statForBackup(p); errors.Is(err, os.ErrNotExist) {
				continue
			} else if err != nil {
				return err
			}
			if dir == "" {
				dir = c.dir
			}
			hiveEntries = append(hiveEntries, diffEntry{name: filepath.Join(wclayer.HivesPath, hv.delta), path: p})
			break
		}
	}
	if len(hiveEntries) == 0 {
		return nil
	}
	r.entries = append(r.entries, diffEntry{name: wclayer.HivesPath, path: dir})
	r.entries = append(r.entries, hiveEntries...)
	return nil
}

func (r *DiffReader) closeFile() error {
	var err error
	if r.backup != nil {
		err = r.backup.Close()
		r.backup = nil
	}
	if r.file != nil {
		if cErr := r.file.Close(); err == nil {
			err = cErr
		}
		r.file = nil
	}
	return err
}

// Next advances to the next entry. A whiteout has no file info.
func (r *DiffReader) Next() (string, int64, *winio.FileBasicInfo, error) {
	if err := r.closeFile(); err != nil {
		return "", 0, nil, err
	}
	if r.next >= len(r.entries) {
		return "", 0, nil, io.EOF
	}
	e := r.entries[r.next]
	r.next++
	if e.path == "" {
		return e.name, 0, nil, nil
	}
	f, err := winio.OpenForBackup(e.path, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.OPEN_EXISTING)
	if err != nil {
		return "", 0, nil, err
	}
	bi, err := winio.GetFileBasicInfo(f)
	if err != nil {
		f.Close()
		return "", 0, nil, err
	}
	si, err := winio.GetFileStandardInfo(f)
	if err != nil {
		f.Close()
		return "", 0, nil, err
	}
	var size int64
	if !si.Directory {
		size = si.EndOfFile
	}
	r.file = f
	r.backup = winio.NewBackupFileReader(f, e.security)
	return e.name, size, bi, nil
}

// LinkInfo returns the number of names and the file ID of the current file.
func (r *DiffReader) LinkInfo() (uint32, *winio.FileIDInfo, error) {
	si, err := winio.GetFileStandardInfo(r.file)
	if err != nil {
		return 0, nil, err
	}
	id, err := winio.GetFileID(r.file)
	if err != nil {
		return 0, nil, err
	}
	return si.NumberOfLinks, id, nil
}

// Read reads the current file as a Win32 backup stream.
func (r *DiffReader) Read(b []byte) (int, error) {
	if r.backup == nil {
		return 0, io.EOF
	}
	return r.backup.Read(b)
}

// Close releases the current file.
func (r *DiffReader) Close() error {
	return r.closeFile()
}
