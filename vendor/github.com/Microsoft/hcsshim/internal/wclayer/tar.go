//go:build windows

package wclayer

import (
	"archive/tar"
	"context"
	"errors"
	"io"
	"path/filepath"

	"github.com/Microsoft/go-winio/backuptar"
)

// WhiteoutPrefix marks a tar entry that deletes the file named by the rest
// of its base name.
const WhiteoutPrefix = ".wh."

// WriteTarEntries writes the files r reads as tar entries: a file r reads
// with no file info as a whiteout, and the further names of a file r has
// read already as hard links to the first.
func WriteTarEntries(ctx context.Context, r LayerReader, t *tar.Writer) error {
	linkRecords := make(map[[16]byte]string)

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		name, size, fileInfo, err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if fileInfo == nil {
			// Write a whiteout file.
			hdr := &tar.Header{
				Name: filepath.ToSlash(filepath.Join(filepath.Dir(name), WhiteoutPrefix+filepath.Base(name))),
			}
			err := t.WriteHeader(hdr)
			if err != nil {
				return err
			}
		} else {
			numberOfLinks, fileIDInfo, err := r.LinkInfo()
			if err != nil {
				return err
			}
			if numberOfLinks > 1 {
				if linkName, ok := linkRecords[fileIDInfo.FileID]; ok {
					// We've seen this file before, by another name, so put a hardlink in the tar stream.
					hdr := backuptar.BasicInfoHeader(name, 0, fileInfo)
					hdr.Mode = 0644
					hdr.Typeflag = tar.TypeLink
					hdr.Linkname = linkName
					if err := t.WriteHeader(hdr); err != nil {
						return err
					}
					continue
				}

				// All subsequent names for this file will be hard-linked to this name
				linkRecords[fileIDInfo.FileID] = filepath.ToSlash(name)
			}

			err = backuptar.WriteTarFileFromBackupStream(t, r, name, size, fileInfo)
			if err != nil {
				return err
			}
		}
	}
	return nil
}
