//go:build windows

package main

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path"
	"strings"
	"time"

	"github.com/Microsoft/go-winio"
	"github.com/Microsoft/go-winio/backuptar"
	"golang.org/x/sys/windows"
)

const (
	dataDir  = "data"
	dataFile = "blob.bin"
)

var dataSeed = [32]byte{'w', 'r', 'i', 't', 'a', 'b', 'l', 'e', '-', 'v', 'o', 'l', 'u', 'm', 'e'}

// dataPrefix returns the first n bytes of the image's random file.
func dataPrefix(n int) []byte {
	b := make([]byte, n)
	rand.NewChaCha8(dataSeed).Read(b)
	return b
}

// dataLayer streams a Windows layer tar holding Files/data/blob.bin, size
// bytes of ChaCha8 output.
func dataLayer(size int64) io.ReadCloser { return dataLayerTar(size, false) }

// dataLayerTar is the data layer; withFiles starts it with the Files
// directory entry, which the legacy layer writer needs to create Files.
func dataLayerTar(size int64, withFiles bool) io.ReadCloser {
	pr, pw := io.Pipe()
	go func() {
		mt := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		tw := tar.NewWriter(pw)
		var err error
		if withFiles {
			err = tw.WriteHeader(&tar.Header{Name: "Files/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: mt, Format: tar.FormatPAX})
		}
		if err == nil {
			err = tw.WriteHeader(&tar.Header{Name: "Files/" + dataDir + "/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: mt, Format: tar.FormatPAX})
		}
		if err == nil {
			err = tw.WriteHeader(&tar.Header{Name: "Files/" + dataDir + "/" + dataFile, Typeflag: tar.TypeReg, Size: size, Mode: 0o644, ModTime: mt, Format: tar.FormatPAX})
		}
		if err == nil {
			_, err = io.CopyN(tw, rand.NewChaCha8(dataSeed), size)
		}
		if err == nil {
			err = tw.Close()
		}
		pw.CloseWithError(err)
	}()
	return pr
}

type gzipFile struct {
	*gzip.Reader
	f *os.File
}

func (g gzipFile) Close() error {
	g.Reader.Close()
	return g.f.Close()
}

func openGzip(p string) (io.ReadCloser, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	gz, err := gzip.NewReader(f)
	if err != nil {
		f.Close()
		return nil, err
	}
	return gzipFile{gz, f}, nil
}

type dirTimes struct {
	path string
	info winio.FileBasicInfo
}

// extractLayer applies the Files/ part of a Windows layer tar to the
// directory root, flattening it: security descriptors, attributes, extended
// attributes, alternate data streams, reparse points and hard links are kept,
// whiteouts delete. It returns the number of entries and file bytes written.
func extractLayer(r io.Reader, root string) (entries int, bytes int64, err error) {
	return extractLayerHives(r, root, "")
}

// copyUnlinkable copies the target of a hard link the file system cannot
// create, counting them in linksCopied.
var (
	copyUnlinkable bool
	linksCopied    int
)

// extractLayerHives is extractLayer that also writes the layer's Hives/
// entries, its delta registry hives, as files into hivesDir.
func extractLayerHives(r io.Reader, root, hivesDir string) (entries int, bytes int64, err error) {
	tr := tar.NewReader(r)
	var dirs []dirTimes
	buf := bufio.NewWriterSize(nil, 1<<20)
	hdr, err := tr.Next()
	for err == nil {
		name := path.Clean(hdr.Name)
		rel, ok := strings.CutPrefix(name, "Files/")
		if !ok {
			if hive, isHive := strings.CutPrefix(name, "Hives/"); isHive && hivesDir != "" && hdr.Typeflag == tar.TypeReg {
				if werr := writeFrom(tr, hivesDir+`\`+hive); werr != nil {
					return entries, bytes, werr
				}
			}
			hdr, err = tr.Next()
			continue
		}
		target := root + strings.ReplaceAll(rel, "/", `\`)
		entries++
		if base := path.Base(rel); strings.HasPrefix(base, ".wh.") {
			victim := root + strings.ReplaceAll(path.Join(path.Dir(rel), strings.TrimPrefix(base, ".wh.")), "/", `\`)
			if rerr := os.RemoveAll(victim); rerr != nil {
				return entries, bytes, rerr
			}
			hdr, err = tr.Next()
			continue
		}
		if hdr.Typeflag == tar.TypeLink {
			existing, ok := strings.CutPrefix(path.Clean(hdr.Linkname), "Files/")
			if !ok {
				return entries, bytes, fmt.Errorf("hard link %s to %s outside Files", hdr.Name, hdr.Linkname)
			}
			src := root + strings.ReplaceAll(existing, "/", `\`)
			if lerr := windows.CreateHardLink(windows.StringToUTF16Ptr(target), windows.StringToUTF16Ptr(src), 0); lerr != nil {
				if !copyUnlinkable {
					return entries, bytes, fmt.Errorf("link %s: %w", target, lerr)
				}
				if cerr := copyFile(src, target); cerr != nil {
					return entries, bytes, fmt.Errorf("copy %s for a link the file system refused (%v): %w", target, lerr, cerr)
				}
				linksCopied++
			}
			hdr, err = tr.Next()
			continue
		}
		_, size, fi, ferr := backuptar.FileInfoFromHeader(hdr)
		if ferr != nil {
			return entries, bytes, ferr
		}
		fi.FileAttributes &^= windows.FILE_ATTRIBUTE_REPARSE_POINT
		isDir := fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0
		access := uint32(windows.GENERIC_READ | windows.GENERIC_WRITE | windows.WRITE_DAC | windows.WRITE_OWNER | windows.ACCESS_SYSTEM_SECURITY)
		flags := uint32(windows.FILE_FLAG_BACKUP_SEMANTICS | windows.FILE_FLAG_OPEN_REPARSE_POINT)
		disposition := uint32(windows.CREATE_NEW)
		if isDir {
			if merr := windows.CreateDirectory(windows.StringToUTF16Ptr(target), nil); merr != nil && !errors.Is(merr, windows.ERROR_ALREADY_EXISTS) {
				return entries, bytes, fmt.Errorf("mkdir %s: %w", target, merr)
			}
			disposition = windows.OPEN_EXISTING
			dirs = append(dirs, dirTimes{target, *fi})
		}
		f, oerr := openFile(target, access, windows.FILE_SHARE_READ, disposition, flags)
		if oerr != nil {
			return entries, bytes, oerr
		}
		bw := winio.NewBackupFileWriter(f, true)
		buf.Reset(bw)
		hdr, err = backuptar.WriteBackupStreamFromTarFile(buf, tr, hdr)
		if ferr := buf.Flush(); ferr != nil && (err == nil || errors.Is(err, io.EOF)) {
			err = ferr
		}
		cerr := bw.Close()
		if serr := winio.SetFileBasicInfo(f, fi); serr != nil && cerr == nil {
			cerr = fmt.Errorf("set basic info %s: %w", target, serr)
		}
		f.Close()
		if cerr != nil {
			return entries, bytes, cerr
		}
		bytes += size
	}
	if !errors.Is(err, io.EOF) {
		return entries, bytes, err
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		f, oerr := openFile(dirs[i].path, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_SHARE_READ, windows.OPEN_EXISTING,
			windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT)
		if oerr != nil {
			return entries, bytes, oerr
		}
		serr := winio.SetFileBasicInfo(f, &dirs[i].info)
		f.Close()
		if serr != nil {
			return entries, bytes, serr
		}
	}
	return entries, bytes, nil
}

// baseWithData is the Nano Server base layer with the data directory and
// file appended, as one base layer: the legacy layer importer needs delta
// hives in every non-base layer, which a synthetic layer cannot carry.
func baseWithData(base string, size int64) io.ReadCloser {
	pr, pw := io.Pipe()
	go func() {
		pw.CloseWithError(func() error {
			r, err := openGzip(base)
			if err != nil {
				return err
			}
			defer r.Close()
			tw := tar.NewWriter(pw)
			tr := tar.NewReader(r)
			for {
				hdr, err := tr.Next()
				if err == io.EOF {
					break
				}
				if err != nil {
					return err
				}
				if err := tw.WriteHeader(hdr); err != nil {
					return err
				}
				if _, err := io.Copy(tw, tr); err != nil {
					return err
				}
			}
			mt := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
			if err := tw.WriteHeader(&tar.Header{Name: "Files/" + dataDir + "/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: mt, Format: tar.FormatPAX}); err != nil {
				return err
			}
			if err := tw.WriteHeader(&tar.Header{Name: "Files/" + dataDir + "/" + dataFile, Typeflag: tar.TypeReg, Size: size, Mode: 0o644, ModTime: mt, Format: tar.FormatPAX}); err != nil {
				return err
			}
			if _, err := io.CopyN(tw, rand.NewChaCha8(dataSeed), size); err != nil {
				return err
			}
			return tw.Close()
		}())
	}()
	return pr
}

func writeFrom(r io.Reader, file string) error {
	f, err := os.Create(file)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, r); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
