//go:build windows

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"github.com/Microsoft/go-winio/vhd"
	"github.com/Microsoft/hcsshim/computestorage"
	"github.com/opencontainers/image-spec/identity"
	"golang.org/x/sys/windows"
)

const (
	setVirtualDiskInfoParentPath          = 1
	setVirtualDiskInfoParentPathWithDepth = 3
	getVirtualDiskInfoParentLocation      = 3
)

var procSetVirtualDiskInformation = modvirtdisk.NewProc("SetVirtualDiskInformation")

// setParentPath points the differencing VHDX child at parent through
// SetVirtualDiskInformation: SET_VIRTUAL_DISK_INFO_PARENT_PATH, or with
// depth SET_VIRTUAL_DISK_INFO_PARENT_PATH_WITH_DEPTH for the child's first
// parent.
func setParentPath(child, parent string, withDepth bool) error {
	h, err := vhd.OpenVirtualDiskWithParameters(child, vhd.VirtualDiskAccessNone, vhd.OpenVirtualDiskFlagNoParents, &vhd.OpenVirtualDiskParameters{Version: 2})
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(h)
	// SET_VIRTUAL_DISK_INFO: the version, then the union at pointer
	// alignment.
	var info struct {
		Version uint32
		_       uint32
		A       uintptr
		B       uintptr
		_       [8]byte
	}
	p := windows.StringToUTF16Ptr(parent)
	if withDepth {
		// ParentPathWithDepthInfo: ChildDepth, 1 for the opened disk itself,
		// then ParentFilePath.
		info.Version = setVirtualDiskInfoParentPathWithDepth
		info.A = 1
		info.B = uintptr(unsafe.Pointer(p))
	} else {
		info.Version = setVirtualDiskInfoParentPath
		info.A = uintptr(unsafe.Pointer(p))
	}
	r, _, _ := procSetVirtualDiskInformation.Call(uintptr(h), uintptr(unsafe.Pointer(&info)))
	if r != 0 {
		return fmt.Errorf("SetVirtualDiskInformation %s parent %s: %w", child, parent, syscall.Errno(r))
	}
	return nil
}

// parentLocation returns GET_VIRTUAL_DISK_INFO_PARENT_LOCATION of a child:
// whether its parent resolves, and the paths it names.
func parentLocation(child string) (bool, []string, error) {
	h, err := vhd.OpenVirtualDiskWithParameters(child, vhd.VirtualDiskAccessNone, vhd.OpenVirtualDiskFlagNoParents,
		&vhd.OpenVirtualDiskParameters{Version: 2, Version2: vhd.OpenVersion2{GetInfoOnly: true}})
	if err != nil {
		return false, nil, err
	}
	defer syscall.CloseHandle(h)
	buf := make([]byte, 64<<10)
	*(*uint32)(unsafe.Pointer(&buf[0])) = getVirtualDiskInfoParentLocation
	size := uint32(len(buf))
	r, _, _ := procGetVirtualDiskInformation.Call(uintptr(h), uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&buf[0])), 0)
	if r != 0 {
		return false, nil, fmt.Errorf("GetVirtualDiskInformation PARENT_LOCATION %s: %w", child, syscall.Errno(r))
	}
	resolved := *(*int32)(unsafe.Pointer(&buf[8])) != 0
	var paths []string
	u := unsafe.Slice((*uint16)(unsafe.Pointer(&buf[12])), (len(buf)-12)/2)
	for start := 0; start < len(u) && u[start] != 0; {
		end := start
		for end < len(u) && u[end] != 0 {
			end++
		}
		paths = append(paths, windows.UTF16ToString(u[start:end]))
		start = end + 1
	}
	return resolved, paths, nil
}

// attachReadOnly opens and attaches a read-only VHDX, as a parent of a
// chain is opened, and with findVolume finds its volume.
func attachReadOnly(path string, findVolume bool) (*attachedDisk, error) {
	h, err := vhd.OpenVirtualDiskWithParameters(path, vhd.VirtualDiskAccessNone, vhd.OpenVirtualDiskFlagNone,
		&vhd.OpenVirtualDiskParameters{Version: 2, Version2: vhd.OpenVersion2{ReadOnly: true}})
	if err != nil {
		return nil, err
	}
	if err := vhd.AttachVirtualDisk(h, vhd.AttachVirtualDiskFlagReadOnly|vhd.AttachVirtualDiskFlagNoDriveLetter, &vhd.AttachVirtualDiskParameters{Version: 2}); err != nil {
		syscall.CloseHandle(h)
		return nil, err
	}
	a := &attachedDisk{path: path, handle: h}
	if findVolume {
		v, err := computestorage.GetLayerVhdMountPath(context.Background(), windows.Handle(h))
		if err != nil {
			a.detach()
			return nil, err
		}
		a.volume = strings.TrimSuffix(v, `\`) + `\`
	}
	return a, nil
}

// sameStream compares the file at path with n bytes of r.
func sameStream(path string, r io.Reader, n int64) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return false, err
	}
	if fi.Size() != n {
		return false, nil
	}
	a := make([]byte, 1<<20)
	b := make([]byte, 1<<20)
	for left := n; left > 0; {
		k := min(left, int64(len(a)))
		if _, err := io.ReadFull(f, a[:k]); err != nil {
			return false, err
		}
		if _, err := io.ReadFull(r, b[:k]); err != nil {
			return false, err
		}
		if !bytes.Equal(a[:k], b[:k]) {
			return false, nil
		}
		left -= k
	}
	return true, nil
}

// checkImage reads the image through root, the volume of a VHDX over the
// relocated chain: the 2 GiB file, every file of the top layer, the file the
// top layer whited out and a file of the Nano Server base.
func (r *lcRun) checkImage(key, root string) {
	rec := r.rec
	ok, err := sameStream(root+dataDir+`\`+dataFile, rand.NewChaCha8(dataSeed), r.c.size)
	rec.set(key+".data_file_matches", fmt.Sprint(ok, " ", err))
	top := r.layers[len(r.layers)-1].name
	var seed [32]byte
	copy(seed[:], top)
	rng := rand.NewChaCha8(seed)
	all := true
	var ferr error
	for i := range chainFiles {
		ok, err := sameStream(fmt.Sprintf(`%s%s\f%d`, root, top, i), rng, chainFileSize)
		if !ok || err != nil {
			all, ferr = false, err
			break
		}
	}
	rec.set(key+".top_layer_files_match", fmt.Sprint(all, " ", ferr))
	prev := r.layers[len(r.layers)-2].name
	_, err = os.Stat(root + prev + `\f0`)
	rec.set(key+".whited_out_file_gone", os.IsNotExist(err))
	_, err = os.Stat(root + prev + `\f1`)
	rec.set(key+".parent_layer_file_present", err == nil)
	_, err = os.Stat(root + `Windows\System32\cmd.exe`)
	rec.set(key+".base_cmd_exe_present", err == nil)
}

// relocate is question 2: the committed layer VHDXs copied elsewhere as a
// pull of VHDX layer blobs would place them, the old store moved away, each
// child's parent re-bound to the copy of its parent, and the copied chain
// attached and read. It also records what each layer would cost to
// transfer as a VHDX, raw and compressed, against its tar blob.
func (r *lcRun) relocate() error {
	rec := r.rec
	sn := r.client.SnapshotService(r.c.snapshotter)
	ms, err := sn.View(r.ctx, "q2-probe", identity.ChainID(r.chain).String())
	if err != nil {
		return err
	}
	parents, err := ms[0].GetParentPaths()
	if err != nil {
		return err
	}
	if err := sn.Remove(r.ctx, "q2-probe"); err != nil {
		return err
	}
	if len(parents) != len(r.layers) {
		return fmt.Errorf("%d parent layers, want %d", len(parents), len(r.layers))
	}
	dirs := make([]string, len(parents))
	for i, p := range parents {
		dirs[len(parents)-1-i] = p
	}
	r.stopContainerd()

	dst := filepath.Join(r.s.host.dir, "relocated")
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	copies := make([]string, len(dirs))
	for i := range dirs {
		copies[i] = filepath.Join(dst, fmt.Sprintf("layer%02d.vhdx", i))
	}
	if err := r.s.measured("q2.copy_layer_vhdxs", "", "", func() error {
		for i, d := range dirs {
			if err := copyFile(filepath.Join(d, "layer.vhdx"), copies[i]); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	var vhdxTotal, vhdxGz, vhdxZst, hivesTotal, tarTotal, tarGz, tarZst int64
	for i, d := range dirs {
		l := r.layers[i]
		src := filepath.Join(d, "layer.vhdx")
		m := map[string]any{"layer_vhdx_bytes": fileSize(src), "layer_vhdx_alloc": allocatedSize(src), "hives_bytes": dirBytes(filepath.Join(d, "Hives")),
			"layer_dir_bytes": dirBytes(d), "tar_bytes": l.tarBytes, "file_bytes": l.fileBytes, "tar_gzip_bytes": l.blob.Size, "tar_zstd_bytes": l.zstdBytes}
		if sz, err := virtualDiskSize(src); err == nil {
			m["vhdx"] = sz
		}
		f, err := os.Open(copies[i])
		if err != nil {
			return err
		}
		gz, zst, err := compressedSizes(f)
		f.Close()
		if err != nil {
			return err
		}
		m["layer_vhdx_gzip_bytes"], m["layer_vhdx_zstd_bytes"] = gz, zst
		rec.set(fmt.Sprintf("q2.layer_%02d", i), m)
		vhdxTotal += fileSize(src)
		vhdxGz += gz
		vhdxZst += zst
		hivesTotal += m["hives_bytes"].(int64)
		tarTotal += l.tarBytes
		tarGz += l.blob.Size
		tarZst += l.zstdBytes
	}
	rec.set("q2.total", map[string]any{"layer_vhdx_bytes": vhdxTotal, "layer_vhdx_gzip_bytes": vhdxGz, "layer_vhdx_zstd_bytes": vhdxZst,
		"hives_bytes": hivesTotal, "tar_bytes": tarTotal, "tar_gzip_bytes": tarGz, "tar_zstd_bytes": tarZst})

	// Move the store away, so no child can still find its parent where the
	// snapshotter made it.
	moved := r.root + "-moved"
	rec.err("q2.move_store_away", os.Rename(r.root, moved))
	for i := 1; i < len(copies); i++ {
		resolved, paths, err := parentLocation(copies[i])
		rec.set(fmt.Sprintf("q2.layer_%02d.parent_before", i), map[string]any{"resolved": resolved, "paths": paths, "error": fmt.Sprint(err)})
	}
	if a, err := attachReadOnly(copies[len(copies)-1], false); err == nil {
		rec.set("q2.attach_top_before_rebind", "attached")
		a.detach()
	} else {
		rec.set("q2.attach_top_before_rebind", err.Error())
	}

	relink := func(withDepth bool) error {
		for i := 1; i < len(copies); i++ {
			if err := setParentPath(copies[i], copies[i-1], withDepth); err != nil {
				return fmt.Errorf("layer %02d: %w", i, err)
			}
		}
		return nil
	}
	err = r.s.measured("q2.rebind_parent_path", "", "", func() error { return relink(false) })
	rec.err("q2.rebind_parent_path.result", err)
	if err != nil {
		derr := r.s.measured("q2.rebind_parent_path_with_depth", "", "", func() error { return relink(true) })
		rec.err("q2.rebind_parent_path_with_depth.result", derr)
	}
	allResolved := true
	for i := 1; i < len(copies); i++ {
		resolved, paths, err := parentLocation(copies[i])
		rec.set(fmt.Sprintf("q2.layer_%02d.parent_after", i), map[string]any{"resolved": resolved, "paths": paths, "error": fmt.Sprint(err)})
		allResolved = allResolved && resolved && err == nil
	}
	rec.set("q2.all_parents_resolved", allResolved)
	for _, c := range copies {
		setReadOnly(c)
	}

	// The top layer read-only, as a view would attach it.
	a, err := attachReadOnly(copies[len(copies)-1], true)
	rec.err("q2.attach_top_read_only", err)
	if err == nil {
		r.checkImage("q2.top_read_only", a.volume)
		rec.err("q2.detach_top", a.detach())
	}
	// A scratch over the relocated top, as a container's sandbox.vhdx.
	sandbox := filepath.Join(dst, "sandbox.vhdx")
	if err := vhd.CreateDiffVhd(sandbox, copies[len(copies)-1], 1); err != nil {
		rec.err("q2.create_sandbox", err)
		return err
	}
	a, err = attachDisk(sandbox, 0, true)
	rec.err("q2.attach_sandbox", err)
	if err != nil {
		return err
	}
	r.checkImage("q2.sandbox", a.volume)
	werr := os.WriteFile(a.volume+"written.txt", []byte("relocated"), 0o644)
	rec.err("q2.sandbox_write", werr)
	rec.err("q2.detach_sandbox", a.detach())
	for i := range copies {
		if _, err := os.Stat(copies[i]); err != nil {
			return errors.Join(fmt.Errorf("copy %d gone", i), err)
		}
	}
	return nil
}
