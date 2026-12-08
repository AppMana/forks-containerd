//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/Microsoft/go-winio/vhd"
	"golang.org/x/sys/windows"
)

const (
	ioctlDiskPerformance        = 0x00070020
	fsctlDuplicateExtentsToFile = 0x00098344
	fsctlSetSparse              = 0x000900c4

	systemMemoryListInformation = 80
	memoryEmptyWorkingSets      = 2
	memoryFlushModifiedList     = 3
	memoryPurgeStandbyList      = 4

	getVirtualDiskInfoSize = 1
)

var (
	modntdll                      = windows.NewLazySystemDLL("ntdll.dll")
	procNtSetSystemInformation    = modntdll.NewProc("NtSetSystemInformation")
	modvirtdisk                   = windows.NewLazySystemDLL("virtdisk.dll")
	procGetVirtualDiskInformation = modvirtdisk.NewProc("GetVirtualDiskInformation")
)

// diskPerformance is DISK_PERFORMANCE.
type diskPerformance struct {
	BytesRead           int64
	BytesWritten        int64
	ReadTime            int64
	WriteTime           int64
	IdleTime            int64
	ReadCount           uint32
	WriteCount          uint32
	QueueDepth          uint32
	SplitCount          uint32
	QueryTime           int64
	StorageDeviceNumber uint32
	StorageManagerName  [8]uint16
}

// deviceCounters returns the IOCTL_DISK_PERFORMANCE counters of a disk
// (\\.\PhysicalDriveN) or a volume (\\?\Volume{...}).
func deviceCounters(device string) (diskPerformance, error) {
	var p diskPerformance
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(strings.TrimSuffix(device, `\`)), 0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return p, fmt.Errorf("open %s: %w", device, err)
	}
	defer windows.CloseHandle(h)
	var n uint32
	if err := windows.DeviceIoControl(h, ioctlDiskPerformance, nil, 0, (*byte)(unsafe.Pointer(&p)), uint32(unsafe.Sizeof(p)), &n, nil); err != nil {
		return p, fmt.Errorf("IOCTL_DISK_PERFORMANCE %s: %w", device, err)
	}
	return p, nil
}

// flushVolume flushes every file and the metadata of a mounted volume.
func flushVolume(volume string) error {
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(strings.TrimSuffix(volume, `\`)),
		windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return fmt.Errorf("open %s: %w", volume, err)
	}
	defer windows.CloseHandle(h)
	if err := windows.FlushFileBuffers(h); err != nil {
		return fmt.Errorf("flush %s: %w", volume, err)
	}
	return nil
}

// dropCaches empties working sets, writes the modified page list and purges
// the standby list, so no file data stays cached in memory.
func dropCaches() error {
	for _, c := range []uint32{memoryEmptyWorkingSets, memoryFlushModifiedList, memoryPurgeStandbyList} {
		cmd := c
		r, _, _ := procNtSetSystemInformation.Call(systemMemoryListInformation, uintptr(unsafe.Pointer(&cmd)), unsafe.Sizeof(cmd))
		if r != 0 {
			return fmt.Errorf("NtSetSystemInformation(SystemMemoryListInformation, %d): NTSTATUS 0x%08x", c, r)
		}
	}
	return nil
}

func freeBytes(dir string) (uint64, error) {
	var avail, total, free uint64
	if err := windows.GetDiskFreeSpaceEx(windows.StringToUTF16Ptr(dir+`\`), &avail, &total, &free); err != nil {
		return 0, err
	}
	return free, nil
}

func fileSize(path string) int64 {
	fi, err := os.Stat(path)
	if err != nil {
		return -1
	}
	return fi.Size()
}

// allocatedSize returns the allocation size of a file as the file system
// reports it (FILE_STANDARD_INFO.AllocationSize).
func allocatedSize(path string) int64 {
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(path), 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return -1
	}
	defer windows.CloseHandle(h)
	var info struct {
		AllocationSize int64
		EndOfFile      int64
		NumberOfLinks  uint32
		DeletePending  byte
		Directory      byte
	}
	if err := windows.GetFileInformationByHandleEx(h, windows.FileStandardInfo, (*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		return -1
	}
	return info.AllocationSize
}

// alignedBuffer returns page aligned memory, as FILE_FLAG_NO_BUFFERING needs.
func alignedBuffer(n int) []byte {
	p, err := windows.VirtualAlloc(0, uintptr(n), windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_READWRITE)
	if err != nil {
		panic(err)
	}
	return unsafe.Slice((*byte)(unsafe.Pointer(p)), n)
}

func openFile(path string, access, share, disposition, flags uint32) (*os.File, error) {
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(path), access, share, nil, disposition, flags, 0)
	if err != nil {
		return nil, &os.PathError{Op: "CreateFile", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

// cloneFile copies src to dst with FSCTL_DUPLICATE_EXTENTS_TO_FILE, in
// ranges below the 4 GiB limit. Both files must be on one ReFS volume.
func cloneFile(src, dst string) error {
	s, err := openFile(src, windows.GENERIC_READ, windows.FILE_SHARE_READ, windows.OPEN_EXISTING, 0)
	if err != nil {
		return err
	}
	defer s.Close()
	fi, err := s.Stat()
	if err != nil {
		return err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(s.Fd()), &info); err != nil {
		return err
	}
	d, err := openFile(dst, windows.GENERIC_READ|windows.GENERIC_WRITE|windows.DELETE, 0, windows.CREATE_NEW, 0)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		d.Close()
		if !ok {
			os.Remove(dst)
		}
	}()
	var n uint32
	if info.FileAttributes&windows.FILE_ATTRIBUTE_SPARSE_FILE != 0 {
		if err := windows.DeviceIoControl(windows.Handle(d.Fd()), fsctlSetSparse, nil, 0, nil, 0, &n, nil); err != nil {
			return fmt.Errorf("FSCTL_SET_SPARSE %s: %w", dst, err)
		}
	}
	// Clone ranges must start and end on cluster boundaries, so the tail is
	// cloned as a whole cluster and the file is then cut back to its size,
	// as microsoft/CopyOnWrite does.
	size := fi.Size()
	cluster, err := clusterSize(dst)
	if err != nil {
		return err
	}
	rounded := (size + cluster - 1) / cluster * cluster
	if err := d.Truncate(rounded); err != nil {
		return err
	}
	const chunk = 1 << 30
	for off := int64(0); off < rounded; off += chunk {
		in := struct {
			FileHandle       windows.Handle
			SourceFileOffset int64
			TargetFileOffset int64
			ByteCount        int64
		}{windows.Handle(s.Fd()), off, off, min(chunk, rounded-off)}
		if err := windows.DeviceIoControl(windows.Handle(d.Fd()), fsctlDuplicateExtentsToFile, (*byte)(unsafe.Pointer(&in)), uint32(unsafe.Sizeof(in)), nil, 0, &n, nil); err != nil {
			return fmt.Errorf("FSCTL_DUPLICATE_EXTENTS_TO_FILE %s -> %s at %d: %w", src, dst, off, err)
		}
	}
	if err := d.Truncate(size); err != nil {
		return err
	}
	ok = true
	return nil
}

type vhdSize struct {
	VirtualSize  uint64 `json:"virtualSize"`
	PhysicalSize uint64 `json:"physicalSize"`
	BlockSize    uint32 `json:"blockSize"`
	SectorSize   uint32 `json:"sectorSize"`
}

// virtualDiskSize returns GET_VIRTUAL_DISK_INFO_SIZE of a VHDX file.
func virtualDiskSize(path string) (vhdSize, error) {
	var s vhdSize
	h, err := vhd.OpenVirtualDiskWithParameters(path, vhd.VirtualDiskAccessNone, vhd.OpenVirtualDiskFlagNoParents,
		&vhd.OpenVirtualDiskParameters{Version: 2, Version2: vhd.OpenVersion2{GetInfoOnly: true}})
	if err != nil {
		return s, err
	}
	defer syscall.CloseHandle(h)
	var info struct {
		Version uint32
		_       uint32
		Size    vhdSize
	}
	info.Version = getVirtualDiskInfoSize
	size := uint32(unsafe.Sizeof(info))
	r, _, _ := procGetVirtualDiskInformation.Call(uintptr(h), uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&info)), 0)
	if r != 0 {
		return s, fmt.Errorf("GetVirtualDiskInformation %s: %w", path, syscall.Errno(r))
	}
	return info.Size, nil
}

func diskNumber(physicalPath string) (int, error) {
	const prefix = `\\.\PhysicalDrive`
	if !strings.HasPrefix(physicalPath, prefix) {
		return 0, fmt.Errorf("unexpected physical path %q", physicalPath)
	}
	return strconv.Atoi(strings.TrimPrefix(physicalPath, prefix))
}

func setMountPoint(dir, volume string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	return windows.SetVolumeMountPoint(windows.StringToUTF16Ptr(dir+`\`), windows.StringToUTF16Ptr(volume))
}

func deleteMountPoint(dir string) error {
	return windows.DeleteVolumeMountPoint(windows.StringToUTF16Ptr(dir + `\`))
}

func clearReadOnly(path string) error {
	p := windows.StringToUTF16Ptr(path)
	a, err := windows.GetFileAttributes(p)
	if err != nil {
		return err
	}
	return windows.SetFileAttributes(p, a&^windows.FILE_ATTRIBUTE_READONLY)
}

func setReadOnly(path string) error {
	p := windows.StringToUTF16Ptr(path)
	a, err := windows.GetFileAttributes(p)
	if err != nil {
		return err
	}
	return windows.SetFileAttributes(p, a|windows.FILE_ATTRIBUTE_READONLY)
}

func errnoOf(err error) int {
	var e syscall.Errno
	if errors.As(err, &e) {
		return int(e)
	}
	return -1
}

var (
	modkernel32                   = windows.NewLazySystemDLL("kernel32.dll")
	procQueryPerformanceCounter   = modkernel32.NewProc("QueryPerformanceCounter")
	procQueryPerformanceFrequency = modkernel32.NewProc("QueryPerformanceFrequency")
	qpcFrequency                  = func() int64 {
		var f int64
		procQueryPerformanceFrequency.Call(uintptr(unsafe.Pointer(&f)))
		return f
	}()
)

// stamp is a QueryPerformanceCounter reading. The Go runtime's monotonic
// clock on Windows advances in steps too coarse for sub-millisecond phases.
type stamp int64

func now() stamp {
	var c int64
	procQueryPerformanceCounter.Call(uintptr(unsafe.Pointer(&c)))
	return stamp(c)
}

func since(t stamp) time.Duration {
	ticks := int64(now() - t)
	return time.Duration(ticks/qpcFrequency*int64(time.Second) + ticks%qpcFrequency*int64(time.Second)/qpcFrequency)
}

const ioctlVolumeGetVolumeDiskExtents = 0x00560000

// volumeDisk returns \\.\PhysicalDriveN of the single disk under a volume.
func volumeDisk(volume string) (string, error) {
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(strings.TrimSuffix(volume, `\`)), 0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	var ext struct {
		Count       uint32
		_           uint32
		DiskNumber  uint32
		_           uint32
		StartOffset int64
		Length      int64
	}
	var n uint32
	if err := windows.DeviceIoControl(h, ioctlVolumeGetVolumeDiskExtents, nil, 0, (*byte)(unsafe.Pointer(&ext)), uint32(unsafe.Sizeof(ext)), &n, nil); err != nil {
		return "", fmt.Errorf("IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS %s: %w", volume, err)
	}
	if ext.Count != 1 {
		return "", fmt.Errorf("%s spans %d disks", volume, ext.Count)
	}
	return fmt.Sprintf(`\\.\PhysicalDrive%d`, ext.DiskNumber), nil
}

// guestCounters reads the counters of a pod's volume, or of its disk where
// the volume does not keep them.
func guestCounters(volume string) (diskPerformance, string, error) {
	p, err := deviceCounters(volume)
	if err == nil {
		return p, "volume", nil
	}
	disk, derr := volumeDisk(volume)
	if derr != nil {
		return p, "", fmt.Errorf("%v; %v", err, derr)
	}
	p, err = deviceCounters(disk)
	return p, "disk " + disk, err
}

// clusterSize is the cluster size of the volume holding path.
func clusterSize(path string) (int64, error) {
	buf := make([]uint16, windows.MAX_PATH)
	if err := windows.GetVolumePathName(windows.StringToUTF16Ptr(path), &buf[0], uint32(len(buf))); err != nil {
		return 0, err
	}
	var spc, bps, free, total uint32
	r, _, err := procGetDiskFreeSpaceW.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&spc)), uintptr(unsafe.Pointer(&bps)), uintptr(unsafe.Pointer(&free)), uintptr(unsafe.Pointer(&total)))
	if r == 0 {
		return 0, err
	}
	return int64(spc) * int64(bps), nil
}

var procGetDiskFreeSpaceW = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetDiskFreeSpaceW")
