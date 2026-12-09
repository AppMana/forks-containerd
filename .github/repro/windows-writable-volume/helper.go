//go:build windows

package main

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"golang.org/x/sys/windows"
)

// runHelper is what the lifecycle bench runs inside its containers.
//
//	sleep                       wait forever
//	noop                        exit
//	write4k <file> <off> <seed> write 4 KiB unbuffered and write-through, flush, read back
//	fill <file> <bytes>         write a new file of random bytes the same way
//	rm <file>                   delete a file
//	writefiles <dir> <n> <size> write n random files of size bytes and 16 small ones
func runHelper(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("no helper command")
	}
	num := func(i int) (int64, error) {
		if len(args) <= i {
			return 0, fmt.Errorf("%s: missing argument %d", args[0], i)
		}
		return strconv.ParseInt(args[i], 10, 64)
	}
	switch args[0] {
	case "sleep":
		for {
			time.Sleep(time.Hour)
		}
	case "noop":
		return nil
	case "write4k":
		off, err := num(2)
		if err != nil {
			return err
		}
		seed, err := num(3)
		if err != nil {
			return err
		}
		data := alignedBuffer(4096)
		rand.NewChaCha8([32]byte{byte(seed), 'w'}).Read(data)
		f, err := openFile(args[1], windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_SHARE_READ, windows.OPEN_EXISTING,
			windows.FILE_FLAG_NO_BUFFERING|windows.FILE_FLAG_WRITE_THROUGH)
		if err != nil {
			return err
		}
		if _, err := f.WriteAt(data, off); err != nil {
			f.Close()
			return err
		}
		if err := f.Sync(); err != nil {
			f.Close()
			return err
		}
		f.Close()
		got, err := readAt(args[1], off, 4096)
		if err != nil {
			return err
		}
		if !bytes.Equal(got, data) {
			return fmt.Errorf("the 4 KiB written at %d did not read back", off)
		}
		return nil
	case "fill":
		n, err := num(2)
		if err != nil {
			return err
		}
		return writeThrough(args[1], n, 1)
	case "rm":
		return os.Remove(args[1])
	case "writefiles":
		n, err := num(2)
		if err != nil {
			return err
		}
		size, err := num(3)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(args[1], 0o755); err != nil {
			return err
		}
		for i := range n {
			if err := writeThrough(filepath.Join(args[1], fmt.Sprintf("big%d.bin", i)), size, uint64(i)+100); err != nil {
				return err
			}
		}
		for i := range 16 {
			if err := os.WriteFile(filepath.Join(args[1], fmt.Sprintf("small%d.txt", i)), []byte(fmt.Sprintf("file %d of a build step\n", i)), 0o644); err != nil {
				return err
			}
		}
		return nil
	}
	return fmt.Errorf("unknown helper command %q", args[0])
}

// writeThrough creates path with n random bytes, written unbuffered and
// write-through in 1 MiB pieces, and flushes it.
func writeThrough(path string, n int64, seed uint64) error {
	f, err := openFile(path, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, windows.CREATE_NEW,
		windows.FILE_FLAG_NO_BUFFERING|windows.FILE_FLAG_WRITE_THROUGH)
	if err != nil {
		return err
	}
	defer f.Close()
	rng := rand.NewChaCha8([32]byte{byte(seed), byte(seed >> 8), 'f'})
	buf := alignedBuffer(1 << 20)
	for off := int64(0); off < n; off += int64(len(buf)) {
		k := min(int64(len(buf)), n-off)
		if k%4096 != 0 {
			return fmt.Errorf("size %d is not a multiple of 4 KiB", n)
		}
		rng.Read(buf[:k])
		if _, err := f.WriteAt(buf[:k], off); err != nil {
			return err
		}
	}
	return f.Sync()
}
