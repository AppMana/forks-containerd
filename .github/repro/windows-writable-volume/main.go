//go:build windows

// Command windows-writable-volume measures Windows storage backends for a
// writable per-pod view of a container image: a differencing VHDX over a
// flattened base VHDX (NTFS or ReFS inside), a block clone of the base VHDX on
// a ReFS host volume, and a forked layer CIM with a UnionFS scratch.
//
// Usage, as Administrator:
//
//	windows-writable-volume -mode bench -candidate <name> -host-vhdx <path> -dir <mount dir> -layer <nanoserver.tar.gz> -out <results.json>
//	windows-writable-volume -mode rootfs -host-vhdx <path> -dir <mount dir> -layer <nanoserver.tar.gz> -out <results.json>
package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/Microsoft/go-winio"
	"github.com/Microsoft/hcsshim/osversion"
	"golang.org/x/sys/windows/registry"
)

type config struct {
	mode, candidate, hostVHDX, dir, layer, out string
	host, hostFS                               string
	size                                       int64
	readTime                                   time.Duration
	concurrency                                []int
	containers                                 bool
	// The lifecycle mode's snapshotter, the containerd and runhcs shim built
	// for it, the registry, and a work directory off the host volume.
	snapshotter, containerd, shim, registry, work string
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "helper" {
		if err := runHelper(os.Args[2:]); err != nil {
			fmt.Println("FAIL:", err)
			os.Exit(1)
		}
		fmt.Println("OK")
		return
	}
	var c config
	var conc string
	flag.StringVar(&c.mode, "mode", "bench", "bench, rootfs, chain, chainstart-backends, chainstart-caps, refsoverlay, winfsp, prepareprof or lifecycle")
	flag.StringVar(&c.candidate, "candidate", "", "ntfs-diff, ntfs-chain, refs-diff, refs-host-clone, refs-clone-tree, cimfs or wcifs")
	flag.StringVar(&c.hostVHDX, "host-vhdx", "", "VHDX file to create for the dedicated host volume")
	flag.StringVar(&c.host, "host", "vhdx", "vhdx: a dedicated host volume in -host-vhdx; dir: -dir on the volume that holds it")
	flag.StringVar(&c.hostFS, "host-fs", "", "file system of the dedicated host volume, instead of the candidate's")
	flag.StringVar(&c.dir, "dir", "", "empty directory to mount the host volume at")
	flag.StringVar(&c.layer, "layer", "", "Nano Server base layer blob (.tar.gz)")
	flag.StringVar(&c.out, "out", "results.json", "results file")
	flag.Int64Var(&c.size, "data-size", 2<<30, "size of the random file in the image")
	flag.DurationVar(&c.readTime, "read-time", 10*time.Second, "duration of each read test")
	flag.BoolVar(&c.containers, "containers", false, "start a process-isolated container on each pod in the concurrency test")
	flag.StringVar(&conc, "concurrency", "64,128,256", "pod counts for the concurrency test")
	flag.StringVar(&c.snapshotter, "snapshotter", "", "lifecycle: vhdx, cimfs or windows")
	flag.StringVar(&c.containerd, "containerd", "", "lifecycle: containerd.exe built for the snapshotter")
	flag.StringVar(&c.shim, "shim", "", "lifecycle: containerd-shim-runhcs-v1.exe built for the snapshotter")
	flag.StringVar(&c.registry, "registry", "", "lifecycle: distribution registry.exe")
	flag.StringVar(&c.work, "work", "", "lifecycle: work directory off the host volume, for the registry, the image build and logs")
	flag.Parse()
	for _, f := range strings.Split(conc, ",") {
		n, err := strconv.Atoi(f)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		c.concurrency = append(c.concurrency, n)
	}
	rec := &recorder{path: c.out}
	var err error
	switch c.mode {
	case "bench":
		err = runBench(context.Background(), c, rec)
	case "rootfs":
		err = runRootfs(context.Background(), c, rec)
	case "refsoverlay":
		err = runRefsOverlay(context.Background(), c, rec)
	case "winfsp":
		err = runWinFsp(context.Background(), c, rec)
	case "prepareprof":
		err = runPrepareProfile(context.Background(), c, rec)
	case "chain":
		err = runChain(context.Background(), c, rec)
	case "lifecycle":
		err = runLifecycle(context.Background(), c, rec)
	case "chainstart-backends", "chainstart-caps", "chainstart-backends-late", "chainstart-caps-late":
		err = runChainStart(context.Background(), c, rec)
	default:
		err = fmt.Errorf("unknown mode %q", c.mode)
	}
	if err != nil {
		rec.err("fatal", err)
		fmt.Fprintln(os.Stderr, "FAIL:", err)
		os.Exit(1)
	}
}

func setup(c config, rec *recorder, fs string) (*hostVolume, error) {
	if err := winio.EnableProcessPrivileges([]string{winio.SeBackupPrivilege, winio.SeRestorePrivilege, winio.SeSecurityPrivilege,
		"SeManageVolumePrivilege", "SeProfileSingleProcessPrivilege", "SeIncreaseQuotaPrivilege"}); err != nil {
		return nil, err
	}
	rec.set("system.build", osversion.Build())
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE); err == nil {
		ubr, _, _ := k.GetIntegerValue("UBR")
		name, _, _ := k.GetStringValue("ProductName")
		rec.set("system.ubr", ubr)
		rec.set("system.product", name)
		k.Close()
	}
	rec.set("system.cpus", runtime.NumCPU())
	if c.hostFS != "" {
		fs = c.hostFS
	}
	var host *hostVolume
	var err error
	if c.host == "dir" {
		host, err = hostDir(c.dir)
		fs = host.fs
	} else if c.host == "devdrive" {
		fs = "ReFS"
		host, err = setupHostVolume(c.hostVHDX, c.dir, "DevDrive")
	} else {
		host, err = setupHostVolume(c.hostVHDX, c.dir, fs)
	}
	if err != nil {
		return nil, fmt.Errorf("host volume: %w", err)
	}
	rec.set("host.mode", c.host)
	rec.set("host.fs", fs)
	rec.set("host.disk", host.disk)
	rec.set("host.volume", host.volume)
	return host, nil
}

func runBench(ctx context.Context, c config, rec *recorder) error {
	rec.set("candidate", c.candidate)
	fs := "NTFS"
	if c.candidate == "refs-host-clone" || c.candidate == "refs-clone-tree" {
		fs = "ReFS"
	}
	host, err := setup(c, rec, fs)
	if err != nil {
		return err
	}
	s := &session{rec: rec, host: host, readTime: c.readTime}
	var b backend
	switch c.candidate {
	case "ntfs-diff":
		b = &vhdxBackend{dir: host.dir, guestFS: "NTFS", layer: c.layer, size: c.size}
	case "ntfs-chain":
		b = &vhdxBackend{dir: host.dir, guestFS: "NTFS", chain: true, layer: c.layer, size: c.size}
	case "refs-diff":
		b = &vhdxBackend{dir: host.dir, guestFS: "ReFS", layer: c.layer, size: c.size}
	case "refs-host-clone":
		b = &vhdxBackend{dir: host.dir, guestFS: "NTFS", clone: true, layer: c.layer, size: c.size}
	case "cimfs":
		b = &cimBackend{dir: host.dir, layer: c.layer, size: c.size}
	case "refs-clone-tree":
		b = &refsTreeBackend{wcifsBackend: wcifsBackend{dir: host.dir, layer: c.layer, size: c.size}}
	case "wcifs":
		b = &wcifsBackend{dir: host.dir, layer: c.layer, size: c.size}
	default:
		return fmt.Errorf("unknown candidate %q", c.candidate)
	}
	if err := s.measured("prepare", "", "", func() error { return b.prepare(ctx, s) }); err != nil {
		return fmt.Errorf("prepare: %w", err)
	}

	var p *pod
	var phases []phase
	if err := s.measured("pod.create", "", "", func() error {
		var err error
		p, phases, err = b.newPod(ctx, "main")
		return err
	}); err != nil {
		return fmt.Errorf("pod: %w", err)
	}
	for _, ph := range phases {
		rec.ms("pod.create.phase."+ph.name, ph.d)
	}
	rec.set("pod.backing_file_bytes", fileSize(p.backing))
	if sz, err := virtualDiskSize(p.backing); err == nil {
		rec.set("pod.backing_vhdx", sz)
	}
	got, err := readAt(p.file(), 0, 4096)
	if err != nil || !bytes.Equal(got, dataPrefix(4096)) {
		return fmt.Errorf("the image file does not read back through the pod: %v", err)
	}

	if err := s.readTests("read", p.file()); err != nil {
		return err
	}
	for _, w := range []struct {
		key string
		off int64
	}{{"write.first", 1 << 30}, {"write.second", 512 << 20}, {"write.third_next_to_first", 1<<30 + 4096}} {
		if err := s.partialWrite(w.key, p, p.file(), w.off, uint64(w.off>>12)); err != nil {
			rec.err(w.key+".error", err)
		}
	}
	if c.candidate == "refs-diff" {
		clone := p.root + dataDir + `\blob.clone`
		if err := s.measured("guest_block_clone.clone", p.volume, p.backing, func() error { return cloneFile(p.file(), clone) }); err == nil {
			for _, w := range []struct {
				key string
				off int64
			}{{"guest_block_clone.write.first", 1 << 30}, {"guest_block_clone.write.second", 512 << 20}} {
				if err := s.partialWrite(w.key, p, clone, w.off, uint64(w.off>>12)+1); err != nil {
					rec.err(w.key+".error", err)
				}
			}
		}
	}

	rec.set("pod.remove.backing_file_bytes", fileSize(p.backing))
	var rp []phase
	err = s.reclaimed("pod.remove", func() error {
		var err error
		rp, err = b.removePod(ctx, p)
		return err
	})
	for _, ph := range rp {
		rec.ms("pod.remove.phase."+ph.name, ph.d)
	}
	rec.err("pod.remove.result", err)

	rec.err("reboot.result", b.rebootSim(ctx, s))
	for _, n := range c.concurrency {
		if !concurrency(ctx, s, b, n, 10*time.Minute, c.containers) {
			if err := dumpStacks(c.out + ".stacks.txt"); err != nil {
				rec.err("concurrency.stacks", err)
			}
			return fmt.Errorf("%d pods attaching at once stalled; goroutine stacks in %s.stacks.txt", n, c.out)
		}
	}
	rec.err("gc.result", b.gc(ctx, s))
	return nil
}
