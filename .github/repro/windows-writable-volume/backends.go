//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Microsoft/go-winio/pkg/guid"
	"github.com/Microsoft/go-winio/vhd"
	"github.com/Microsoft/hcsshim"
	"github.com/Microsoft/hcsshim/computestorage"
	"github.com/Microsoft/hcsshim/pkg/cimfs"
	ocicim "github.com/Microsoft/hcsshim/pkg/ociwclayer/cim"
	"golang.org/x/sys/windows"
)

// pod is one per-pod writable view of the image.
type pod struct {
	name    string
	dir     string
	root    string // \\?\Volume{...}\ holding the image contents
	volume  string // the volume that takes the pod's writes
	backing string // the host file that holds the pod's writes
	disk    *attachedDisk
	mount   string
	// layerFolder and layers start a process-isolated container on root.
	layerFolder string
	layers      []hcsshim.Layer
	ctr         hcsshim.Container
}

func (p *pod) file() string { return p.root + dataDir + `\` + dataFile }

type progressKey struct{}

// progress records the phase a pod is in, for the concurrency watchdog.
func progress(ctx context.Context, name string) {
	if v, ok := ctx.Value(progressKey{}).(*atomic.Value); ok {
		v.Store(name)
	}
}

type phase struct {
	name string
	d    time.Duration
}

type backend interface {
	prepare(ctx context.Context, s *session) error
	newPod(ctx context.Context, name string) (*pod, []phase, error)
	removePod(ctx context.Context, p *pod) ([]phase, error)
	rebootSim(ctx context.Context, s *session) error
	gc(ctx context.Context, s *session) error
}

// vhdxBackend gives each pod a VHDX over one base VHDX that holds the
// flattened image: a differencing child, or with clone a block clone of the
// whole base file on a ReFS host volume.
type vhdxBackend struct {
	dir     string
	guestFS string
	clone   bool
	// chain keeps one differencing VHDX per image layer, each over the one
	// below, instead of one base VHDX holding the flattened image.
	chain bool
	layer string
	size  int64
	base  string
	child string
}

func (b *vhdxBackend) prepare(ctx context.Context, s *session) error {
	b.base = filepath.Join(b.dir, "image", "base.vhdx")
	if err := os.MkdirAll(filepath.Dir(b.base), 0o755); err != nil {
		return err
	}
	nano := layerSource{"nanoserver", func() (io.ReadCloser, error) { return openGzip(b.layer) }}
	data := layerSource{"data", func() (io.ReadCloser, error) { return dataLayer(b.size), nil }}
	if !b.chain {
		return buildBaseVHDX(s.rec, "prepare.base_vhdx", b.base, b.guestFS, []layerSource{nano, data})
	}
	total := now()
	if err := buildBaseVHDX(s.rec, "prepare.layer_vhdx.nanoserver", b.base, b.guestFS, []layerSource{nano}); err != nil {
		return err
	}
	top := filepath.Join(b.dir, "image", "data.vhdx")
	if err := buildChildVHDX(s.rec, "prepare.layer_vhdx.data", top, b.base, []layerSource{data}); err != nil {
		return err
	}
	s.rec.ms("prepare.layer_vhdx.total", since(total))
	s.rec.set("prepare.layer_vhdx.file_bytes", dirBytes(filepath.Join(b.dir, "image")))
	b.base = top
	return nil
}

func (b *vhdxBackend) newPod(ctx context.Context, name string) (*pod, []phase, error) {
	return b.newPodFlags(ctx, name, 0)
}

func (b *vhdxBackend) newPodFlags(ctx context.Context, name string, flags vhd.AttachVirtualDiskFlag) (*pod, []phase, error) {
	p := &pod{name: name, dir: filepath.Join(b.dir, "pods", name)}
	if err := os.MkdirAll(p.dir, 0o755); err != nil {
		return nil, nil, err
	}
	child := b.child
	if child == "" {
		child = "volume.vhdx"
	}
	p.backing = filepath.Join(p.dir, child)
	var phases []phase
	t := now()
	if b.clone {
		progress(ctx, "clone_file")
		if err := cloneFile(b.base, p.backing); err != nil {
			return nil, phases, err
		}
		phases = append(phases, phase{"clone_file", since(t)})
		if err := clearReadOnly(p.backing); err != nil {
			return nil, phases, err
		}
		g, err := guid.NewV4()
		if err != nil {
			return nil, phases, err
		}
		t = now()
		progress(ctx, "set_disk_id")
		if err := vhd.SetVirtualDiskIdentifier(p.backing, g); err != nil {
			return nil, phases, err
		}
		phases = append(phases, phase{"set_disk_id", since(t)})
	} else {
		progress(ctx, "create_child")
		if err := vhd.CreateDiffVhd(p.backing, b.base, 1); err != nil {
			return nil, phases, err
		}
		phases = append(phases, phase{"create_child", since(t)})
	}
	a, err := attachDiskCtx(ctx, p.backing, flags, true)
	if err != nil {
		return nil, phases, err
	}
	phases = append(phases, phase{"open", a.open}, phase{"attach", a.attach}, phase{"volume_path", a.locate})
	p.disk, p.root, p.volume = a, a.volume, a.volume
	p.mount = filepath.Join(p.dir, "mnt")
	t = now()
	progress(ctx, "mount_dir")
	if err := setMountPoint(p.mount, a.volume); err != nil {
		a.detach()
		return nil, phases, fmt.Errorf("mount %s at %s: %w", a.volume, p.mount, err)
	}
	phases = append(phases, phase{"mount_dir", since(t)})
	return p, phases, nil
}

func (b *vhdxBackend) removePod(ctx context.Context, p *pod) ([]phase, error) {
	var phases []phase
	t := now()
	if err := deleteMountPoint(p.mount); err != nil {
		return phases, err
	}
	phases = append(phases, phase{"unmount_dir", since(t)})
	t = now()
	if err := p.disk.detach(); err != nil {
		return phases, err
	}
	phases = append(phases, phase{"detach", since(t)})
	t = now()
	if err := os.Remove(p.backing); err != nil {
		return phases, err
	}
	phases = append(phases, phase{"delete", since(t)})
	return phases, os.RemoveAll(p.dir)
}

func (b *vhdxBackend) rebootSim(ctx context.Context, s *session) error {
	rec := s.rec
	// Without ATTACH_VIRTUAL_DISK_FLAG_PERMANENT_LIFETIME, closing the last
	// handle detaches the disk.
	pa, _, err := b.newPodFlags(ctx, "reboot-a", 0)
	if err != nil {
		return err
	}
	deleteMountPoint(pa.mount)
	syscall.CloseHandle(pa.disk.handle)
	_, statErr := os.Stat(pa.root)
	rec.set("reboot.handle_close.volume_gone", statErr != nil)
	rec.err("reboot.handle_close.detach_again", detachPath(pa.backing))
	os.RemoveAll(pa.dir)

	// With it, the disk outlives the handle. Detach it without any cleanup, as
	// a host restart would, and attach the same child again.
	p, _, err := b.newPodFlags(ctx, "reboot-b", vhd.AttachVirtualDiskFlagPermanentLifetime)
	if err != nil {
		return err
	}
	if err := os.WriteFile(p.root+"marker.txt", []byte("before restart"), 0o644); err != nil {
		return err
	}
	if err := s.partialWrite("reboot.write", p, p.file(), 768<<20, 9); err != nil {
		return err
	}
	written, err := readAt(p.file(), 768<<20, 4096)
	if err != nil {
		return err
	}
	syscall.CloseHandle(p.disk.handle)
	_, statErr = os.Stat(p.root)
	rec.set("reboot.permanent.volume_survives_handle_close", statErr == nil)
	t := now()
	derr := detachPath(p.backing)
	rec.err("reboot.permanent.detach_from_new_handle", derr)
	rec.ms("reboot.permanent.detach", since(t))
	_, statErr = os.Stat(p.root)
	rec.set("reboot.permanent.volume_gone_after_detach", statErr != nil)
	_, dirErr := os.ReadDir(p.mount)
	rec.set("reboot.mount_dir_while_detached", fmt.Sprint(dirErr))
	t = now()
	a, err := attachDisk(p.backing, vhd.AttachVirtualDiskFlagPermanentLifetime, true)
	if err != nil {
		rec.err("reboot.reattach", err)
		return err
	}
	rec.ms("reboot.reattach", since(t))
	rec.set("reboot.reattach.same_volume_guid", a.volume == p.root)
	m, err := os.ReadFile(a.volume + "marker.txt")
	rec.set("reboot.reattach.marker", fmt.Sprintf("%q %v", m, err))
	got, err := readAt(a.volume+dataDir+`\`+dataFile, 768<<20, 4096)
	rec.set("reboot.reattach.partial_write_kept", err == nil && bytes.Equal(got, written))
	_, dirErr = os.ReadDir(p.mount)
	rec.set("reboot.reattach.mount_dir_resolves", dirErr == nil)
	deleteMountPoint(p.mount)
	a.detach()
	return os.RemoveAll(p.dir)
}

func (b *vhdxBackend) gc(ctx context.Context, s *session) error {
	rec := s.rec
	p, _, err := b.newPod(ctx, "gc")
	if err != nil {
		return err
	}
	if err := clearReadOnly(b.base); err != nil {
		return err
	}
	rerr := s.reclaimed("gc.delete_base_while_pod_attached", func() error { return os.Remove(b.base) })
	rec.err("gc.delete_base_while_pod_attached.result", rerr)
	if _, err := os.Stat(b.base); err == nil {
		deleteMountPoint(p.mount)
		if err := p.disk.detach(); err != nil {
			return err
		}
		rec.err("gc.delete_base_with_detached_pod_file.result", s.reclaimed("gc.delete_base_with_detached_pod_file", func() error { return os.Remove(b.base) }))
		_, aerr := attachDisk(p.backing, 0, true)
		rec.err("gc.attach_pod_after_base_deleted", aerr)
	} else {
		// The pod's VHDX is a clone and does not depend on the base file.
		s.flushAll("")
		rec.set("gc.base_deleted_while_pod_attached", true)
		_, rerr := os.ReadFile(p.root + "Windows\\System32\\drivers\\etc\\hosts")
		rec.err("gc.pod_reads_after_base_deleted", rerr)
		deleteMountPoint(p.mount)
		if err := p.disk.detach(); err != nil {
			return err
		}
	}
	return s.reclaimed("gc.delete_last_pod_file", func() error { return os.Remove(p.backing) })
}

// cimBackend is the production path: forked layer CIMs, and per pod a copy
// of the snapshotter's blank.vhdx scratch mounted by MountScratch (CIM mount,
// ActivateLayer, UnionFS over the CIM's Files).
type cimBackend struct {
	dir      string
	layer    string
	size     int64
	baseCim  string
	dataCim  string
	template string
}

func (b *cimBackend) prepare(ctx context.Context, s *session) error {
	rec := s.rec
	layers := filepath.Join(b.dir, "image", "layers")
	cims := filepath.Join(b.dir, "image", "cims")
	if err := os.MkdirAll(cims, 0o755); err != nil {
		return err
	}
	b.baseCim = filepath.Join(cims, "base.cim")
	b.dataCim = filepath.Join(cims, "data.cim")
	total := now()
	t := now()
	r, err := openGzip(b.layer)
	if err != nil {
		return err
	}
	_, err = ocicim.ImportCimLayerFromTar(ctx, r, filepath.Join(layers, "base"), b.baseCim, nil, nil)
	r.Close()
	if err != nil {
		return fmt.Errorf("import the base layer CIM: %w", err)
	}
	rec.ms("prepare.cim.import.nanoserver", since(t))
	t = now()
	dr := dataLayer(b.size)
	_, err = ocicim.ImportCimLayerFromTar(ctx, dr, filepath.Join(layers, "data"), b.dataCim, []string{filepath.Join(layers, "base")}, []string{b.baseCim})
	dr.Close()
	if err != nil {
		return fmt.Errorf("import the data layer CIM: %w", err)
	}
	rec.ms("prepare.cim.import.data", since(t))
	rec.ms("prepare.cim.total", since(total))
	rec.set("prepare.cim.file_bytes", dirBytes(filepath.Join(b.dir, "image")))

	t = now()
	if b.template, err = cimScratchTemplate(ctx, filepath.Join(b.dir, "scratch")); err != nil {
		return err
	}
	rec.ms("prepare.scratch_template_once_per_node", since(t))
	rec.set("prepare.scratch_template.file_bytes", fileSize(b.template))
	if sz, err := virtualDiskSize(b.template); err == nil {
		rec.set("prepare.scratch_template.vhdx", sz)
	}
	return nil
}

// cimScratchTemplate makes the cimfs snapshotter's one-time scratch
// template in dir, as it makes it.
func cimScratchTemplate(ctx context.Context, dir string) (string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	baseVHD := filepath.Join(dir, "blank-base.vhdx")
	template := filepath.Join(dir, "blank.vhdx")
	h, err := vhd.CreateVirtualDisk(baseVHD, vhd.VirtualDiskAccessNone, vhd.CreateVirtualDiskFlagNone,
		&vhd.CreateVirtualDiskParameters{Version: 2, Version2: vhd.CreateVersion2{MaximumSize: 10 << 30, BlockSizeInBytes: 1 << 20}})
	if err != nil {
		return "", err
	}
	err = computestorage.FormatWritableLayerVhd(ctx, windows.Handle(h))
	syscall.CloseHandle(h)
	if err != nil {
		return "", err
	}
	if err := vhd.CreateDiffVhd(template, baseVHD, 1<<20); err != nil {
		return "", err
	}
	return template, nil
}

func (b *cimBackend) newPod(ctx context.Context, name string) (*pod, []phase, error) {
	p := &pod{name: name, dir: filepath.Join(b.dir, "pods", name)}
	if err := os.MkdirAll(p.dir, 0o755); err != nil {
		return nil, nil, err
	}
	p.backing = filepath.Join(p.dir, "sandbox.vhdx")
	p.mount = filepath.Join(p.dir, "mnt")
	var phases []phase
	t := now()
	progress(ctx, "copy_scratch")
	if err := copyFile(b.template, p.backing); err != nil {
		return nil, phases, err
	}
	phases = append(phases, phase{"copy_scratch", since(t)})
	t = now()
	progress(ctx, "mount_scratch")
	root, err := ocicim.MountScratch(ctx, p.dir, b.dataCim, p.mount)
	if err != nil {
		return nil, phases, err
	}
	phases = append(phases, phase{"mount_scratch", since(t)})
	p.root, p.volume = root, root
	raw, err := os.ReadFile(p.mount + ":hcsshim.cim-mount")
	if err != nil {
		return nil, phases, err
	}
	var m cimMountRecord
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, phases, err
	}
	p.layerFolder = p.dir
	p.layers = []hcsshim.Layer{{ID: strings.TrimSuffix(strings.TrimPrefix(m.Volume, `\\?\Volume{`), `}\`), Path: m.Volume}}
	return p, phases, nil
}

func (b *cimBackend) removePod(ctx context.Context, p *pod) ([]phase, error) {
	var phases []phase
	t := now()
	if err := ocicim.Unmount(ctx, p.mount); err != nil {
		return phases, err
	}
	phases = append(phases, phase{"unmount", since(t)})
	t = now()
	if err := os.RemoveAll(p.dir); err != nil {
		return phases, err
	}
	phases = append(phases, phase{"delete", since(t)})
	return phases, nil
}

type cimMountRecord struct {
	Volume       string `json:"volume"`
	Scratch      string `json:"scratch"`
	ScratchMount string `json:"scratchMount"`
}

func (b *cimBackend) rebootSim(ctx context.Context, s *session) error {
	rec := s.rec
	p, _, err := b.newPod(ctx, "reboot")
	if err != nil {
		return err
	}
	if err := os.WriteFile(p.root+"marker.txt", []byte("before restart"), 0o644); err != nil {
		return err
	}
	if err := s.partialWrite("reboot.write", p, p.file(), 768<<20, 9); err != nil {
		return err
	}
	written, err := readAt(p.file(), 768<<20, 4096)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(p.mount + ":hcsshim.cim-mount")
	if err != nil {
		return err
	}
	var r cimMountRecord
	if err := json.Unmarshal(raw, &r); err != nil {
		return err
	}
	// Take the volumes down without the cleanup Unmount does, as a host
	// restart would.
	t := now()
	rec.err("reboot.detach_unionfs", computestorage.DetachOverlayFilter(ctx, r.ScratchMount, "UnionFS"))
	rec.err("reboot.deactivate_scratch", hcsshim.DeactivateLayer(hcsshim.DriverInfo{HomeDir: filepath.Dir(r.Scratch)}, filepath.Base(r.Scratch)))
	rec.err("reboot.unmount_cim", cimfs.Unmount(r.Volume))
	rec.ms("reboot.teardown_without_cleanup", since(t))
	_, statErr := os.Stat(p.root)
	rec.set("reboot.volume_gone", statErr != nil)
	t = now()
	rec.err("reboot.unmount_record", ocicim.Unmount(ctx, p.mount))
	root, err := ocicim.MountScratch(ctx, p.dir, b.dataCim, p.mount)
	if err != nil {
		rec.err("reboot.reattach", err)
		return err
	}
	rec.ms("reboot.reattach", since(t))
	m, err := os.ReadFile(root + "marker.txt")
	rec.set("reboot.reattach.marker", fmt.Sprintf("%q %v", m, err))
	got, err := readAt(root+dataDir+`\`+dataFile, 768<<20, 4096)
	rec.set("reboot.reattach.partial_write_kept", err == nil && bytes.Equal(got, written))
	_, err = b.removePod(ctx, p)
	return err
}

func (b *cimBackend) gc(ctx context.Context, s *session) error {
	rec := s.rec
	p, _, err := b.newPod(ctx, "gc")
	if err != nil {
		return err
	}
	rec.err("gc.destroy_cim_while_pod_mounted", tryDestroy(ctx, b.dataCim))
	if _, err := b.removePod(ctx, p); err != nil {
		return err
	}
	rec.err("gc.delete_image.result", s.reclaimed("gc.delete_image", func() error {
		return errors.Join(cimfs.DestroyCim(ctx, b.dataCim), cimfs.DestroyCim(ctx, b.baseCim), os.RemoveAll(filepath.Join(b.dir, "image")))
	}))
	return nil
}

func tryDestroy(ctx context.Context, cim string) error {
	if _, err := os.Stat(cim); err != nil {
		return err
	}
	if err := cimfs.DestroyCim(ctx, cim); err != nil {
		return err
	}
	if _, err := os.Stat(cim); err != nil {
		return errors.New("destroyed while mounted")
	}
	return errors.New("DestroyCim returned nil and the CIM is still there")
}

func dirBytes(dir string) int64 {
	var n int64
	filepath.WalkDir(dir, func(_ string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if fi, err := d.Info(); err == nil {
				n += fi.Size()
			}
		}
		return nil
	})
	return n
}

// concurrencyPrefix prefixes the keys concurrency records.
var concurrencyPrefix string

// mountAllBeforeCreate holds every container create until every pod is
// mounted, so no create overlaps a mount.
var mountAllBeforeCreate bool

// concurrency creates n pods at once from one image, checks each reads the
// image, and then removes them all at once.
func concurrency(ctx context.Context, s *session, b backend, n int, stall time.Duration, containers bool) bool {
	key := fmt.Sprintf("%sconcurrency.%d", concurrencyPrefix, n)
	type res struct {
		p      *pod
		phases []phase
		total  time.Duration
		err    error
	}
	out := make([]res, n)
	state := make([]atomic.Value, n)
	finished := make([]atomic.Bool, n)
	want := dataPrefix(4096)
	start := make(chan struct{})
	var wg, mounted sync.WaitGroup
	gate := mountAllBeforeCreate
	if gate {
		mounted.Add(n)
	}
	for i := range n {
		state[i].Store("waiting")
		wg.Go(func() {
			<-start
			pctx := context.WithValue(ctx, progressKey{}, &state[i])
			t := now()
			p, ph, err := b.newPod(pctx, fmt.Sprintf("c%d-%03d", n, i))
			if err == nil {
				progress(pctx, "read_check")
				var got []byte
				if got, err = readAt(p.file(), 0, 4096); err == nil && !bytes.Equal(got, want) {
					err = errors.New("image file contents differ")
				}
			}
			if gate {
				mounted.Done()
			}
			if err == nil {
				if containers && p.layers != nil && gate {
					t := now()
					progress(pctx, "wait_all_mounted")
					mounted.Wait()
					ph = append(ph, phase{"wait_all_mounted", since(t)})
				}
				if containers && p.layers != nil {
					var cph []phase
					cph, err = startContainer(pctx, p)
					ph = append(ph, cph...)
				}
			}
			out[i] = res{p, ph, since(t), err}
			finished[i].Store(true)
		})
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	t := now()
	if gate {
		go func() {
			mounted.Wait()
			s.rec.ms(key+".all_mounted_wall", since(t))
		}()
	}
	close(start)
	stalled := false
	select {
	case <-done:
	case <-time.After(stall):
		stalled = true
	}
	s.rec.ms(key+".create_wall", since(t))
	phases := map[string][]time.Duration{}
	var totals []time.Duration
	failures := map[string]int{}
	volumes := map[string]bool{}
	stuck := map[string]int{}
	ok := 0
	for i := range out {
		if !finished[i].Load() {
			stuck[state[i].Load().(string)]++
			continue
		}
		r := out[i]
		for _, ph := range r.phases {
			phases[ph.name] = append(phases[ph.name], ph.d)
		}
		if r.err != nil {
			failures[r.err.Error()]++
			continue
		}
		ok++
		totals = append(totals, r.total)
		volumes[strings.ToLower(r.p.root)] = true
	}
	s.rec.set(key+".ok", ok)
	s.rec.set(key+".distinct_volumes", len(volumes))
	s.rec.set(key+".failures", failures)
	if stalled {
		s.rec.set(key+".stalled_after_ms", ms(stall))
		s.rec.set(key+".stuck_in_phase", stuck)
	}
	s.rec.set(key+".per_pod_total", summarize(totals))
	for name, ds := range phases {
		s.rec.set(key+".phase."+name, summarize(ds))
	}
	if stalled {
		return false
	}
	var rwg sync.WaitGroup
	rphases := map[string][]time.Duration{}
	rfail := map[string]int{}
	var mu sync.Mutex
	t = now()
	for _, r := range out {
		if r.p == nil {
			continue
		}
		rwg.Go(func() {
			var ph []phase
			if r.p.ctr != nil {
				t := now()
				stopContainer(r.p)
				ph = append(ph, phase{"container_stop", since(t)})
			}
			rph, err := b.removePod(ctx, r.p)
			ph = append(ph, rph...)
			mu.Lock()
			defer mu.Unlock()
			for _, x := range ph {
				rphases[x.name] = append(rphases[x.name], x.d)
			}
			if err != nil {
				rfail[err.Error()]++
			}
		})
	}
	rwg.Wait()
	s.rec.ms(key+".remove_wall", since(t))
	s.rec.set(key+".remove_failures", rfail)
	for name, ds := range rphases {
		s.rec.set(key+".remove_phase."+name, summarize(ds))
	}
	return true
}
