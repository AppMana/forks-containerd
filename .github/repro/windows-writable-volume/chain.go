//go:build windows

package main

import (
	"archive/tar"
	"bytes"
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/Microsoft/go-winio/vhd"
	"github.com/Microsoft/hcsshim"
	"github.com/Microsoft/hcsshim/computestorage"
	"github.com/Microsoft/hcsshim/pkg/cimfs"
	"github.com/Microsoft/hcsshim/pkg/ociwclayer"
	ocicim "github.com/Microsoft/hcsshim/pkg/ociwclayer/cim"
	"golang.org/x/sys/windows"
)

// Each synthetic layer above the base adds chainFiles files of chainFileSize
// random bytes in its own directory, deletes the first file of the layer
// below through a whiteout, and carries the five delta registry hives.
const (
	chainFiles    = 8
	chainFileSize = 4 << 20
	benchKey      = `AppManaBench`
)

var (
	modoffreg        = windows.NewLazySystemDLL("offreg.dll")
	procORCreateHive = modoffreg.NewProc("ORCreateHive")
	procOROpenHive   = modoffreg.NewProc("OROpenHive")
	procORCloseHive  = modoffreg.NewProc("ORCloseHive")
	procORCreateKey  = modoffreg.NewProc("ORCreateKey")
	procORCloseKey   = modoffreg.NewProc("ORCloseKey")
	procORSetValue   = modoffreg.NewProc("ORSetValue")
	procORMergeHives = modoffreg.NewProc("ORMergeHives")
	procORSaveHive   = modoffreg.NewProc("ORSaveHive")
)

// chainHives are the hives as the CIM layer writer names them: the file under
// Files\Windows\System32\config, the merged base hive and the layer's delta.
var chainHives = []struct{ config, base, delta string }{
	{"SYSTEM", "SYSTEM_BASE", "SYSTEM_DELTA"},
	{"SOFTWARE", "SOFTWARE_BASE", "SOFTWARE_DELTA"},
	{"SAM", "SAM_BASE", "SAM_DELTA"},
	{"SECURITY", "SECURITY_BASE", "SECURITY_DELTA"},
	{"DEFAULT", "DEFAULTUSER_BASE", "DEFAULTUSER_DELTA"},
}

type orKey uintptr

func orCall(p *windows.LazyProc, args ...uintptr) error {
	r, _, _ := p.Call(args...)
	if r != 0 {
		return fmt.Errorf("%s: %w", p.Name, syscall.Errno(r))
	}
	return nil
}

func utf16Ptr(s string) uintptr { return uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(s))) }

func saveHive(h orKey, path string) error {
	v := windows.RtlGetVersion()
	os.Remove(path)
	return orCall(procORSaveHive, uintptr(h), utf16Ptr(path), uintptr(v.MajorVersion), uintptr(v.MinorVersion))
}

// writeDeltaHive saves an empty hive, or one holding key with a value.
func writeDeltaHive(path, key string) error {
	var h orKey
	if err := orCall(procORCreateHive, uintptr(unsafe.Pointer(&h))); err != nil {
		return err
	}
	defer orCall(procORCloseHive, uintptr(h))
	if key != "" {
		// ORCreateKey creates one level, so each parent key is created first.
		k := h
		for _, part := range strings.Split(key, `\`) {
			var sub orKey
			var disp uint32
			if err := orCall(procORCreateKey, uintptr(k), utf16Ptr(part), 0, 0, 0, uintptr(unsafe.Pointer(&sub)), uintptr(unsafe.Pointer(&disp))); err != nil {
				return err
			}
			if k != h {
				orCall(procORCloseKey, uintptr(k))
			}
			k = sub
		}
		v, _ := windows.UTF16FromString(key)
		err := orCall(procORSetValue, uintptr(k), utf16Ptr("layer"), windows.REG_SZ, uintptr(unsafe.Pointer(&v[0])), uintptr(len(v)*2))
		orCall(procORCloseKey, uintptr(k))
		if err != nil {
			return err
		}
	}
	return saveHive(h, path)
}

// mergeHives merges hives in order, the base first and then each layer's
// delta, with ORMergeHives as the CIM layer writer does, and saves the result.
func mergeHives(paths []string, out string) error {
	if len(paths) == 1 {
		os.Remove(out)
		return copyFile(paths[0], out)
	}
	hs := make([]orKey, 0, len(paths))
	defer func() {
		for _, h := range hs {
			orCall(procORCloseHive, uintptr(h))
		}
	}()
	for _, p := range paths {
		var h orKey
		if err := orCall(procOROpenHive, utf16Ptr(p), uintptr(unsafe.Pointer(&h))); err != nil {
			return fmt.Errorf("open %s: %w", p, err)
		}
		hs = append(hs, h)
	}
	var m orKey
	if err := orCall(procORMergeHives, uintptr(unsafe.Pointer(&hs[0])), uintptr(len(hs)), uintptr(unsafe.Pointer(&m))); err != nil {
		return err
	}
	defer orCall(procORCloseHive, uintptr(m))
	return saveHive(m, out)
}

// synthLayer is the tar of layer name over prev, its delta hives read from
// hives.
func synthLayer(name, prev, hives string) io.ReadCloser {
	return synthLayerData(name, prev, hives, 0)
}

// synthLayerData is synthLayer that, with dataSize above zero, also carries
// Files/data/blob.bin, dataSize bytes of the image's random data stream.
func synthLayerData(name, prev, hives string, dataSize int64) io.ReadCloser {
	pr, pw := io.Pipe()
	go func() {
		pw.CloseWithError(func() error {
			mt := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
			tw := tar.NewWriter(pw)
			dir := func(n string) error {
				return tw.WriteHeader(&tar.Header{Name: n, Typeflag: tar.TypeDir, Mode: 0o755, ModTime: mt, Format: tar.FormatPAX})
			}
			file := func(n string, size int64, r io.Reader) error {
				if err := tw.WriteHeader(&tar.Header{Name: n, Typeflag: tar.TypeReg, Size: size, Mode: 0o644, ModTime: mt, Format: tar.FormatPAX}); err != nil {
					return err
				}
				_, err := io.CopyN(tw, r, size)
				return err
			}
			if err := dir("Files/"); err != nil {
				return err
			}
			if err := dir("Files/" + name + "/"); err != nil {
				return err
			}
			var seed [32]byte
			copy(seed[:], name)
			rng := rand.NewChaCha8(seed)
			for i := range chainFiles {
				if err := file(fmt.Sprintf("Files/%s/f%d", name, i), chainFileSize, rng); err != nil {
					return err
				}
			}
			if dataSize > 0 {
				if err := dir("Files/" + dataDir + "/"); err != nil {
					return err
				}
				if err := file("Files/"+dataDir+"/"+dataFile, dataSize, rand.NewChaCha8(dataSeed)); err != nil {
					return err
				}
			}
			if prev != "" {
				if err := file("Files/"+prev+"/.wh.f0", 0, nil); err != nil {
					return err
				}
			}
			if err := dir("Hives/"); err != nil {
				return err
			}
			for _, hv := range chainHives {
				b, err := os.ReadFile(filepath.Join(hives, hv.delta))
				if err != nil {
					return err
				}
				if err := file("Hives/"+hv.delta, int64(len(b)), bytes.NewReader(b)); err != nil {
					return err
				}
			}
			return tw.Close()
		}())
	}()
	return pr
}

// chainImage is an image: its layers bottom first.
type chainImage struct {
	name   string
	layers []string
}

type chainRun struct {
	ctx      context.Context
	s        *session
	c        config
	dir      string
	parent   map[string]string
	deltas   string
	imgA     chainImage
	imgB     chainImage
	order    []string // every distinct layer in unpack order
	vhdx     map[string]string
	hives    map[string]string
	stubs    map[string][]hcsshim.Layer
	stubDirs map[string]string
	// onlyA unpacks image A alone and keeps its CIM and legacy stores, whose
	// tops are cimTop and legacyChain (highest first), for containers.
	onlyA       bool
	cimTop      string
	legacyChain []string
}

func (r *chainRun) layerTar(name string) io.ReadCloser {
	if r.parent[name] == "" {
		return baseWithData(r.c.layer, r.c.size)
	}
	return synthLayer(name, r.parent[name], filepath.Join(r.deltas, name))
}

// parents are the layers under name, the closest first.
func (r *chainRun) parents(name string) []string {
	var out []string
	for p := r.parent[name]; p != ""; p = r.parent[p] {
		out = append(out, p)
	}
	return out
}

// runChain measures an image store that keeps every image layer as a
// differencing VHDX over the VHDX of the layer below, against forked CIMs and
// legacy layer folders on the same two images, which share their bottom five
// layers.
func runChain(ctx context.Context, c config, rec *recorder) error {
	r, err := newChainRun(ctx, c, rec)
	if err != nil {
		return err
	}
	r.cimStore()
	r.legacyStore()
	if err := r.vhdxStore(); err != nil {
		return err
	}
	for _, img := range []chainImage{r.imgA, r.imgB} {
		if err := r.buildStub(img); err != nil {
			rec.err("chain.stub."+img.name, err)
		}
	}
	for _, d := range []int{1, 5, 10, 20} {
		if err := r.depth(d); err != nil {
			rec.err(fmt.Sprintf("chain.depth_%d.error", d), err)
		}
	}
	for _, img := range []chainImage{r.imgA, r.imgB} {
		r.container(img)
	}
	top := r.vhdx[r.imgA.layers[len(r.imgA.layers)-1]]
	if !concurrency(ctx, r.s, &vhdxBackend{dir: filepath.Join(r.dir, "conc-volume"), guestFS: "NTFS", base: top}, 256, 10*time.Minute, false) {
		return fmt.Errorf("256 volume pods over the 20 layer chain stalled")
	}
	if stub, ok := r.stubs[r.imgA.name]; ok {
		for _, attach := range []string{"unionfs_api", "wcifs_api_files", "prepare_layer"} {
			cb := &chainRootfsBackend{dir: filepath.Join(r.dir, "conc-rootfs-"+attach), top: top, layers: stub, attach: attach}
			concurrencyPrefix = "rootfs_" + attach + "."
			ok := concurrency(ctx, r.s, cb, 256, 10*time.Minute, true)
			concurrencyPrefix = ""
			if !ok {
				return fmt.Errorf("256 containers over the 20 layer chain stalled")
			}
		}
	}
	rec.err("chain.gc.result", r.gc())
	return nil
}

// newChainRun lays out images A and B and writes every layer's delta hives.
func newChainRun(ctx context.Context, c config, rec *recorder) (*chainRun, error) {
	host, err := setup(c, rec, "NTFS")
	if err != nil {
		return nil, err
	}
	r := &chainRun{ctx: ctx, s: &session{rec: rec, host: host, readTime: c.readTime}, c: c, dir: host.dir,
		parent: map[string]string{}, vhdx: map[string]string{}, hives: map[string]string{},
		stubs: map[string][]hcsshim.Layer{}, stubDirs: map[string]string{}}
	r.imgA.name, r.imgB.name = "a", "b"
	for i := range 20 {
		r.imgA.layers = append(r.imgA.layers, fmt.Sprintf("a%02d", i))
	}
	r.imgB.layers = append(r.imgB.layers, r.imgA.layers[:5]...)
	for i := 5; i < 10; i++ {
		r.imgB.layers = append(r.imgB.layers, fmt.Sprintf("b%02d", i))
	}
	for _, img := range []chainImage{r.imgA, r.imgB} {
		for i, l := range img.layers {
			if _, seen := r.parent[l]; seen {
				continue
			}
			if i > 0 {
				r.parent[l] = img.layers[i-1]
			} else {
				r.parent[l] = ""
			}
			r.order = append(r.order, l)
		}
	}
	rec.set("chain.layer_payload_bytes", chainFiles*chainFileSize)
	rec.set("chain.image_a.depth", len(r.imgA.layers))
	rec.set("chain.image_b.depth", len(r.imgB.layers))
	rec.set("chain.image_b.shared_with_a", 5)

	r.deltas = filepath.Join(r.dir, "deltas")
	for _, l := range r.order {
		if r.parent[l] == "" {
			continue
		}
		d := filepath.Join(r.deltas, l)
		if err := os.MkdirAll(d, 0o755); err != nil {
			return nil, err
		}
		for _, hv := range chainHives {
			key := ""
			if hv.config == "SOFTWARE" {
				key = benchKey + `\` + l
			}
			if err := writeDeltaHive(filepath.Join(d, hv.delta), key); err != nil {
				return nil, fmt.Errorf("delta hive %s of %s: %w", hv.delta, l, err)
			}
		}
	}
	rec.set("chain.delta_hives_bytes_per_layer", dirBytes(filepath.Join(r.deltas, "a01")))
	return r, nil
}

// vhdxStore unpacks every layer into its own VHDX: the base into a new
// formatted VHDX, each other layer into a differencing VHDX over its parent's.
// The layer's delta hives go next to it, and the base's hives are copied out
// of Files\Windows\System32\config as the CIM layer writer links them.
func (r *chainRun) vhdxStore() error {
	rec := r.s.rec
	store := filepath.Join(r.dir, "vhdx")
	if err := os.MkdirAll(store, 0o755); err != nil {
		return err
	}
	unpack := func(key string, layers []string) error {
		return r.s.measured(key, "", "", func() error {
			for _, l := range layers {
				path := filepath.Join(store, l+".vhdx")
				hives := filepath.Join(store, l+".hives")
				if err := os.MkdirAll(hives, 0o755); err != nil {
					return err
				}
				src := r.layerTar(l)
				err := buildLayerVHDX(rec, "chain.vhdx.layer."+l, path, r.vhdx[r.parent[l]], src, hives, func(volume string) error {
					if r.parent[l] != "" {
						return nil
					}
					for _, hv := range chainHives {
						if err := copyFile(volume+`Windows\System32\config\`+hv.config, filepath.Join(hives, hv.base)); err != nil {
							return err
						}
					}
					return nil
				})
				src.Close()
				if err != nil {
					return fmt.Errorf("layer %s: %w", l, err)
				}
				r.vhdx[l], r.hives[l] = path, hives
			}
			return nil
		})
	}
	if err := unpack("chain.vhdx.unpack_a", r.imgA.layers); err != nil {
		return err
	}
	rec.set("chain.vhdx.store_bytes_a", dirBytes(store))
	if r.onlyA {
		return nil
	}
	if err := unpack("chain.vhdx.unpack_b_unshared", r.imgB.layers[5:]); err != nil {
		return err
	}
	rec.set("chain.vhdx.store_bytes_a_and_b", dirBytes(store))
	return nil
}

func (r *chainRun) cimStore() {
	rec := r.s.rec
	store := filepath.Join(r.dir, "cim")
	layers, cims := filepath.Join(store, "layers"), filepath.Join(store, "cims")
	if err := os.MkdirAll(cims, 0o755); err != nil {
		rec.err("chain.cim.error", err)
		return
	}
	unpack := func(key string, ls []string) error {
		return r.s.measured(key, "", "", func() error {
			for _, l := range ls {
				var parentLayers, parentCims []string
				for _, p := range r.parents(l) {
					parentLayers = append(parentLayers, filepath.Join(layers, p))
					parentCims = append(parentCims, filepath.Join(cims, p+".cim"))
				}
				t := now()
				src := r.layerTar(l)
				_, err := ocicim.ImportCimLayerFromTar(r.ctx, src, filepath.Join(layers, l), filepath.Join(cims, l+".cim"), parentLayers, parentCims)
				src.Close()
				if err != nil {
					return fmt.Errorf("layer %s: %w", l, err)
				}
				rec.ms("chain.cim.layer."+l, since(t))
			}
			return nil
		})
	}
	if err := unpack("chain.cim.unpack_a", r.imgA.layers); err != nil {
		rec.err("chain.cim.error", err)
		return
	}
	rec.set("chain.cim.store_bytes_a", dirBytes(store))
	if r.onlyA {
		r.cimTop = filepath.Join(cims, r.imgA.layers[len(r.imgA.layers)-1]+".cim")
		return
	}
	if err := unpack("chain.cim.unpack_b_unshared", r.imgB.layers[5:]); err != nil {
		rec.err("chain.cim.error", err)
		return
	}
	rec.set("chain.cim.store_bytes_a_and_b", dirBytes(store))
	for _, l := range r.order {
		cimfs.DestroyCim(r.ctx, filepath.Join(cims, l+".cim"))
	}
	rec.err("chain.cim.remove", os.RemoveAll(store))
}

func (r *chainRun) legacyStore() {
	rec := r.s.rec
	store := filepath.Join(r.dir, "legacy")
	if err := os.MkdirAll(store, 0o755); err != nil {
		rec.err("chain.legacy.error", err)
		return
	}
	unpack := func(key string, ls []string) error {
		return r.s.measured(key, "", "", func() error {
			for _, l := range ls {
				var parents []string
				for _, p := range r.parents(l) {
					parents = append(parents, filepath.Join(store, p))
				}
				t := now()
				src := r.layerTar(l)
				_, err := ociwclayer.ImportLayerFromTar(r.ctx, src, filepath.Join(store, l), parents)
				src.Close()
				if err != nil {
					return fmt.Errorf("layer %s: %w", l, err)
				}
				rec.ms("chain.legacy.layer."+l, since(t))
			}
			return nil
		})
	}
	if err := unpack("chain.legacy.unpack_a", r.imgA.layers); err != nil {
		rec.err("chain.legacy.error", err)
	} else {
		rec.set("chain.legacy.store_bytes_a", dirBytes(store))
		if r.onlyA {
			for i := len(r.imgA.layers) - 1; i >= 0; i-- {
				r.legacyChain = append(r.legacyChain, filepath.Join(store, r.imgA.layers[i]))
			}
			return
		}
		if err := unpack("chain.legacy.unpack_b_unshared", r.imgB.layers[5:]); err != nil {
			rec.err("chain.legacy.error", err)
		} else {
			rec.set("chain.legacy.store_bytes_a_and_b", dirBytes(store))
		}
	}
	di := hcsshim.DriverInfo{HomeDir: store}
	for i := len(r.order) - 1; i >= 0; i-- {
		if _, err := os.Stat(filepath.Join(store, r.order[i])); err == nil {
			hcsshim.DestroyLayer(di, r.order[i])
		}
	}
	rec.err("chain.legacy.remove", os.RemoveAll(store))
}

// buildStub makes the image's one container layer: Hives holding the base
// hives merged with every layer's delta, the layout file the CIM layer
// writer writes, and an empty Files.
func (r *chainRun) buildStub(img chainImage) error {
	rec := r.s.rec
	dir := filepath.Join(r.dir, "stub", img.name)
	if err := os.MkdirAll(filepath.Join(dir, "Hives"), 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(dir, "Files"), 0o755); err != nil {
		return err
	}
	t := now()
	for _, hv := range chainHives {
		paths := []string{filepath.Join(r.hives[img.layers[0]], hv.base)}
		for _, l := range img.layers[1:] {
			paths = append(paths, filepath.Join(r.hives[l], hv.delta))
		}
		if err := mergeHives(paths, filepath.Join(dir, "Hives", hv.base)); err != nil {
			return fmt.Errorf("merge %s: %w", hv.base, err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "layout"), []byte("vhd-with-hives\n"), 0o644); err != nil {
		return err
	}
	rec.ms("chain.stub."+img.name+".build", since(t))
	rec.set("chain.stub."+img.name+".bytes", dirBytes(dir))
	id, err := hcsshim.NameToGuid("stub-" + img.name)
	if err != nil {
		return err
	}
	r.stubs[img.name] = []hcsshim.Layer{{ID: id.ToString(), Path: dir}}
	r.stubDirs[img.name] = dir
	return nil
}

// depth measures a volume pod over the top of image A's first d layers.
func (r *chainRun) depth(d int) error {
	rec := r.s.rec
	key := fmt.Sprintf("chain.depth_%d", d)
	top := r.imgA.layers[d-1]
	b := &vhdxBackend{dir: filepath.Join(r.dir, "depth", top), guestFS: "NTFS", base: r.vhdx[top]}
	var p *pod
	var phases []phase
	if err := r.s.measured(key+".pod_create", "", "", func() error {
		var err error
		p, phases, err = b.newPod(r.ctx, "pod")
		return err
	}); err != nil {
		return err
	}
	for _, ph := range phases {
		rec.ms(key+".pod_create.phase."+ph.name, ph.d)
	}
	got, err := readAt(p.file(), 0, 4096)
	if err != nil || !bytes.Equal(got, dataPrefix(4096)) {
		return fmt.Errorf("the base layer file does not read back: %v", err)
	}
	if d > 1 {
		_, err := os.Stat(p.root + top + `\f1`)
		rec.set(key+".top_layer_file_present", err == nil)
		_, err = os.Stat(p.root + r.parent[top] + `\f0`)
		rec.set(key+".whited_out_file_gone", os.IsNotExist(err))
	}
	if err := r.s.readTests(key+".read", p.file()); err != nil {
		return err
	}
	if err := r.s.partialWrite(key+".write.first_base_layer_file", p, p.file(), 1<<30, uint64(d)); err != nil {
		rec.err(key+".write.first_base_layer_file.error", err)
	}
	if d > 1 {
		if err := r.s.partialWrite(key+".write.first_top_layer_file", p, p.root+top+`\f1`, 1<<20, uint64(d)+100); err != nil {
			rec.err(key+".write.first_top_layer_file.error", err)
		}
	}
	rec.set(key+".pod_backing_bytes", fileSize(p.backing))
	_, err = b.removePod(r.ctx, p)
	return err
}

// container starts a process-isolated container whose sandbox.vhdx is a
// differencing VHDX over the image's top layer, with WCIFS and the stub.
func (r *chainRun) container(img chainImage) {
	rec := r.s.rec
	key := "chain.container_" + img.name
	stub, ok := r.stubs[img.name]
	if !ok {
		return
	}
	top := img.layers[len(img.layers)-1]
	home := filepath.Join(r.dir, "containers")
	folder := filepath.Join(home, img.name)
	if err := os.MkdirAll(folder, 0o755); err != nil {
		rec.err(key+".setup", err)
		return
	}
	if err := vhd.CreateDiffVhd(filepath.Join(folder, "sandbox.vhdx"), r.vhdx[top], 1); err != nil {
		rec.err(key+".setup", err)
		return
	}
	di := hcsshim.DriverInfo{HomeDir: home}
	if err := hcsshim.ActivateLayer(di, img.name); err != nil {
		rec.err(key+".activate", err)
		return
	}
	defer hcsshim.DeactivateLayer(di, img.name)
	if err := hcsshim.PrepareLayer(di, img.name, []string{stub[0].Path}); err != nil {
		rec.err(key+".prepare", err)
		return
	}
	defer hcsshim.UnprepareLayer(di, img.name)
	vol, err := hcsshim.GetLayerMountPath(di, img.name)
	if err != nil {
		rec.err(key+".mount_path", err)
		return
	}
	cmds := append([]string{
		`reg query HKLM\SOFTWARE\` + benchKey,
		`cmd /c if exist C:\` + r.parent[top] + `\f0 (echo present) else (echo gone)`,
		`cmd /c dir /b C:\` + top,
		`cmd /c echo first> C:\` + top + `\f1`,
	}, rootfsCommands...)
	runContainerCmds(rec, key, strings.TrimSuffix(vol, `\`)+`\`, folder, stub, cmds)
	rec.set(key+".sandbox_bytes", fileSize(filepath.Join(folder, "sandbox.vhdx")))
}

// gc deletes image B while a pod of image A is attached: B's own layers go,
// the five it shares with A stay in use.
func (r *chainRun) gc() error {
	rec := r.s.rec
	b := &vhdxBackend{dir: filepath.Join(r.dir, "gc"), guestFS: "NTFS", base: r.vhdx[r.imgA.layers[len(r.imgA.layers)-1]]}
	p, _, err := b.newPod(r.ctx, "a")
	if err != nil {
		return err
	}
	unshared := r.imgB.layers[5:]
	err = r.s.reclaimed("chain.gc.delete_image_b_unshared_layers", func() error {
		for i := len(unshared) - 1; i >= 0; i-- {
			path := r.vhdx[unshared[i]]
			if err := clearReadOnly(path); err != nil {
				return err
			}
			if err := os.Remove(path); err != nil {
				return err
			}
			os.RemoveAll(r.hives[unshared[i]])
		}
		return nil
	})
	rec.err("chain.gc.delete_image_b_unshared_layers.result", err)
	if dir, ok := r.stubDirs[r.imgB.name]; ok {
		rec.err("chain.gc.delete_image_b_stub", os.RemoveAll(dir))
	}
	got, err := readAt(p.file(), 0, 4096)
	rec.set("chain.gc.image_a_pod_reads_after", err == nil && bytes.Equal(got, dataPrefix(4096)))
	shared := r.vhdx[r.imgB.layers[4]]
	clearReadOnly(shared)
	rec.err("chain.gc.delete_shared_layer_while_a_attached", os.Remove(shared))
	setReadOnly(shared)
	_, err = b.removePod(r.ctx, p)
	return err
}

// buildLayerVHDX unpacks one layer: with no parent into a new VHDX formatted
// as hcsshim formats writable layers, otherwise into a differencing VHDX over
// parent. after runs on the mounted volume before it is detached.
func buildLayerVHDX(rec *recorder, key, path, parent string, src io.Reader, hivesDir string, after func(volume string) error) error {
	total := now()
	if parent == "" {
		h, err := vhd.CreateVirtualDisk(path, vhd.VirtualDiskAccessNone, vhd.CreateVirtualDiskFlagNone,
			&vhd.CreateVirtualDiskParameters{Version: 2, Version2: vhd.CreateVersion2{MaximumSize: 64 << 30, BlockSizeInBytes: 1 << 20}})
		if err != nil {
			return err
		}
		err = computestorage.FormatWritableLayerVhd(context.Background(), windows.Handle(h))
		syscall.CloseHandle(h)
		if err != nil {
			return fmt.Errorf("format %s: %w", path, err)
		}
	} else if err := vhd.CreateDiffVhd(path, parent, 1); err != nil {
		return err
	}
	t := now()
	a, err := attachDisk(path, 0, true)
	if err != nil {
		return err
	}
	rec.ms(key+".attach", since(t))
	t = now()
	n, b, err := extractLayerHives(src, a.volume, hivesDir)
	if err != nil {
		a.detach()
		return err
	}
	rec.ms(key+".extract", since(t))
	rec.set(key+".entries", n)
	rec.set(key+".file_bytes", b)
	if err := after(a.volume); err != nil {
		a.detach()
		return err
	}
	t = now()
	if err := flushVolume(a.volume); err != nil {
		return err
	}
	if err := a.detach(); err != nil {
		return err
	}
	rec.ms(key+".flush_detach", since(t))
	if err := setReadOnly(path); err != nil {
		return err
	}
	rec.ms(key+".total", since(total))
	rec.set(key+".vhdx_bytes", fileSize(path))
	return nil
}

// chainRootfsBackend gives each pod a container scratch whose sandbox.vhdx is
// a differencing VHDX over the image's top layer VHDX, activated and with
// WCIFS over it and the image's stub layer.
type chainRootfsBackend struct {
	dir    string
	top    string
	layers []hcsshim.Layer
	// attach is prepare_layer (PrepareLayer), unionfs_api (UnionFS through
	// HcsAttachOverlayFilter over the stub's Files, as hcsshim mounts CIMs)
	// or wcifs_api_files (WCIFS through the same call over Files).
	attach string
	// limit, when set, caps the pods between activate and the end of the
	// attach, as a shim would cap its mounts in flight.
	limit chan struct{}
}

func (b *chainRootfsBackend) prepare(ctx context.Context, s *session) error   { return nil }
func (b *chainRootfsBackend) rebootSim(ctx context.Context, s *session) error { return nil }
func (b *chainRootfsBackend) gc(ctx context.Context, s *session) error        { return nil }

func (b *chainRootfsBackend) newPod(ctx context.Context, name string) (*pod, []phase, error) {
	p := &pod{name: name, dir: filepath.Join(b.dir, name)}
	if err := os.MkdirAll(p.dir, 0o755); err != nil {
		return nil, nil, err
	}
	var phases []phase
	p.backing = filepath.Join(p.dir, "sandbox.vhdx")
	t := now()
	progress(ctx, "create_child")
	if err := vhd.CreateDiffVhd(p.backing, b.top, 1); err != nil {
		return nil, phases, err
	}
	phases = append(phases, phase{"create_child", since(t)})
	di := hcsshim.DriverInfo{HomeDir: b.dir}
	if b.limit != nil {
		t = now()
		progress(ctx, "cap_wait")
		b.limit <- struct{}{}
		defer func() { <-b.limit }()
		phases = append(phases, phase{"cap_wait", since(t)})
	}
	t = now()
	progress(ctx, "activate")
	if err := hcsshim.ActivateLayer(di, name); err != nil {
		return nil, phases, err
	}
	phases = append(phases, phase{"activate", since(t)})
	t = now()
	progress(ctx, "prepare")
	vol, err := hcsshim.GetLayerMountPath(di, name)
	if err != nil {
		hcsshim.DeactivateLayer(di, name)
		return nil, phases, err
	}
	p.root = strings.TrimSuffix(vol, `\`) + `\`
	if b.attach != "prepare_layer" {
		ld := computestorage.LayerData{Layers: []computestorage.Layer{{Id: b.layers[0].ID, Path: filepath.Join(b.layers[0].Path, "Files")}}}
		ld.FilterType = "WCIFS"
		if b.attach == "unionfs_api" {
			ld.FilterType = "UnionFS"
		}
		err = computestorage.AttachOverlayFilter(ctx, p.root, ld)
	} else {
		err = hcsshim.PrepareLayer(di, name, []string{b.layers[0].Path})
	}
	if err != nil {
		hcsshim.DeactivateLayer(di, name)
		return nil, phases, err
	}
	phases = append(phases, phase{"prepare", since(t)})
	p.volume = p.root
	p.layerFolder = p.dir
	p.layers = b.layers
	return p, phases, nil
}

func (b *chainRootfsBackend) removePod(ctx context.Context, p *pod) ([]phase, error) {
	di := hcsshim.DriverInfo{HomeDir: b.dir}
	var phases []phase
	t := now()
	var err error
	if b.attach == "unionfs_api" {
		err = computestorage.DetachOverlayFilter(ctx, p.root, "UnionFS")
	} else if b.attach == "wcifs_api_files" {
		err = computestorage.DetachOverlayFilter(ctx, p.root, "WCIFS")
	} else {
		err = hcsshim.UnprepareLayer(di, p.name)
	}
	if err != nil {
		return phases, err
	}
	if err := hcsshim.DeactivateLayer(di, p.name); err != nil {
		return phases, err
	}
	phases = append(phases, phase{"deactivate", since(t)})
	return phases, os.RemoveAll(p.dir)
}
