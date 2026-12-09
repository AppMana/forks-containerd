//go:build windows

package main

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/Microsoft/go-winio/vhd"
	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/content"
	"github.com/containerd/containerd/v2/core/diff"
	"github.com/containerd/containerd/v2/core/images"
	"github.com/containerd/containerd/v2/core/leases"
	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/core/remotes"
	"github.com/containerd/containerd/v2/core/remotes/docker"
	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/containerd/v2/pkg/archive/compression"
	"github.com/containerd/containerd/v2/pkg/cio"
	"github.com/containerd/containerd/v2/pkg/labels"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/containerd/v2/pkg/oci"
	"github.com/containerd/containerd/v2/pkg/rootfs"
	"github.com/containerd/containerd/v2/plugins/content/local"
	"github.com/containerd/errdefs"
	"github.com/containerd/platforms"
	"github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/identity"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/windows"
)

const (
	lcNamespace = "lifecycle"
	lcRegistry  = "127.0.0.1:5000"
	lcRef       = lcRegistry + "/lifecycle:v1"
	lcPipe      = `\\.\pipe\containerd-lifecycle`
	lcLayers    = 20
	// lcToolsDir is where the bench binary is mapped into containers.
	lcToolsDir = `C:\lctools`
	lcHelper   = lcToolsDir + `\lifecycle.exe`
)

// lcLayer is one layer of the lifecycle image as it was built and pushed.
type lcLayer struct {
	name      string
	blob      ocispec.Descriptor
	diffID    digest.Digest
	tarBytes  int64
	fileBytes int64
	zstdBytes int64
}

// lcRun drives one snapshotter through the life of an image with its own
// containerd and shim: pull, unpack, discard, containers, a long-lived
// writable volume and a build step's diff and commit.
type lcRun struct {
	ctx      context.Context
	c        config
	s        *session
	rec      *recorder
	work     string
	root     string
	stateDir string
	tools    string
	store    content.Store
	layers   []lcLayer
	man      ocispec.Descriptor

	ctrd   *exec.Cmd
	exited chan error
	client *containerd.Client
	image  containerd.Image
	chain  []digest.Digest
}

func runLifecycle(ctx context.Context, c config, rec *recorder) error {
	switch c.snapshotter {
	case "vhdx", "cimfs", "windows":
	default:
		return fmt.Errorf("unknown snapshotter %q", c.snapshotter)
	}
	for _, f := range []struct{ name, v string }{{"-containerd", c.containerd}, {"-shim", c.shim}, {"-registry", c.registry}, {"-work", c.work}} {
		if f.v == "" {
			return fmt.Errorf("%s is required", f.name)
		}
	}
	rec.set("lifecycle.snapshotter", c.snapshotter)
	host, err := setup(c, rec, "NTFS")
	if err != nil {
		return err
	}
	r := &lcRun{ctx: namespaces.WithNamespace(ctx, lcNamespace), c: c, rec: rec, s: &session{rec: rec, host: host, readTime: c.readTime},
		work: c.work, root: filepath.Join(host.dir, "root"), stateDir: filepath.Join(host.dir, "state"), tools: filepath.Join(c.work, "tools")}
	if err := os.MkdirAll(r.tools, 0o755); err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if err := copyFile(self, filepath.Join(r.tools, "lifecycle.exe")); err != nil {
		return err
	}
	if err := r.buildImage(); err != nil {
		return fmt.Errorf("build the image: %w", err)
	}
	stopRegistry, err := r.startRegistry()
	if err != nil {
		return fmt.Errorf("registry: %w", err)
	}
	defer stopRegistry()
	if err := r.push(); err != nil {
		return fmt.Errorf("push: %w", err)
	}
	if err := r.startContainerd(); err != nil {
		return fmt.Errorf("containerd: %w", err)
	}
	defer r.stopContainerd()
	r.usage("lifecycle.empty")

	if err := r.pullAndUnpack(); err != nil {
		return err
	}
	rec.err("c.discard.result", r.discard())
	rec.err("d_e_f.result", r.containerSteps())
	rec.err("g.result", r.longLivedVolume())
	rec.err("h.result", r.buildStep())
	if c.snapshotter == "vhdx" {
		rec.err("q2.result", r.relocate())
	}
	return nil
}

// lcConfig is containerd's configuration: its own root, state and pipes,
// and for cimfs the differ order production configures.
func (r *lcRun) lcConfig() string {
	cfg := fmt.Sprintf(`version = 3
root = '%s'
state = '%s'

[grpc]
  address = '%s'

[ttrpc]
  address = '%s-ttrpc'

[debug]
  address = '%s-debug'
  level = 'info'
`, r.root, r.stateDir, lcPipe, lcPipe, lcPipe)
	if r.c.snapshotter == "cimfs" {
		cfg += `
[plugins.'io.containerd.service.v1.diff-service']
  default = ['windows', 'windows-lcow', 'cimfs']
`
	}
	return cfg
}

func (r *lcRun) startContainerd() error {
	cfgPath := filepath.Join(r.work, "containerd.toml")
	cfg := r.lcConfig()
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o644); err != nil {
		return err
	}
	r.rec.set("lifecycle.containerd_config", cfg)
	log, err := os.Create(filepath.Join(r.work, "containerd.log"))
	if err != nil {
		return err
	}
	r.ctrd = exec.Command(r.c.containerd, "--config", cfgPath)
	r.ctrd.Stdout, r.ctrd.Stderr = log, log
	if err := r.ctrd.Start(); err != nil {
		return err
	}
	exited := make(chan error, 1)
	r.exited = exited
	go func() { exited <- r.ctrd.Wait() }()
	deadline := time.Now().Add(3 * time.Minute)
	for {
		select {
		case err := <-exited:
			return fmt.Errorf("containerd exited: %v", err)
		default:
		}
		c, err := containerd.New(lcPipe, containerd.WithDefaultNamespace(lcNamespace), containerd.WithTimeout(5*time.Second))
		if err == nil {
			v, verr := c.Version(r.ctx)
			if verr == nil {
				r.client = c
				r.rec.set("lifecycle.containerd_version", v)
				return nil
			}
			c.Close()
			err = verr
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("containerd did not answer: %w", err)
		}
		time.Sleep(time.Second)
	}
}

func (r *lcRun) stopContainerd() {
	if r.client != nil {
		r.client.Close()
		r.client = nil
	}
	if r.ctrd != nil && r.ctrd.Process != nil {
		r.ctrd.Process.Kill()
		select {
		case <-r.exited:
		case <-time.After(time.Minute):
			r.rec.set("lifecycle.containerd_stop", "did not exit within a minute of the kill")
		}
		r.ctrd = nil
	}
}

func (r *lcRun) startRegistry() (func(), error) {
	dir := filepath.Join(r.work, "registry")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	cfg := fmt.Sprintf(`version: 0.1
log:
  level: info
storage:
  filesystem:
    rootdirectory: %s
  delete:
    enabled: true
http:
  addr: %s
`, filepath.ToSlash(dir), lcRegistry)
	cfgPath := filepath.Join(r.work, "registry.yml")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o644); err != nil {
		return nil, err
	}
	log, err := os.Create(filepath.Join(r.work, "registry.log"))
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(r.c.registry, "serve", cfgPath)
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	stop := func() { cmd.Process.Kill() }
	deadline := time.Now().Add(time.Minute)
	for {
		resp, err := http.Get("http://" + lcRegistry + "/v2/")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return stop, nil
			}
			err = fmt.Errorf("GET /v2/: %s", resp.Status)
		}
		if time.Now().After(deadline) {
			stop()
			return nil, err
		}
		time.Sleep(500 * time.Millisecond)
	}
}

type countWriter struct{ n int64 }

func (w *countWriter) Write(p []byte) (int, error) { w.n += int64(len(p)); return len(p), nil }

// compressedSizes compresses src with gzip and zstd, as containerd
// compresses layers, and returns the two sizes.
func compressedSizes(src io.Reader) (gz, zst int64, err error) {
	var g, z countWriter
	gw, err := compression.CompressStream(&g, compression.Gzip)
	if err != nil {
		return 0, 0, err
	}
	zw, err := compression.CompressStream(&z, compression.Zstd)
	if err != nil {
		return 0, 0, err
	}
	if err := teeCompress(src, nil, gw, zw); err != nil {
		return 0, 0, err
	}
	return g.n, z.n, nil
}

// teeCompress copies src to every writer, each in its own goroutine, and
// closes the writers that are closers.
func teeCompress(src io.Reader, sync io.Writer, ws ...io.WriteCloser) error {
	var pws []*io.PipeWriter
	errs := make(chan error, len(ws))
	for _, w := range ws {
		pr, pw := io.Pipe()
		pws = append(pws, pw)
		go func() {
			_, err := io.Copy(w, pr)
			if cerr := w.Close(); err == nil {
				err = cerr
			}
			pr.CloseWithError(err)
			errs <- err
		}()
	}
	outs := make([]io.Writer, 0, len(pws)+1)
	if sync != nil {
		outs = append(outs, sync)
	}
	for _, pw := range pws {
		outs = append(outs, pw)
	}
	_, err := io.Copy(io.MultiWriter(outs...), src)
	for _, pw := range pws {
		pw.CloseWithError(err)
	}
	for range ws {
		if werr := <-errs; err == nil {
			err = werr
		}
	}
	return err
}

// tarStats reads a layer tar to its end and returns the bytes of its
// regular files.
func tarStats(r io.Reader) (int64, error) {
	tr := tar.NewReader(r)
	var n int64
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return n, err
		}
		if hdr.Typeflag == tar.TypeReg {
			n += hdr.Size
		}
	}
	_, err := io.Copy(io.Discard, r)
	return n, err
}

// withoutUtilityVM streams the base layer tar of the gzip blob at path
// without its UtilityVM entries, and records what it dropped.
func withoutUtilityVM(path string, rec *recorder) (io.ReadCloser, error) {
	in, err := openGzip(path)
	if err != nil {
		return nil, err
	}
	pr, pw := io.Pipe()
	go func() {
		defer in.Close()
		pw.CloseWithError(func() error {
			tr := tar.NewReader(in)
			tw := tar.NewWriter(pw)
			dropped := map[string]bool{}
			var n, bytes int64
			uvm := func(name string) bool {
				return strings.HasPrefix(strings.ToLower(strings.ReplaceAll(name, `\`, "/")), "utilityvm/") ||
					strings.EqualFold(strings.TrimSuffix(name, "/"), "UtilityVM")
			}
			for {
				hdr, err := tr.Next()
				if err == io.EOF {
					break
				}
				if err != nil {
					return err
				}
				if uvm(hdr.Name) {
					dropped[hdr.Name] = true
					n++
					bytes += hdr.Size
					continue
				}
				if hdr.Typeflag == tar.TypeLink && uvm(hdr.Linkname) {
					return fmt.Errorf("%s links to %s, which is dropped with UtilityVM", hdr.Name, hdr.Linkname)
				}
				if err := tw.WriteHeader(hdr); err != nil {
					return err
				}
				if _, err := io.Copy(tw, tr); err != nil {
					return err
				}
			}
			rec.set("image.base_utilityvm_dropped", map[string]any{"entries": n, "file_bytes": bytes})
			return tw.Close()
		}())
	}()
	return pr, nil
}

type nopCloser struct{ io.Writer }

func (nopCloser) Close() error { return nil }

// buildImage writes the 20 layer image into a local content store: the Nano
// Server base layer blob as it is, then 19 synthetic layers, the first of
// which also carries the 2 GiB random file. Each layer's uncompressed size,
// file bytes, gzip blob and zstd size are recorded.
func (r *lcRun) buildImage() error {
	ctx := r.ctx
	var err error
	if r.store, err = local.NewStore(filepath.Join(r.work, "oci")); err != nil {
		return err
	}
	deltas := filepath.Join(r.work, "deltas")
	names := make([]string, lcLayers)
	for i := range names {
		names[i] = fmt.Sprintf("a%02d", i)
	}
	for _, l := range names[1:] {
		d := filepath.Join(deltas, l)
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
		for _, hv := range chainHives {
			key := ""
			if hv.config == "SOFTWARE" {
				key = benchKey + `\` + l
			}
			if err := writeDeltaHive(filepath.Join(d, hv.delta), key); err != nil {
				return fmt.Errorf("delta hive %s of %s: %w", hv.delta, l, err)
			}
		}
	}
	t := now()
	for i, name := range names {
		var l lcLayer
		l.name = name
		dg := digest.Canonical.Digester()
		var tarCount, zc countWriter
		zw, err := compression.CompressStream(&zc, compression.Zstd)
		if err != nil {
			return err
		}
		w, err := content.OpenWriter(ctx, r.store, content.WithRef("layer-"+name))
		if err != nil {
			return err
		}
		var src io.ReadCloser
		var blob io.WriteCloser
		if i == 0 {
			// The Nano Server base layer without its UtilityVM: the vhdx
			// layer writer refuses the hard links from UtilityVM\Files to
			// Files, and it holds no Utility VM scratch anyway.
			if src, err = withoutUtilityVM(r.c.layer, r.rec); err != nil {
				return err
			}
			if blob, err = compression.CompressStream(w, compression.Gzip); err != nil {
				return err
			}
		} else {
			prev := ""
			if i > 1 {
				prev = names[i-1]
			}
			size := int64(0)
			if i == 1 {
				size = r.c.size
			}
			src = synthLayerData(name, prev, filepath.Join(deltas, name), size)
			if blob, err = compression.CompressStream(w, compression.Gzip); err != nil {
				return err
			}
		}
		pr, pw := io.Pipe()
		statsErr := make(chan error, 1)
		go func() {
			n, err := tarStats(pr)
			l.fileBytes = n
			pr.CloseWithError(err)
			statsErr <- err
		}()
		err = teeCompress(src, io.MultiWriter(dg.Hash(), &tarCount), blob, zw, nopCloser{pw})
		src.Close()
		pw.Close()
		if serr := <-statsErr; err == nil {
			err = serr
		}
		if err != nil {
			w.Close()
			return fmt.Errorf("layer %s: %w", name, err)
		}
		st, err := w.Status()
		if err != nil {
			return err
		}
		l.blob = ocispec.Descriptor{MediaType: ocispec.MediaTypeImageLayerGzip, Digest: w.Digest(), Size: st.Offset}
		if err := w.Commit(ctx, st.Offset, ""); err != nil && !errdefs.IsAlreadyExists(err) {
			return err
		}
		w.Close()
		l.diffID = dg.Digest()
		l.tarBytes = tarCount.n
		l.zstdBytes = zc.n
		r.layers = append(r.layers, l)
		r.rec.set("image.layer."+name, map[string]any{"tar_bytes": l.tarBytes, "file_bytes": l.fileBytes, "tar_gzip_bytes": l.blob.Size,
			"tar_zstd_bytes": l.zstdBytes, "blob": l.blob.Digest.String(), "diff_id": l.diffID.String()})
	}
	r.rec.ms("image.build", since(t))
	var tarTotal, fileTotal, gzTotal, zstTotal int64
	diffIDs := make([]digest.Digest, 0, len(r.layers))
	blobs := make([]ocispec.Descriptor, 0, len(r.layers))
	for _, l := range r.layers {
		tarTotal += l.tarBytes
		fileTotal += l.fileBytes
		gzTotal += l.blob.Size
		zstTotal += l.zstdBytes
		diffIDs = append(diffIDs, l.diffID)
		blobs = append(blobs, l.blob)
	}
	r.rec.set("image.total", map[string]any{"layers": len(r.layers), "tar_bytes": tarTotal, "file_bytes": fileTotal, "tar_gzip_bytes": gzTotal, "tar_zstd_bytes": zstTotal})

	p := platforms.DefaultSpec()
	img := ocispec.Image{
		Platform: ocispec.Platform{OS: p.OS, Architecture: p.Architecture, OSVersion: p.OSVersion},
		Config:   ocispec.ImageConfig{User: "ContainerAdministrator", Cmd: []string{lcHelper, "helper", "sleep"}},
		RootFS:   ocispec.RootFS{Type: "layers", DiffIDs: diffIDs},
	}
	cfg, err := json.Marshal(img)
	if err != nil {
		return err
	}
	cdesc := ocispec.Descriptor{MediaType: ocispec.MediaTypeImageConfig, Digest: digest.FromBytes(cfg), Size: int64(len(cfg))}
	if err := content.WriteBlob(ctx, r.store, "config", bytes.NewReader(cfg), cdesc); err != nil {
		return err
	}
	m := ocispec.Manifest{MediaType: ocispec.MediaTypeImageManifest, Config: cdesc, Layers: blobs}
	m.SchemaVersion = 2
	mb, err := json.Marshal(m)
	if err != nil {
		return err
	}
	r.man = ocispec.Descriptor{MediaType: ocispec.MediaTypeImageManifest, Digest: digest.FromBytes(mb), Size: int64(len(mb))}
	r.rec.set("image.platform", img.Platform)
	r.rec.set("image.manifest", r.man.Digest.String())
	return content.WriteBlob(ctx, r.store, "manifest", bytes.NewReader(mb), r.man)
}

func (r *lcRun) resolver() remotes.Resolver {
	return docker.NewResolver(docker.ResolverOptions{Hosts: docker.ConfigureDefaultRegistries(docker.WithPlainHTTP(docker.MatchLocalhost))})
}

func (r *lcRun) push() error {
	pusher, err := r.resolver().Pusher(r.ctx, lcRef)
	if err != nil {
		return err
	}
	t := now()
	if err := remotes.PushContent(r.ctx, pusher, r.man, r.store, nil, platforms.All, nil); err != nil {
		return err
	}
	r.rec.ms("image.push", since(t))
	return nil
}

func (r *lcRun) snapshotterDir() string {
	return filepath.Join(r.root, "io.containerd.snapshotter.v1."+r.c.snapshotter)
}

func (r *lcRun) contentDir() string {
	return filepath.Join(r.root, "io.containerd.content.v1.content")
}

// dirAlloc is the allocated size of every file under dir.
func dirAlloc(dir string) int64 {
	var n int64
	filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if a := allocatedSize(p); a > 0 {
				n += a
			}
		}
		return nil
	})
	return n
}

// usage records the size and allocation of the content store and the
// snapshotter, and the settled free space of the host volume.
func (r *lcRun) usage(key string) {
	free, wait, ok := r.s.settledFree()
	r.rec.set(key+".usage", map[string]any{
		"content_bytes":     dirBytes(r.contentDir()),
		"content_alloc":     dirAlloc(r.contentDir()),
		"snapshotter_bytes": dirBytes(r.snapshotterDir()),
		"snapshotter_alloc": dirAlloc(r.snapshotterDir()),
		"root_bytes":        dirBytes(r.root),
		"root_alloc":        dirAlloc(r.root),
		"host_free_bytes":   free,
		"free_settle_ms":    ms(wait),
		"free_settled":      ok,
	})
}

func (r *lcRun) lease() (context.Context, func(), error) {
	ls := r.client.LeasesService()
	l, err := ls.Create(r.ctx, leases.WithRandomID(), leases.WithExpiration(48*time.Hour))
	if err != nil {
		return nil, nil, err
	}
	return leases.WithLease(r.ctx, l.ID), func() {
		r.rec.err("lease.delete."+l.ID, ls.Delete(r.ctx, l, leases.SynchronousDelete))
	}, nil
}

func lastWritten(s *session) int64 {
	if v, ok := s.last["host_disk_bytes_written"].(int64); ok {
		return v
	}
	return 0
}

func lastFree(s *session) int64 {
	if v, ok := s.last["host_free_bytes_consumed"].(int64); ok {
		return v
	}
	return 0
}

// pullAndUnpack is steps a and b: the fetch into the content store, then
// each layer applied as client Image.Unpack applies it, measured one by one.
func (r *lcRun) pullAndUnpack() error {
	lctx, done, err := r.lease()
	if err != nil {
		return err
	}
	var img images.Image
	if err := r.s.measured("a.pull", "", "", func() error {
		var err error
		img, err = r.client.Fetch(lctx, lcRef, containerd.WithResolver(r.resolver()), containerd.WithPlatformMatcher(platforms.Default()))
		return err
	}); err != nil {
		done()
		return fmt.Errorf("pull: %w", err)
	}
	r.usage("a.after_pull")

	r.image = containerd.NewImageWithPlatform(r.client, img, platforms.Default())
	sn := r.client.SnapshotService(r.c.snapshotter)
	a := r.client.DiffService()
	cs := r.client.ContentStore()
	var written, consumed int64
	var tarTotal int64
	t := now()
	for i, l := range r.layers {
		layer := rootfs.Layer{Blob: l.blob, Diff: ocispec.Descriptor{MediaType: ocispec.MediaTypeImageLayer, Digest: l.diffID}}
		key := fmt.Sprintf("b.unpack.layer_%02d", i)
		var unpacked bool
		if err := r.s.measured(key, "", "", func() error {
			var err error
			unpacked, err = rootfs.ApplyLayerWithOpts(lctx, layer, r.chain, sn, a, nil, nil)
			return err
		}); err != nil {
			done()
			return fmt.Errorf("unpack layer %d: %w", i, err)
		}
		w := lastWritten(r.s)
		r.rec.set(key+".per_tar_byte", map[string]any{"tar_bytes": l.tarBytes, "file_bytes": l.fileBytes, "host_written": w,
			"written_over_tar": float64(w) / float64(l.tarBytes), "free_consumed": lastFree(r.s)})
		written += w
		consumed += lastFree(r.s)
		tarTotal += l.tarBytes
		if unpacked {
			if _, err := cs.Update(lctx, content.Info{Digest: l.blob.Digest, Labels: map[string]string{labels.LabelUncompressed: l.diffID.String()}},
				"labels."+labels.LabelUncompressed); err != nil {
				done()
				return err
			}
		}
		r.chain = append(r.chain, l.diffID)
	}
	desc, err := r.image.Config(lctx)
	if err != nil {
		done()
		return err
	}
	label := "containerd.io/gc.ref.snapshot." + r.c.snapshotter
	if _, err := cs.Update(lctx, content.Info{Digest: desc.Digest, Labels: map[string]string{label: identity.ChainID(r.chain).String()}}, "labels."+label); err != nil {
		done()
		return err
	}
	r.rec.ms("b.unpack.elapsed_with_settles", since(t))
	r.rec.set("b.unpack.total", map[string]any{"host_disk_bytes_written": written, "host_free_bytes_consumed": consumed, "tar_bytes": tarTotal,
		"written_over_tar": float64(written) / float64(tarTotal)})
	done()
	ok, err := r.image.IsUnpacked(r.ctx, r.c.snapshotter)
	r.rec.set("b.image_is_unpacked", fmt.Sprint(ok, " ", err))
	r.usage("b.after_unpack")
	return nil
}

// discard is step c: the layer blobs removed from the content store after
// unpack, as CRI's discard_unpacked_layers leaves them to the collector.
func (r *lcRun) discard() error {
	cs := r.client.ContentStore()
	err := r.s.measured("c.discard_layers", "", "", func() error {
		for _, l := range r.layers {
			if err := cs.Delete(r.ctx, l.blob.Digest); err != nil {
				return err
			}
		}
		// A synchronous lease delete runs the collector to completion.
		_, done, err := r.lease()
		if err != nil {
			return err
		}
		done()
		return nil
	})
	if err != nil {
		return err
	}
	left := 0
	for _, l := range r.layers {
		if _, err := cs.Info(r.ctx, l.blob.Digest); err == nil {
			left++
		}
	}
	r.rec.set("c.layer_blobs_left", left)
	ok, uerr := r.image.IsUnpacked(r.ctx, r.c.snapshotter)
	r.rec.set("c.image_is_unpacked_after_discard", fmt.Sprint(ok, " ", uerr))
	r.usage("c.after_discard")
	return nil
}

// newContainer creates a process-isolated container on the runhcs shim
// under test, running the bench binary from a read-only mapped directory.
func (r *lcRun) newContainer(id string, snapshot containerd.NewContainerOpts, args ...string) (containerd.Container, error) {
	specOpts := []oci.SpecOpts{
		oci.WithDefaultSpec(),
		oci.WithWindowNetworksAllowUnqualifiedDNSQuery(),
		oci.WithWindowsIgnoreFlushesDuringBoot(),
		oci.WithImageConfig(r.image),
		oci.WithProcessArgs(append([]string{lcHelper, "helper"}, args...)...),
		oci.WithMounts([]specs.Mount{{Destination: lcToolsDir, Source: r.tools, Options: []string{"ro"}}}),
	}
	return r.client.NewContainer(r.ctx, id,
		containerd.WithImage(r.image),
		containerd.WithSnapshotter(r.c.snapshotter),
		snapshot,
		containerd.WithRuntime(r.c.shim, nil),
		containerd.WithNewSpec(specOpts...))
}

// sandbox returns the scratch VHDX of the snapshot key.
func (r *lcRun) sandbox(key string) (string, error) {
	ms, err := r.client.SnapshotService(r.c.snapshotter).Mounts(r.ctx, key)
	if err != nil {
		return "", err
	}
	if len(ms) != 1 {
		return "", fmt.Errorf("%d mounts", len(ms))
	}
	r.rec.set("mounts."+key, ms)
	return filepath.Join(ms[0].Source, "sandbox.vhdx"), nil
}

// volumeOf finds the volume of the attached VHDX at path.
func volumeOf(path string) (string, error) {
	h, err := vhd.OpenVirtualDiskWithParameters(path, vhd.VirtualDiskAccessNone, vhd.OpenVirtualDiskFlagNone, &vhd.OpenVirtualDiskParameters{Version: 2})
	if err != nil {
		return "", err
	}
	disk, err := vhd.GetVirtualDiskPhysicalPath(h)
	syscall.CloseHandle(h)
	if err != nil {
		return "", err
	}
	// The physical path may be \\.\VhdHardDisk{...}, so the disk is
	// matched by its device number.
	num, err := deviceNumber(disk)
	if err != nil {
		return "", err
	}
	want := fmt.Sprintf(`\\.\PhysicalDrive%d`, num)
	buf := make([]uint16, windows.MAX_PATH)
	fh, err := windows.FindFirstVolume(&buf[0], uint32(len(buf)))
	if err != nil {
		return "", err
	}
	defer windows.FindVolumeClose(fh)
	for {
		v := windows.UTF16ToString(buf)
		if d, err := volumeDisk(v); err == nil && strings.EqualFold(d, want) {
			return v, nil
		}
		if err := windows.FindNextVolume(fh, &buf[0], uint32(len(buf))); err != nil {
			return "", fmt.Errorf("no volume on %s (%s): %w", disk, path, err)
		}
	}
}

// deviceNumber returns STORAGE_DEVICE_NUMBER.DeviceNumber of a disk.
func deviceNumber(disk string) (uint32, error) {
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(disk), 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return 0, fmt.Errorf("open %s: %w", disk, err)
	}
	defer windows.CloseHandle(h)
	var sdn struct{ DeviceType, DeviceNumber, PartitionNumber uint32 }
	var n uint32
	const ioctlStorageGetDeviceNumber = 0x002d1080
	if err := windows.DeviceIoControl(h, ioctlStorageGetDeviceNumber, nil, 0, (*byte)(unsafe.Pointer(&sdn)), uint32(unsafe.Sizeof(sdn)), &n, nil); err != nil {
		return 0, fmt.Errorf("IOCTL_STORAGE_GET_DEVICE_NUMBER %s: %w", disk, err)
	}
	return sdn.DeviceNumber, nil
}

func guestFree(volume string) uint64 {
	var avail, total, free uint64
	if err := windows.GetDiskFreeSpaceEx(windows.StringToUTF16Ptr(volume), &avail, &total, &free); err != nil {
		return 0
	}
	return free
}

// state records the scratch file, its allocation and the free space of
// the host volume and of the container's volume.
func (r *lcRun) state(key, sandbox, volume string) {
	free, _, ok := r.s.settledFree()
	m := map[string]any{"sandbox_file_bytes": fileSize(sandbox), "sandbox_alloc_bytes": allocatedSize(sandbox), "host_free_bytes": free, "host_free_settled": ok,
		"snapshotter_bytes": dirBytes(r.snapshotterDir()), "snapshotter_alloc": dirAlloc(r.snapshotterDir())}
	if volume != "" {
		m["guest_free_bytes"] = guestFree(volume)
	}
	if sz, err := virtualDiskSize(sandbox); err == nil {
		m["sandbox_vhdx"] = sz
	} else {
		m["sandbox_vhdx_error"] = err.Error()
	}
	r.rec.set(key+".state", m)
}

type lcTask struct {
	ctr    containerd.Container
	task   containerd.Task
	exit   <-chan containerd.ExitStatus
	vol    string
	sb     string
	flushG string
}

// start creates and starts a container, measuring each part.
func (r *lcRun) start(key, id string, snapshot containerd.NewContainerOpts, args ...string) (*lcTask, error) {
	t := &lcTask{}
	if err := r.s.measured(key+".container_create", "", "", func() error {
		var err error
		t.ctr, err = r.newContainer(id, snapshot, args...)
		return err
	}); err != nil {
		return nil, err
	}
	if err := r.s.measured(key+".task_create", "", "", func() error {
		var err error
		t.task, err = t.ctr.NewTask(r.ctx, cio.NullIO)
		return err
	}); err != nil {
		return t, err
	}
	var err error
	if t.exit, err = t.task.Wait(r.ctx); err != nil {
		return t, err
	}
	if err := r.s.measured(key+".task_start", "", "", func() error { return t.task.Start(r.ctx) }); err != nil {
		return t, err
	}
	info, _ := t.ctr.Info(r.ctx)
	if t.sb, err = r.sandbox(info.SnapshotKey); err != nil {
		r.rec.err(key+".sandbox", err)
	}
	if t.vol, err = volumeOf(t.sb); err != nil {
		r.rec.err(key+".volume", err)
	} else {
		r.rec.set(key+".volume", t.vol)
		if err := flushVolume(t.vol); err == nil {
			t.flushG = t.vol
		} else {
			r.rec.err(key+".volume_flush", err)
		}
	}
	return t, nil
}

// exec runs the bench binary's helper in the container, measured.
func (r *lcRun) exec(key string, t *lcTask, args ...string) error {
	spec, err := t.ctr.Spec(r.ctx)
	if err != nil {
		return err
	}
	ps := *spec.Process
	ps.Args = append([]string{lcHelper, "helper"}, args...)
	ps.Terminal = false
	var out, errOut bytes.Buffer
	var code uint32
	err = r.s.measured(key, t.flushG, t.sb, func() error {
		p, err := t.task.Exec(r.ctx, strings.ReplaceAll(key, ".", "-"), &ps, cio.NewCreator(cio.WithStreams(nil, &out, &errOut)))
		if err != nil {
			return err
		}
		st, err := p.Wait(r.ctx)
		if err != nil {
			return err
		}
		if err := p.Start(r.ctx); err != nil {
			p.Delete(r.ctx)
			return err
		}
		s := <-st
		p.IO().Wait()
		if _, err := p.Delete(r.ctx); err != nil {
			return err
		}
		code = s.ExitCode()
		if code != 0 {
			return fmt.Errorf("exit %d: %s %s", code, out.String(), errOut.String())
		}
		return nil
	})
	r.rec.set(key+".output", strings.TrimSpace(out.String()+errOut.String()))
	return err
}

// stop kills the task and deletes it and the container, with or without
// its snapshot.
func (r *lcRun) stop(t *lcTask, cleanup bool) error {
	if t.task != nil {
		if err := t.task.Kill(r.ctx, syscall.SIGKILL); err != nil {
			return err
		}
		<-t.exit
		if _, err := t.task.Delete(r.ctx); err != nil {
			return err
		}
	}
	var opts []containerd.DeleteOpts
	if cleanup {
		opts = append(opts, containerd.WithSnapshotCleanup)
	}
	return t.ctr.Delete(r.ctx, opts...)
}

// containerSteps is d, e and f: create and start, a 4 KiB write into the
// 2 GiB image file, and removal.
func (r *lcRun) containerSteps() error {
	t, err := r.start("d", "d", containerd.WithNewSnapshot("d", r.image), "sleep")
	if err != nil {
		if t != nil && t.ctr != nil {
			r.rec.err("d.cleanup", r.stop(t, true))
		}
		return err
	}
	r.state("d.after_start", t.sb, t.vol)
	r.rec.err("e.baseline_exec.result", r.exec("e.baseline_exec", t, "noop"))
	r.state("e.before_write", t.sb, t.vol)
	r.rec.err("e.write_4k.result", r.exec("e.write_4k", t, "write4k", `C:\`+dataDir+`\`+dataFile, "1073741824", "7"))
	r.state("e.after_write", t.sb, t.vol)
	err = r.s.measured("f.container_remove", "", "", func() error { return r.stop(t, true) })
	r.usage("f.after_remove")
	return err
}

// retrim asks the storage stack to trim the free space of volume.
func retrim(volume string) (string, error) {
	script := fmt.Sprintf(`$ErrorActionPreference = 'Stop'
$v = Get-Volume | Where-Object { $_.Path -eq '%s' }
if (-not $v) { throw 'volume %s not found' }
$v | Optimize-Volume -ReTrim -Verbose 4>&1 | ForEach-Object { "$_" }`, volume, volume)
	out, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script).CombinedOutput()
	return string(out), err
}

// longLivedVolume is g: a container rootfs that writes and deletes 1 GiB,
// then has its free space trimmed.
func (r *lcRun) longLivedVolume() error {
	t, err := r.start("g", "g", containerd.WithNewSnapshot("g", r.image), "sleep")
	if err != nil {
		if t != nil && t.ctr != nil {
			r.rec.err("g.cleanup", r.stop(t, true))
		}
		return err
	}
	r.state("g.before", t.sb, t.vol)
	if err := r.exec("g.write_1g", t, "fill", `C:\fill.bin`, "1073741824"); err != nil {
		r.rec.err("g.write_1g.result", err)
	}
	r.state("g.after_write", t.sb, t.vol)
	if err := r.exec("g.delete_1g", t, "rm", `C:\fill.bin`); err != nil {
		r.rec.err("g.delete_1g.result", err)
	}
	r.state("g.after_delete", t.sb, t.vol)
	if t.vol != "" {
		var out string
		rerr := r.s.measured("g.retrim", t.flushG, t.sb, func() error {
			var err error
			out, err = retrim(t.vol)
			return err
		})
		r.rec.set("g.retrim.output", strings.TrimSpace(out))
		r.rec.err("g.retrim.result", rerr)
		r.state("g.after_retrim", t.sb, t.vol)
	}
	sb := t.sb
	err = r.s.measured("g.task_stop", "", "", func() error {
		if err := t.task.Kill(r.ctx, syscall.SIGKILL); err != nil {
			return err
		}
		<-t.exit
		_, err := t.task.Delete(r.ctx)
		return err
	})
	t.task = nil
	r.rec.err("g.task_stop.result", err)
	r.state("g.after_stop", sb, "")
	err = r.s.measured("g.container_remove", "", "", func() error { return r.stop(t, true) })
	r.usage("g.after_remove")
	return err
}

// buildStep is h, as BuildKit runs a RUN step: a container over a new active
// snapshot writes files, the diff service compares the snapshot with a view
// of its parent into a layer blob, and the snapshot is committed.
func (r *lcRun) buildStep() error {
	lctx, done, err := r.lease()
	if err != nil {
		return err
	}
	defer done()
	sn := r.client.SnapshotService(r.c.snapshotter)
	parent := identity.ChainID(r.chain).String()
	if err := r.s.measured("h.prepare", "", "", func() error {
		_, err := sn.Prepare(lctx, "h-active", parent)
		return err
	}); err != nil {
		return err
	}
	t, err := r.start("h", "h", containerd.WithSnapshot("h-active"), "sleep")
	if err == nil {
		r.rec.err("h.run_write.result", r.exec("h.run_write", t, "writefiles", `C:\hout`, "8", "4194304"))
	}
	if t != nil && t.ctr != nil {
		if serr := r.s.measured("h.container_stop", "", "", func() error { return r.stop(t, false) }); err == nil {
			err = serr
		}
	}
	if err != nil {
		return err
	}
	if u, uerr := sn.Usage(lctx, "h-active"); uerr == nil {
		r.rec.set("h.active_usage", u)
	}
	var lower []mount.Mount
	if err := r.s.measured("h.view_lower", "", "", func() error {
		var err error
		lower, err = sn.View(lctx, "h-lower", parent)
		return err
	}); err != nil {
		return err
	}
	upper, err := sn.Mounts(lctx, "h-active")
	if err != nil {
		return err
	}
	var desc ocispec.Descriptor
	cerr := r.s.measured("h.compare", "", "", func() error {
		var err error
		desc, err = r.client.DiffService().Compare(lctx, lower, upper, diff.WithMediaType(ocispec.MediaTypeImageLayerGzip), diff.WithReference("h-diff"))
		return err
	})
	r.rec.err("h.compare.result", cerr)
	if cerr == nil {
		info, _ := r.client.ContentStore().Info(lctx, desc.Digest)
		r.rec.set("h.compare.layer", map[string]any{"digest": desc.Digest.String(), "gzip_bytes": desc.Size, "labels": info.Labels})
	}
	r.rec.err("h.remove_lower", sn.Remove(lctx, "h-lower"))
	merr := r.s.measured("h.commit", "", "", func() error {
		return sn.Commit(lctx, "h-committed", "h-active", snapshots.WithLabels(map[string]string{"containerd.io/gc.root": "lifecycle"}))
	})
	r.rec.err("h.commit.result", merr)
	if merr == nil {
		if u, err := sn.Usage(lctx, "h-committed"); err == nil {
			r.rec.set("h.committed_usage", u)
		}
	}
	r.usage("h.after")
	return errors.Join(cerr, merr)
}
