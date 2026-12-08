//go:build windows

package main

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// refsTreeBackend keeps the image as a legacy layer folder on a ReFS host
// volume and gives each pod a directory on the same volume in which every
// image file is a block clone (FSCTL_DUPLICATE_EXTENTS_TO_FILE) of the layer
// file: one stored copy, copy-on-write per cluster, no VHDX and no filter.
// This is the shape a writable image volume bind-mapped into a container
// would take.
type refsTreeBackend struct {
	wcifsBackend
}

func (b *refsTreeBackend) files() string { return filepath.Join(b.base, "Files") }

func (b *refsTreeBackend) newPod(ctx context.Context, name string) (*pod, []phase, error) {
	p := &pod{name: name, dir: filepath.Join(b.dir, "pods", name)}
	p.root = filepath.Join(p.dir, "root") + `\`
	p.volume = ""
	t := now()
	progress(ctx, "clone_tree")
	src := b.files()
	err := filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		dst := filepath.Join(p.root, rel)
		if d.IsDir() {
			return os.MkdirAll(dst, 0o755)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if err := cloneFile(path, dst); err != nil {
			return fmt.Errorf("clone %s: %w", rel, err)
		}
		return nil
	})
	phases := []phase{{"clone_tree", since(t)}}
	if err != nil {
		return nil, phases, err
	}
	return p, phases, nil
}

func (b *refsTreeBackend) removePod(ctx context.Context, p *pod) ([]phase, error) {
	t := now()
	err := os.RemoveAll(p.dir)
	return []phase{{"delete", since(t)}}, err
}

func (b *refsTreeBackend) rebootSim(ctx context.Context, s *session) error {
	s.rec.set("reboot.not_applicable", "a cloned directory has nothing mounted")
	return nil
}

// gc removes the layer folder while a pod's clone exists: the clone keeps
// its clusters.
func (b *refsTreeBackend) gc(ctx context.Context, s *session) error {
	p, _, err := b.newPod(ctx, "gc")
	if err != nil {
		return err
	}
	s.rec.err("gc.delete_layer_while_pod_exists.result", s.reclaimed("gc.delete_layer_while_pod_exists", func() error {
		return os.RemoveAll(filepath.Join(b.dir, "image"))
	}))
	got, err := readAt(p.file(), 0, 4096)
	s.rec.set("gc.pod_reads_after_layer_deleted", err == nil && string(got) == string(dataPrefix(4096)))
	s.rec.err("gc.delete_last_pod.result", s.reclaimed("gc.delete_last_pod", func() error { return os.RemoveAll(p.dir) }))
	return nil
}
