//go:build windows

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"runtime/pprof"
	"slices"
	"sync"
	"time"

	"golang.org/x/sys/windows"
)

type entry struct {
	Key   string `json:"key"`
	Value any    `json:"value"`
}

// recorder prints every measurement as it is taken and rewrites the results
// file after each one, so a run that dies keeps what it measured.
type recorder struct {
	mu    sync.Mutex
	path  string
	items []entry
}

func (r *recorder) set(key string, v any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.items = append(r.items, entry{key, v})
	b, _ := json.Marshal(v)
	fmt.Printf("RESULT %s = %s\n", key, b)
	if out, err := json.MarshalIndent(r.items, "", "  "); err == nil {
		os.WriteFile(r.path, out, 0o644)
	}
}

func ms(d time.Duration) float64 { return float64(d.Nanoseconds()) / 1e6 }

func (r *recorder) ms(key string, d time.Duration) { r.set(key+"_ms", ms(d)) }

func (r *recorder) err(key string, err error) {
	if err == nil {
		r.set(key, "ok")
		return
	}
	r.set(key, map[string]any{"error": err.Error(), "errno": errnoOf(err)})
}

type stats struct {
	N   int     `json:"n"`
	Min float64 `json:"min_ms"`
	P50 float64 `json:"p50_ms"`
	P90 float64 `json:"p90_ms"`
	P99 float64 `json:"p99_ms"`
	Max float64 `json:"max_ms"`
}

func summarize(ds []time.Duration) stats {
	if len(ds) == 0 {
		return stats{}
	}
	s := slices.Clone(ds)
	slices.Sort(s)
	q := func(p float64) float64 {
		i := int(p*float64(len(s))+0.999999) - 1
		return ms(s[max(0, min(i, len(s)-1))])
	}
	return stats{N: len(s), Min: ms(s[0]), P50: q(0.50), P90: q(0.90), P99: q(0.99), Max: ms(s[len(s)-1])}
}

// session is one candidate's measurement context.
type session struct {
	rec      *recorder
	host     *hostVolume
	readTime time.Duration
	// last is the counter delta of the last measured call, right after its
	// flush.
	last map[string]any
}

type counters struct {
	hostDisk  diskPerformance
	hostVol   diskPerformance
	guestVol  diskPerformance
	guestErr  error
	guestSrc  string
	backing   int64
	backAlloc int64
	free      uint64
}

func (s *session) snapshot(guestVolume, backing string) (counters, error) {
	var c counters
	var err error
	if c.hostDisk, err = deviceCounters(s.host.disk); err != nil {
		return c, err
	}
	if c.hostVol, err = deviceCounters(s.host.volume); err != nil {
		return c, err
	}
	if guestVolume != "" {
		c.guestVol, c.guestSrc, c.guestErr = guestCounters(guestVolume)
	}
	c.backing = fileSize(backing)
	c.backAlloc = allocatedSize(backing)
	c.free, err = freeBytes(s.host.dir)
	return c, err
}

func delta(a, b counters) map[string]any {
	m := map[string]any{
		"host_disk_bytes_written":   b.hostDisk.BytesWritten - a.hostDisk.BytesWritten,
		"host_disk_writes":          b.hostDisk.WriteCount - a.hostDisk.WriteCount,
		"host_disk_bytes_read":      b.hostDisk.BytesRead - a.hostDisk.BytesRead,
		"host_volume_bytes_written": b.hostVol.BytesWritten - a.hostVol.BytesWritten,
		"backing_file_growth":       b.backing - a.backing,
		"backing_alloc_growth":      b.backAlloc - a.backAlloc,
		"backing_file_bytes":        b.backing,
		"host_free_bytes_consumed":  int64(a.free) - int64(b.free),
	}
	if a.guestErr == nil && b.guestErr == nil {
		m["guest_bytes_written"] = b.guestVol.BytesWritten - a.guestVol.BytesWritten
		m["guest_counters"] = b.guestSrc
	} else {
		m["guest_counters_error"] = fmt.Sprint(a.guestErr, b.guestErr)
	}
	return m
}

// flushAll flushes the guest volume and then the host volume.
func (s *session) flushAll(guestVolume string) error {
	if guestVolume != "" {
		if err := flushVolume(guestVolume); err != nil {
			return err
		}
	}
	return flushVolume(s.host.volume)
}

// measured runs fn between two flushed snapshots, and records the counter
// deltas right after the flush and again after a fixed 5 s window.
func (s *session) measured(key, guestVolume, backing string, fn func() error) error {
	if err := s.flushAll(guestVolume); err != nil {
		return err
	}
	before, err := s.snapshot(guestVolume, backing)
	if err != nil {
		return err
	}
	t := now()
	ferr := fn()
	s.rec.ms(key+".elapsed", since(t))
	if ferr != nil {
		s.rec.err(key+".result", ferr)
		return ferr
	}
	if err := s.flushAll(guestVolume); err != nil {
		return err
	}
	after, err := s.snapshot(guestVolume, backing)
	if err != nil {
		return err
	}
	s.last = delta(before, after)
	s.rec.set(key+".io", s.last)
	time.Sleep(5 * time.Second)
	if err := s.flushAll(guestVolume); err != nil {
		return err
	}
	settled, err := s.snapshot(guestVolume, backing)
	if err != nil {
		return err
	}
	s.rec.set(key+".io_after_5s", delta(before, settled))
	return nil
}

// partialWrite writes 4 KiB at off into file, unbuffered and write-through,
// flushes it, and checks it reads back.
func (s *session) partialWrite(key string, p *pod, file string, off int64, seed uint64) error {
	data := alignedBuffer(4096)
	rand.NewChaCha8([32]byte{byte(seed), 'w'}).Read(data)
	var open, write, flush time.Duration
	err := s.measured(key, p.volume, p.backing, func() error {
		t := now()
		f, err := openFile(file, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_SHARE_READ, windows.OPEN_EXISTING,
			windows.FILE_FLAG_NO_BUFFERING|windows.FILE_FLAG_WRITE_THROUGH)
		if err != nil {
			return err
		}
		defer f.Close()
		open = since(t)
		t = now()
		if _, err := f.WriteAt(data, off); err != nil {
			return err
		}
		write = since(t)
		t = now()
		if err := f.Sync(); err != nil {
			return err
		}
		flush = since(t)
		return nil
	})
	if err != nil {
		return err
	}
	s.rec.set(key+".latency", map[string]float64{"open_ms": ms(open), "write_ms": ms(write), "flush_ms": ms(flush), "total_ms": ms(open + write + flush)})
	got, err := readAt(file, off, 4096)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, data) {
		return fmt.Errorf("%s: the 4 KiB written at %d did not read back", file, off)
	}
	return nil
}

func readAt(file string, off int64, n int) ([]byte, error) {
	f, err := openFile(file, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, windows.OPEN_EXISTING, windows.FILE_FLAG_NO_BUFFERING)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b := alignedBuffer(n)
	if _, err := f.ReadAt(b, off); err != nil && err != io.EOF {
		return nil, err
	}
	return bytes.Clone(b), nil
}

// readTests measures sequential 1 MiB and random 4 KiB reads of file, from
// cold caches, unbuffered and buffered, for a fixed duration each.
func (s *session) readTests(key, file string) error {
	for _, mode := range []struct {
		name  string
		flags uint32
	}{{"unbuffered", windows.FILE_FLAG_NO_BUFFERING}, {"buffered", 0}} {
		if err := dropCaches(); err != nil {
			return err
		}
		n, d, err := seqRead(file, mode.flags, s.readTime)
		if err != nil {
			s.rec.err(key+"."+mode.name+".seq_1m", err)
		} else {
			s.rec.set(key+"."+mode.name+".seq_1m", map[string]any{"bytes": n, "elapsed_ms": ms(d), "mib_per_s": float64(n) / (1 << 20) / d.Seconds()})
		}
		if err := dropCaches(); err != nil {
			return err
		}
		ops, d, lat, err := randRead(file, mode.flags, s.readTime)
		if err != nil {
			s.rec.err(key+"."+mode.name+".rand_4k", err)
		} else {
			st := summarize(lat)
			s.rec.set(key+"."+mode.name+".rand_4k", map[string]any{"ops": ops, "elapsed_ms": ms(d), "iops": float64(ops) / d.Seconds(),
				"mib_per_s": float64(ops) * 4096 / (1 << 20) / d.Seconds(), "lat_p50_ms": st.P50, "lat_p99_ms": st.P99, "lat_max_ms": st.Max})
		}
	}
	return nil
}

func seqRead(file string, flags uint32, limit time.Duration) (int64, time.Duration, error) {
	f, err := openFile(file, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, windows.OPEN_EXISTING, flags)
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	buf := alignedBuffer(1 << 20)
	var total int64
	t := now()
	for since(t) < limit {
		n, err := f.ReadAt(buf, total)
		total += int64(n)
		if err == io.EOF || n == 0 {
			break
		}
		if err != nil {
			return total, since(t), err
		}
	}
	return total, since(t), nil
}

func randRead(file string, flags uint32, limit time.Duration) (int, time.Duration, []time.Duration, error) {
	f, err := openFile(file, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, windows.OPEN_EXISTING, flags|windows.FILE_FLAG_RANDOM_ACCESS)
	if err != nil {
		return 0, 0, nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return 0, 0, nil, err
	}
	blocks := int(fi.Size() / 4096)
	order := rand.New(rand.NewPCG(7, 11)).Perm(blocks)
	buf := alignedBuffer(4096)
	lat := make([]time.Duration, 0, 1<<16)
	t := now()
	ops := 0
	for ; ops < blocks && since(t) < limit; ops++ {
		r := now()
		if _, err := f.ReadAt(buf, int64(order[ops])*4096); err != nil {
			return ops, since(t), lat, err
		}
		lat = append(lat, since(r))
	}
	return ops, since(t), lat, nil
}

// settledFree flushes the host volume and returns its free bytes once they
// have not changed across three reads one second apart (ReFS releases freed
// clusters in the background), or after 120 s. It also returns how long
// that took and whether the value settled.
func (s *session) settledFree() (uint64, time.Duration, bool) {
	t := now()
	s.flushAll("")
	last, _ := freeBytes(s.host.dir)
	same := 0
	for since(t) < 120*time.Second {
		time.Sleep(time.Second)
		s.flushAll("")
		f, _ := freeBytes(s.host.dir)
		if f == last {
			if same++; same == 3 {
				return f, since(t), true
			}
		} else {
			same = 0
			last = f
		}
	}
	return last, since(t), false
}

// reclaimed records the settled free space consumed or released by fn.
func (s *session) reclaimed(key string, fn func() error) error {
	free0, _, ok0 := s.settledFree()
	t := now()
	err := fn()
	s.rec.ms(key+".elapsed", since(t))
	free1, wait, ok1 := s.settledFree()
	s.rec.set(key+".reclaimed_bytes", map[string]any{"bytes": int64(free1) - int64(free0), "settle_ms": ms(wait), "settled": ok0 && ok1})
	return err
}

// dumpStacks writes every goroutine's stack, to show which call each stuck
// pod is blocked in.
func dumpStacks(path string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return pprof.Lookup("goroutine").WriteTo(f, 2)
}
