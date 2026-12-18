package api

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"sync"
	"time"
)

const liveEvery = 2 * time.Second

// liveFeed pushes one status snapshot to every open dashboard.
// Collecting status shells out to the tunnel and the radio, so one poll serves every subscriber.
type liveFeed struct {
	svc   Service
	log   *slog.Logger
	every time.Duration

	mu      sync.Mutex
	subs    map[chan []byte]struct{}
	last    []byte
	gen     int
	started bool
	wake    chan struct{}
}

func newLiveFeed(svc Service, log *slog.Logger) *liveFeed {
	if log == nil {
		log = slog.Default()
	}
	return &liveFeed{
		svc: svc, log: log, every: liveEvery,
		subs: map[chan []byte]struct{}{},
		wake: make(chan struct{}, 1),
	}
}

func (f *liveFeed) subscribe() (<-chan []byte, func()) {
	ch := make(chan []byte, 1)
	f.mu.Lock()
	f.subs[ch] = struct{}{}
	last := append([]byte(nil), f.last...)
	start := !f.started
	f.started = true
	f.mu.Unlock()
	if start {
		go f.loop()
	}
	if len(last) == 0 {
		f.sample()
	} else {
		ch <- last
		f.kick()
	}
	return ch, func() {
		f.mu.Lock()
		delete(f.subs, ch)
		f.mu.Unlock()
	}
}

// kick asks for a fresh snapshot, so a change just made shows up without waiting for the poll.
func (f *liveFeed) kick() {
	select {
	case f.wake <- struct{}{}:
	default:
	}
}

func (f *liveFeed) loop() {
	t := time.NewTicker(f.every)
	defer t.Stop()
	for {
		select {
		case <-t.C:
		case <-f.wake:
		}
		f.mu.Lock()
		n := len(f.subs)
		f.mu.Unlock()
		if n == 0 {
			continue
		}
		f.sample()
	}
}

func (f *liveFeed) sample() {
	f.mu.Lock()
	f.gen++
	gen := f.gen
	f.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	st, err := f.svc.Status(ctx)
	if err != nil {
		f.log.Debug("live status", "err", err)
		return
	}
	b, err := json.Marshal(st)
	if err != nil {
		return
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	if gen != f.gen || bytes.Equal(b, f.last) {
		return
	}
	f.last = append([]byte(nil), b...)
	for ch := range f.subs {
		select {
		case <-ch:
		default:
		}
		select {
		case ch <- b:
		default:
		}
	}
}

func (s *server) events(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "Live updates are unavailable.")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	rc := http.NewResponseController(w)
	if !writeSSE(rc, w, flusher, []byte(": ok\n\n")) {
		return
	}
	ch, cancel := s.feed.subscribe()
	defer cancel()

	ping := time.NewTicker(15 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ping.C:
			if !writeSSE(rc, w, flusher, []byte(": ping\n\n")) {
				return
			}
		case payload, ok := <-ch:
			if !ok {
				return
			}
			var buf bytes.Buffer
			buf.WriteString("event: status\ndata: ")
			buf.Write(payload)
			buf.WriteString("\n\n")
			if !writeSSE(rc, w, flusher, buf.Bytes()) {
				return
			}
		}
	}
}

func writeSSE(rc *http.ResponseController, w http.ResponseWriter, flusher http.Flusher, b []byte) bool {
	_ = rc.SetWriteDeadline(time.Now().Add(20 * time.Second))
	if _, err := w.Write(b); err != nil {
		return false
	}
	flusher.Flush()
	return true
}
