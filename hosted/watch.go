package main

import (
	"context"
	"sync"
	"time"
)

// A notification is a latency hint, never the source of delivery. Re-read
// the durable head after registering and after waking, including timeout.
// A write on another replica is picked up at the end of the bounded wait.
type watchers struct {
	mu    sync.Mutex
	boxes map[int64]*waiters
}
type waiters struct {
	ready   chan struct{}
	readers int
}

func (w *watchers) listen(box int64) (<-chan struct{}, func()) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.boxes == nil {
		w.boxes = make(map[int64]*waiters)
	}
	s := w.boxes[box]
	if s == nil {
		s = &waiters{ready: make(chan struct{})}
		w.boxes[box] = s
	}
	s.readers++
	return s.ready, func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		s.readers--
		if s.readers == 0 && w.boxes[box] == s {
			delete(w.boxes, box)
		}
	}
}
func (w *watchers) notify(box int64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if s := w.boxes[box]; s != nil {
		delete(w.boxes, box)
		close(s.ready)
	}
}
func (s service) wait(ctx context.Context, box, after int64, viewer []byte) (int64, error) {
	ch, release := s.events.listen(box)
	defer release()
	read := func() (int64, error) {
		var head int64
		err := s.db.QueryRow(ctx, "SELECT head FROM mp_boxes WHERE id=$1 AND viewer=$2", box, viewer).Scan(&head)
		return head, err
	}
	head, err := read()
	if err != nil || head != after {
		return head, err
	}
	select {
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-ch:
	case <-s.quit:
	case <-time.After(8 * time.Second):
	}
	return read()
}
