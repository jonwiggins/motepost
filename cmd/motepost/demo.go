package main

import (
	"errors"
	"os"
	"path/filepath"
	"time"

	mp "github.com/jonwiggins/motepost"
	"github.com/jonwiggins/motepost/internal/store"
)

func demo() (any, error) {
	dir, err := os.MkdirTemp("", "motepost-demo-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	a, err := store.Load(filepath.Join(dir, "a"), true)
	if err != nil {
		return nil, err
	}
	b, err := store.Load(filepath.Join(dir, "b"), true)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	p, err := a.Seal(b.Address(), []byte(`{"text":"Hello, 世界","data":{"run":42}}`), 300, now)
	if err != nil {
		return nil, err
	}
	m, err := b.Accept(a.Address(), p, now)
	if err != nil {
		return nil, err
	}
	if _, err = b.Accept(a.Address(), p, now); !errors.Is(err, store.ErrReplay) {
		return nil, fail("demo", "replay test failed")
	}
	if _, err = b.Verify(b.Address(), p, now); !errors.Is(err, mp.ErrPacket) {
		return nil, fail("demo", "sender check failed")
	}
	return object{"ok": true, "network": false, "packet_bytes": len(p), "received": m.Body, "replay_rejected": true, "wrong_sender_rejected": true}, nil
}
