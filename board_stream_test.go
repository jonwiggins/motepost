package motepost

import (
	"errors"
	"testing"
	"time"
)

func TestStreamResume(t *testing.T) {
	a, b := boardPair(t)
	if migrateArchive != nil {
		if err := b.Index(time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	packet, e := a.Seal("ops", []byte(`{"text":"first"}`), time.Now())
	if e != nil {
		t.Fatal(e)
	}
	key := randomID()
	offline := errors.New("unavailable")
	_, e = b.SyncStream(key, func(offset int64) (StreamPage, error) {
		if offset == 0 {
			return StreamPage{0, []string{packet, "mpb.bad"}, true}, nil
		}
		return StreamPage{}, offline
	})
	if !errors.Is(e, offline) {
		t.Fatal(e)
	}
	stats, e := b.SyncStream(key, func(offset int64) (StreamPage, error) {
		if offset != 2 {
			t.Fatalf("unexpected resume %d", offset)
		}
		return StreamPage{offset, []string{packet}, false}, nil
	})
	if e != nil || stats.Duplicates != 1 || stats.Added != 0 || stats.More {
		t.Fatal(stats, e)
	}
	if _, e = b.SyncStream(key, func(offset int64) (StreamPage, error) { return StreamPage{After: offset + 1}, nil }); e == nil {
		t.Fatal("accepted offset gap")
	}
	stats, e = b.SyncStream(randomID(), func(offset int64) (StreamPage, error) {
		return StreamPage{offset, []string{"mpb.bad"}, true}, nil
	})
	if e != nil || stats.Skipped != 16 || !stats.More {
		t.Fatal(stats, e)
	}
}
