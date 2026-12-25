//go:build !indexed

package motepost

import (
	"os"
	"path/filepath"
	"testing"
)

// Another process indexed this board. The default build must stop writing.
func TestOpenBoardStopsAtIndex(t *testing.T) {
	a, b := boardPair(t)
	packet, err := a.Seal("ops", []byte(`{"text":"late"}`), instant)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(b.dir, archiveName), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err = b.Import(packet, instant); err != ErrIndex {
		t.Fatal("wrote a file the index never sees", err)
	}
	p, err := a.Verify(packet, instant)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(filepath.Join(b.dir, p.ID)); !os.IsNotExist(err) {
		t.Fatal("left a file behind", err)
	}
	for name, err := range deliver(b, packet) {
		if err != ErrIndex {
			t.Fatal(name, err)
		}
	}
}
