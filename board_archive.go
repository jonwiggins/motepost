package motepost

import (
	"errors"
	"os"
	"path/filepath"
	"time"
)

var (
	ErrIndex   = errors.New("indexed board requires a build with -tags indexed")
	ErrArchive = errors.New("local board archive is damaged, restore this home from a backup")
)

const archiveName = "archive.db"

// Only the indexed build installs these operations. An offline binary must
// never silently fork the history of an upgraded board.
type archive interface {
	put(*Post, string, time.Time) (bool, error)
	batch([]verifiedPacket, time.Time) (int, error)
	get(string) (string, error)
	walk(func(string, string) error) error
	thread(FeedQuery, time.Time, func(*Post) error) error
	page(FeedQuery, time.Time) (*Feed, error)
}

var openArchive func(*Board) archive
var migrateArchive func(*Board, time.Time) error

// Index moves an archive into the indexed database. Repeat it to pick up
// packet files that an older client wrote after the first run.
func (b *Board) Index(now time.Time) error {
	if migrateArchive == nil {
		return ErrIndex
	}
	return migrateArchive(b, now)
}

// store looks for the database on every operation. Another process may index
// a board that is already open here, and a file written after that is lost to
// every reader of the index. A nil archive means packet files.
func (b *Board) store() (archive, error) {
	err := private(filepath.Join(b.dir, archiveName), false)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if openArchive == nil {
		return nil, ErrIndex
	}
	return openArchive(b), nil
}

func (b *Board) Indexed() bool {
	a, err := b.store()
	return err == nil && a != nil
}

func (b *Board) has(id string) bool {
	a, err := b.store()
	if err != nil {
		return false
	}
	if a != nil {
		_, err = a.get(id)
		return err == nil
	}
	return private(filepath.Join(b.dir, id), false) == nil
}

func (b *Board) walk(q FeedQuery, now time.Time, visit func(*Post) error) error {
	a, err := b.store()
	if err != nil {
		return err
	}
	if a != nil && q.Thread != "" {
		return a.thread(q, now, visit)
	}
	if a != nil {
		return a.walk(func(id, packet string) error {
			p, err := b.Verify(packet, now)
			if err != nil {
				return err
			}
			if p.ID != id {
				return ErrBoard
			}
			return visit(p)
		})
	}
	entries, err := os.ReadDir(b.dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !ValidID(entry.Name()) {
			continue
		}
		p, _, err := b.Read(entry.Name(), now)
		if err != nil {
			return err
		}
		if err = visit(p); err != nil {
			return err
		}
	}
	return nil
}
