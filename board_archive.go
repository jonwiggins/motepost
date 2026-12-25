package motepost

import (
	"errors"
	"os"
	"path/filepath"
	"time"
)

var ErrIndex = errors.New("indexed board requires a build with -tags indexed")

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

func (b *Board) Index(now time.Time) error {
	if migrateArchive == nil {
		return ErrIndex
	}
	if b.archive != nil {
		return nil
	}
	if err := migrateArchive(b, now); err != nil {
		return err
	}
	b.archive = openArchive(b)
	return nil
}

func (b *Board) Indexed() bool { return b.archive != nil }

func (b *Board) has(id string) bool {
	if b.archive != nil {
		_, err := b.archive.get(id)
		return err == nil
	}
	return private(filepath.Join(b.dir, id), false) == nil
}

func (b *Board) walk(q FeedQuery, now time.Time, visit func(*Post) error) error {
	if b.archive != nil && q.Thread != "" {
		return b.archive.thread(q, now, visit)
	}
	if b.archive != nil {
		return b.archive.walk(func(id, packet string) error {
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
