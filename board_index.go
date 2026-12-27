//go:build indexed

package motepost

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json/v2"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
)

type boltArchive struct {
	board *Board
	path  string
}

func init() {
	openArchive = func(b *Board) archive { return &boltArchive{b, filepath.Join(b.dir, archiveName)} }
	migrateArchive = migrateBolt
}

var packets = []byte("ciphertext")
var chronological = []byte("chronological")
var arrivals = []byte("arrivals")
var positions = []byte("positions")

// One transaction updates all orderings alongside the original ciphertext.
// Channel equality, local arrival order, thread links, IDs and times are visible on
// disk. No text or raw channel names are stored in the index.
func (a *boltArchive) prefix(channel string) []byte {
	mac := hmac.New(sha256.New, a.board.inbox.sign.Seed())
	mac.Write([]byte("motepost/local-index/1\x00" + a.board.group.ID + channel))
	return mac.Sum(nil)[:16:16]
}
func key(prefix []byte, order uint64, id string) []byte {
	return append(binary.BigEndian.AppendUint64(prefix, order), id...)
}

func (a *boltArchive) insert(tx *bolt.Tx, p *Post, packet string, now time.Time) (bool, error) {
	body := tx.Bucket(packets)
	if body == nil {
		return false, ErrBoard
	}
	id := []byte(p.ID)
	if existing := body.Get(id); existing != nil {
		stored, e := a.board.Verify(string(existing), now)
		if e != nil || stored.ID != p.ID {
			return false, ErrBoard
		}
		return false, nil
	}
	seq, e := body.NextSequence()
	if e != nil {
		return false, e
	}
	prefix := a.prefix(p.Channel)
	if e = body.Put(id, []byte(packet)); e != nil {
		return false, e
	}
	if e = tx.Bucket(chronological).Put(key(prefix, uint64(p.Created), p.ID), id); e != nil {
		return false, e
	}
	if e = tx.Bucket(arrivals).Put(key(prefix, seq, p.ID), id); e != nil {
		return false, e
	}
	if e = a.attach(tx, prefix, p); e != nil {
		return false, e
	}
	return true, tx.Bucket(positions).Put(id, binary.BigEndian.AppendUint64(nil, seq))
}

// Publish only the complete database, leaving the original files intact for
// independent recovery. An open board may still write files until it sees the
// database, so read them again once it is in place.
func migrateBolt(b *Board, now time.Time) error {
	path := filepath.Join(b.dir, archiveName)
	if err := private(path, false); errors.Is(err, os.ErrNotExist) {
		if err = buildBolt(b, path, now); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	return (&boltArchive{b, path}).addFiles(now)
}

func buildBolt(b *Board, path string, now time.Time) error {
	f, err := os.CreateTemp(b.dir, ".index-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Close(); err != nil {
		return err
	}
	db, err := bolt.Open(f.Name(), 0600, nil)
	if err != nil {
		return err
	}
	defer db.Close()
	err = db.Update(func(tx *bolt.Tx) error {
		for _, name := range [][]byte{packets, chronological, arrivals, positions, topicsByActivity, branches, childrenByParent} {
			if _, err := tx.CreateBucket(name); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err = db.Close(); err != nil {
		return err
	}
	if err = (&boltArchive{b, f.Name()}).addFiles(now); err != nil {
		return err
	}
	// Another process may have finished first. Its database is as good.
	if err = os.Link(f.Name(), path); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return syncDir(b.dir)
}

// addFiles copies packet files that the database does not hold yet.
func (a *boltArchive) addFiles(now time.Time) error {
	entries, err := os.ReadDir(a.board.dir)
	if err != nil {
		return err
	}
	var missing []string
	err = a.run(false, func(tx *bolt.Tx) error {
		for _, entry := range entries {
			if id := entry.Name(); ValidID(id) && tx.Bucket(packets).Get([]byte(id)) == nil {
				missing = append(missing, id)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	for ids := range slices.Chunk(missing, 256) {
		batch := make([]verifiedPacket, 0, len(ids))
		for _, id := range ids {
			p, packet, err := a.board.readFile(id, now)
			if err != nil {
				return damaged(err)
			}
			batch = append(batch, verifiedPacket{p, packet})
		}
		if _, err = a.batch(batch, now); err != nil {
			return damaged(err)
		}
	}
	return nil
}

func (a *boltArchive) run(write bool, fn func(*bolt.Tx) error) error {
	if err := private(a.path, false); err != nil {
		return err
	}
	db, err := bolt.Open(a.path, 0600, &bolt.Options{ReadOnly: !write, Timeout: 5 * time.Second})
	if err != nil {
		return err
	}
	defer db.Close()
	execute := db.View
	if write {
		execute = db.Update
	}
	return execute(func(tx *bolt.Tx) error {
		for _, bucket := range [][]byte{packets, chronological, arrivals, positions, topicsByActivity, branches, childrenByParent} {
			if tx.Bucket(bucket) == nil {
				return ErrBoard
			}
		}
		return fn(tx)
	})
}

func (a *boltArchive) put(p *Post, packet string, now time.Time) (added bool, err error) {
	err = a.run(true, func(tx *bolt.Tx) error {
		var e error
		added, e = a.insert(tx, p, packet, now)
		return e
	})
	return added && err == nil, err
}
func (a *boltArchive) get(id string) (string, error) {
	var packet string
	err := a.run(false, func(tx *bolt.Tx) error {
		v := tx.Bucket(packets).Get([]byte(id))
		if v == nil {
			return ErrNotFound
		}
		packet = string(v)
		return nil
	})
	return packet, err
}
func (a *boltArchive) walk(fn func(string, string) error) error {
	return a.run(false, func(tx *bolt.Tx) error {
		return tx.Bucket(packets).ForEach(func(k, v []byte) error { return fn(string(k), string(v)) })
	})
}

func (a *boltArchive) page(q FeedQuery, now time.Time) (*Feed, error) {
	result := &Feed{Cursor: q.After, Channels: map[string]int{}}
	err := a.run(false, func(tx *bolt.Tx) error {
		prefix := a.prefix(q.Channel)
		forward := q.View == "catchup"
		name, cursor := chronological, q.Before
		if forward {
			name, cursor = arrivals, q.After
		}
		topics := q.View == "topics"
		if topics {
			name = topicsByActivity
			result.Replies = map[string]int{}
		}
		c := tx.Bucket(name).Cursor()
		body := tx.Bucket(packets)
		load := func(id []byte) (*Post, error) {
			p, e := a.board.Verify(string(body.Get(id)), now)
			if e != nil || p.ID != string(id) || p.Channel != q.Channel {
				return nil, ErrBoard
			}
			return p, nil
		}
		position := func(p *Post) ([]byte, error) {
			order := uint64(p.Created)
			if topics {
				v, e := readBranch(tx, prefix, p.ID)
				if e != nil || !v.Root || v.Size < 1 || replyID(p.Body) != "" {
					return nil, ErrQuery
				}
				order = uint64(v.Latest)
			}
			if forward {
				raw := tx.Bucket(positions).Get([]byte(p.ID))
				if len(raw) != 8 {
					return nil, ErrBoard
				}
				order = binary.BigEndian.Uint64(raw)
			}
			return key(prefix, order, p.ID), nil
		}
		needle := strings.ToLower(q.Search)
		matches := func(p *Post) bool {
			if needle == "" {
				return true
			}
			var body struct {
				Text string `json:"text"`
			}
			return json.Unmarshal(p.Body, &body) == nil && strings.Contains(strings.ToLower(body.Text), needle)
		}
		var k, v []byte
		step := c.Prev
		if forward {
			step = c.Next
		}
		if cursor != "" {
			p, e := load([]byte(cursor))
			if e != nil || !matches(p) {
				return ErrQuery
			}
			start, e := position(p)
			if e != nil {
				return e
			}
			found, _ := c.Seek(start)
			if !bytes.Equal(found, start) {
				return ErrQuery
			}
			k, v = step()
		} else if forward {
			k, v = c.Seek(prefix)
		} else {
			end := bytes.Repeat([]byte{0xff}, 41)
			k, _ = c.Seek(append(prefix, end...))
			if k == nil {
				k, v = c.Last()
			} else {
				k, v = c.Prev()
			}
		}
		for ; bytes.HasPrefix(k, prefix); k, v = step() {
			p, e := load(v)
			if e != nil {
				return e
			}
			expected, e := position(p)
			if e != nil || !bytes.Equal(expected, k) {
				return ErrBoard
			}
			if !matches(p) {
				continue
			}
			if len(result.Posts) == q.Limit {
				result.Next = result.Posts[q.Limit-1].ID
				break
			}
			if topics {
				v, e := readBranch(tx, prefix, p.ID)
				if e != nil {
					return e
				}
				result.Replies[p.ID] = v.Size - 1
			}
			result.Posts = append(result.Posts, p)
			if forward {
				result.Cursor = p.ID
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (a *boltArchive) batch(data []verifiedPacket, now time.Time) (int, error) {
	n := 0
	err := a.run(true, func(tx *bolt.Tx) error {
		for _, v := range data {
			added, e := a.insert(tx, v.post, v.packet, now)
			if e != nil {
				return e
			}
			if added {
				n++
			}
		}
		return nil
	})
	return n, err
}
