//go:build indexed

package motepost

import (
	"bytes"
	"encoding/json/v2"
	"time"

	bolt "go.etcd.io/bbolt"
)

var (
	topicsByActivity = []byte("activity")
	branches         = []byte("branches")
	childrenByParent = []byte("children")
)

// An incomplete branch collects replies whose parent has not arrived.
// When that parent arrives, merge the whole branch into its destination.
// Link directly to the highest known ancestor to keep long threads cheap.
type branch struct {
	Head   string `json:"h,omitempty"`
	Size   int    `json:"s,omitzero"`
	Latest int64  `json:"t,omitzero"`
	Root   bool   `json:"r,omitzero"`
}

func readBranch(tx *bolt.Tx, prefix []byte, id string) (branch, error) {
	var v branch
	raw := tx.Bucket(branches).Get(append(prefix, id...))
	if raw != nil && json.Unmarshal(raw, &v) != nil {
		return branch{}, ErrBoard
	}
	return v, nil
}

func writeBranch(tx *bolt.Tx, prefix []byte, id string, v branch) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err = tx.Bucket(branches).Put(append(prefix, id...), raw); err != nil {
		return err
	}
	if v.Root {
		return tx.Bucket(topicsByActivity).Put(key(prefix, uint64(v.Latest), id), []byte(id))
	}
	return nil
}

func (a *boltArchive) attach(tx *bolt.Tx, prefix []byte, p *Post) error {
	own, err := readBranch(tx, prefix, p.ID)
	if err != nil || own.Root || own.Head != "" {
		return ErrBoard
	}
	own.Latest = max(own.Latest, p.Created)
	own.Size++
	parent := replyID(p.Body)
	if parent == "" {
		own.Root = true
		return writeBranch(tx, prefix, p.ID, own)
	}
	edge := append(a.prefix(p.Channel+"/"+parent), p.ID...)
	if err = tx.Bucket(childrenByParent).Put(edge, []byte(p.ID)); err != nil {
		return err
	}
	seen, path := map[string]bool{p.ID: true}, []string{}
	for !seen[parent] {
		seen[parent] = true
		dest, err := readBranch(tx, prefix, parent)
		if err != nil {
			return err
		}
		if dest.Head != "" {
			path = append(path, parent)
			parent = dest.Head
			continue
		}
		if dest.Root && own.Latest > dest.Latest {
			if err = tx.Bucket(topicsByActivity).Delete(key(prefix, uint64(dest.Latest), parent)); err != nil {
				return err
			}
		}
		dest.Latest = max(dest.Latest, own.Latest)
		dest.Size += own.Size
		if err = writeBranch(tx, prefix, parent, dest); err != nil {
			return err
		}
		// Replies that arrive newest first leave a long chain of links.
		// Point each one walked here at the top, so no later import repeats
		// the walk while it holds the database.
		for _, id := range append(path, p.ID) {
			if err = writeBranch(tx, prefix, id, branch{Head: parent}); err != nil {
				return err
			}
		}
		return nil
	}
	return ErrBoard
}

// Visit just this thread, including nested replies. Recheck the signed
// channel and parent for every edge before exposing a post.
func (a *boltArchive) thread(q FeedQuery, now time.Time, visit func(*Post) error) error {
	return a.run(false, func(tx *bolt.Tx) error {
		type edge struct{ id, parent string }
		queue := []edge{{q.Thread, ""}}
		seen := map[string]bool{}
		c := tx.Bucket(childrenByParent).Cursor()
		for len(queue) > 0 {
			item := queue[0]
			queue = queue[1:]
			if seen[item.id] {
				return ErrBoard
			}
			seen[item.id] = true
			raw := tx.Bucket(packets).Get([]byte(item.id))
			p, err := a.board.Verify(string(raw), now)
			if err != nil || p.ID != item.id || p.Channel != q.Channel || item.parent != "" && replyID(p.Body) != item.parent {
				return ErrBoard
			}
			if err = visit(p); err != nil {
				return err
			}
			prefix := a.prefix(q.Channel + "/" + item.id)
			for k, v := c.Seek(prefix); bytes.HasPrefix(k, prefix); k, v = c.Next() {
				if !bytes.Equal(k[len(prefix):], v) {
					return ErrBoard
				}
				queue = append(queue, edge{string(v), item.id})
			}
		}
		return nil
	})
}
