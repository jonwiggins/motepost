package motepost

import (
	"encoding/json/v2"
	"errors"
	"slices"
	"strings"
	"time"
)

// FeedQuery filters the local archive. Thread includes the selected post
// and its descendants, even if the replies arrived before their parents.
type FeedQuery struct {
	View    string `json:"view,omitempty"`
	Channel string `json:"channel,omitempty"`
	Thread  string `json:"thread,omitempty"`
	Search  string `json:"search,omitempty"`
	After   string `json:"after,omitempty"`
	Before  string `json:"before,omitempty"`
	Limit   int    `json:"limit,omitempty"`
}

// Feed separates signed posts from counts derived from local history.
type Feed struct {
	Channels map[string]int `json:"channels,omitempty"`
	Replies  map[string]int `json:"replies,omitempty"`
	Posts    []*Post        `json:"posts"`
	Cursor   string         `json:"cursor,omitempty"`
	Next     string         `json:"next,omitempty"`
}

type feedItem struct {
	id      string
	created int64
}

// Each post has at most one parent. Roots therefore have disjoint subtrees.
// Include the channel in each edge so a hostile cross-channel reply cannot
// influence topic ordering or counts.
type threadKey struct{ channel, id string }

func subtree(children map[threadKey][]feedItem, channel string, root feedItem) (map[string]bool, int64) {
	seen := map[string]bool{}
	queue := []feedItem{root}
	latest := root.created
	for len(queue) > 0 {
		m := queue[0]
		queue = queue[1:]
		if !seen[m.id] {
			seen[m.id] = true
			latest = max(latest, m.created)
			queue = append(queue, children[threadKey{channel, m.id}]...)
		}
	}
	return seen, latest
}

func (b *Board) Feed(q FeedQuery, now time.Time) (*Feed, error) {
	topics := q.View == "topics"
	if topics && q.Thread != "" || !topics && q.View != "" && q.View != "chat" && q.View != "catchup" {
		return nil, ErrQuery
	}
	if q.Limit == 0 {
		q.Limit = 20
	}
	if q.Limit < 1 || q.Limit > 100 || len(q.Search) > 256 ||
		q.Channel != "" && !slug.MatchString(q.Channel) || q.Before != "" && !ValidID(q.Before) {
		return nil, ErrQuery
	}
	if q.Thread != "" {
		root, _, err := b.Read(q.Thread, now)
		if err != nil || q.Channel != "" && root.Channel != q.Channel {
			return nil, ErrQuery
		}
		q.Channel = root.Channel
	}
	a, err := b.store()
	if err != nil {
		return nil, err
	}
	if q.View == "catchup" {
		if a == nil {
			return nil, ErrIndex
		}
		if q.Channel == "" || q.Thread != "" || q.Search != "" || q.Before != "" || q.After != "" && !ValidID(q.After) {
			return nil, ErrQuery
		}
	} else if q.After != "" {
		return nil, ErrQuery
	}
	if a != nil && q.Thread == "" && q.Channel != "" {
		return a.page(q, now)
	}
	// Keep only the graph and sort keys in memory. Never index plaintext on disk.
	var matches []feedItem
	children := map[threadKey][]feedItem{}
	roots := map[string]string{}
	result := &Feed{Channels: map[string]int{}}
	needle := strings.ToLower(q.Search)
	err = b.walk(q, now, func(p *Post) error {
		if q.Channel != "" && p.Channel != q.Channel {
			return nil
		}
		if q.Channel == "" {
			result.Channels[p.Channel]++
		}
		if q.Thread != "" || topics {
			parent := replyID(p.Body)
			if parent != "" {
				key := threadKey{p.Channel, parent}
				children[key] = append(children[key], feedItem{p.ID, p.Created})
				if topics {
					return nil
				}
			} else if topics {
				roots[p.ID] = p.Channel
			}
		}
		if needle != "" {
			var fields struct {
				Text string `json:"text"`
			}
			_ = json.Unmarshal(p.Body, &fields)
			if !strings.Contains(strings.ToLower(fields.Text), needle) {
				return nil
			}
		}
		matches = append(matches, feedItem{p.ID, p.Created})
		return nil
	})
	if err != nil {
		return nil, err
	}
	if q.Thread != "" {
		seen, _ := subtree(children, q.Channel, feedItem{id: q.Thread})
		matches = slices.DeleteFunc(matches, func(i feedItem) bool { return !seen[i.id] })
	}
	counts := map[string]int{}
	if topics {
		result.Replies = map[string]int{}
		for i, root := range matches {
			seen, latest := subtree(children, roots[root.id], root)
			counts[root.id] = len(seen) - 1
			matches[i].created = latest
		}
	}
	slices.SortFunc(matches, func(a, b feedItem) int {
		if a.created > b.created {
			return -1
		}
		if a.created < b.created {
			return 1
		}
		return strings.Compare(b.id, a.id)
	})
	if q.Before != "" {
		i := slices.IndexFunc(matches, func(m feedItem) bool { return m.id == q.Before })
		if i < 0 {
			return nil, ErrQuery
		}
		matches = matches[i+1:]
	}
	if len(matches) > q.Limit {
		matches = matches[:q.Limit]
		result.Next = matches[q.Limit-1].id
	}
	for _, m := range matches {
		p, _, err := b.Read(m.id, now)
		if err != nil {
			return nil, err
		}
		if topics {
			result.Replies[m.id] = counts[m.id]
		}
		result.Posts = append(result.Posts, p)
	}
	return result, nil
}

// Trail lists a post and then its ancestors, nearest first. Without
// Incomplete the last post is the topic starter.
type Trail struct {
	Posts []*Post `json:"posts"`
	// Next continues a trail that stopped at the requested limit.
	Next string `json:"next,omitempty"`
	// Incomplete means the last post replies to a post that is not in Posts.
	Incomplete bool `json:"incomplete,omitzero"`
	// MissingParent is the ID of a parent absent from this channel of the
	// local archive. It may arrive with a later sync.
	MissingParent string `json:"missing_parent,omitempty"`
}

// Context follows signed parent references towards the topic starter. A
// missing parent ends the trail with a marker. A parent in another channel is
// reported the same way, so the result never reveals that it exists.
func (b *Board) Context(channel, id string, limit int, now time.Time) (*Trail, error) {
	if !ValidChannel(channel) || !ValidID(id) || limit < 1 || limit > 20 {
		return nil, ErrQuery
	}
	result := &Trail{}
	for id != "" {
		p, _, err := b.Read(id, now)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return nil, err
		}
		if err != nil || p.Channel != channel {
			if len(result.Posts) == 0 {
				return nil, ErrQuery
			}
			result.Incomplete, result.MissingParent = true, id
			break
		}
		if len(result.Posts) == limit {
			result.Incomplete, result.Next = true, id
			break
		}
		result.Posts = append(result.Posts, p)
		id = replyID(p.Body)
	}
	return result, nil
}
