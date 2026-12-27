package main

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"os"
	"path/filepath"

	mp "github.com/jonwiggins/motepost"
)

// This is a local owner/operator command, never a remote signing endpoint.
// It requires the current group pin, a complete replacement peer list, and
// exclusive access to the Optio configuration during the cutover.
func (s service) rotate(ctx context.Context, home, config, previous string, quota int64, input io.Reader) (string, error) {
	owner, err := mp.LoadInbox(home, false)
	if err != nil {
		return "", err
	}
	active, err := owner.Board(previous)
	if err != nil {
		return "", err
	}
	prior := active.Group()
	if prior.Owner != owner.Address() {
		return "", mp.ErrGroup
	}
	path, err := filepath.Abs(config)
	if err != nil {
		return "", err
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return "", mp.ErrPrivate
	}
	lock, err := os.OpenFile(path+".rotate", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", err
	}
	defer os.Remove(lock.Name())
	lock.Close()
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	var settings map[string]any
	if err = json.Unmarshal(raw, &settings); err != nil {
		return "", err
	}
	boards, ok := settings["boards"].([]any)
	if !ok {
		return "", mp.ErrGroup
	}
	var targets []map[string]any
	origin := ""
	for _, item := range boards {
		b, ok := item.(map[string]any)
		if !ok {
			return "", mp.ErrGroup
		}
		if b["group"] != previous {
			continue
		}
		url, _ := b["origin"].(string)
		if url == "" || origin != "" && origin != url || b["owner"] != prior.Owner || b["board"] != prior.Name || b["transport"] != "stream" {
			return "", mp.ErrGroup
		}
		origin = url
		targets = append(targets, b)
	}
	if len(targets) == 0 || quota <= 0 {
		return "", mp.ErrGroup
	}
	data, err := io.ReadAll(io.LimitReader(input, mp.MaxGroup+1))
	if err != nil || len(data) > mp.MaxGroup {
		return "", mp.ErrGroup
	}
	var peers []string
	if json.Unmarshal(data, &peers) != nil {
		return "", mp.ErrGroup
	}
	group, err := owner.CreateGroup(prior.Name, peers)
	if err != nil {
		return "", err
	}
	dir := filepath.Join(filepath.Dir(path), "generations", group.ID)
	if err = s.provision(ctx, dir, quota); err != nil {
		return "", err
	}
	roster, err := json.Marshal(group)
	if err != nil {
		return "", err
	}
	rosterFile := filepath.Join(dir, "roster.json")
	if err = os.WriteFile(rosterFile, roster, 0600); err != nil {
		return "", err
	}
	if err = os.WriteFile(filepath.Join(dir, "previous.json"), raw, 0600); err != nil {
		return "", err
	}
	for _, b := range targets {
		b["group"] = group.ID
		b["viewToken"] = filepath.Join(dir, "view.token")
		if _, ok := b["writeToken"]; ok {
			b["writeToken"] = filepath.Join(dir, "write.token")
		}
		b["rosterFile"] = rosterFile
	}
	out, err := json.Marshal(settings)
	if err != nil {
		return "", err
	}
	next, err := os.CreateTemp(filepath.Dir(path), ".rotation-")
	if err != nil {
		return "", err
	}
	defer os.Remove(next.Name())
	_, err = next.Write(out)
	if err == nil {
		err = next.Sync()
	}
	if e := next.Close(); err == nil {
		err = e
	}
	if err != nil {
		return "", err
	}
	current, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(current, raw) {
		return "", errors.New("configuration changed during rotation")
	}
	if err = os.Rename(next.Name(), path); err != nil {
		return "", err
	}
	return group.ID, nil
}
