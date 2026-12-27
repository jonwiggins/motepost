// Package relay provides a small store-and-forward service for opaque packets.
// One process owns the root directory. Only the administrator can create boxes.
package relay

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	mp "github.com/jonwiggins/motepost"
)

const (
	maxPackets  = 256
	maxPacket   = mp.MaxPacket
	idPrefix    = "r_"
	retention   = mp.MaxTTL * time.Second
	readPrefix  = "mpr1."
	viewPrefix  = "mpv1."
	writePrefix = "mpw1."
)

var (
	ErrNotFound = errors.New("relay packet not found")
	ErrFull     = errors.New("relay mailbox full")
	errConfig   = errors.New("invalid relay mailbox configuration")
)

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// ValidID recognizes a relay item. Bare message IDs never identify mailbox items.
func ValidID(id string) bool {
	raw, ok := strings.CutPrefix(id, idPrefix)
	return ok && mp.ValidID(raw)
}

func lowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func validToken(s, prefix string) bool {
	key, ok := strings.CutPrefix(s, prefix)
	return ok && lowerHex(key, 64)
}

// CreateBox creates a new directory. Move the .token files to their holders.
// The relay loads only the hashes on startup.
func CreateBox(dir string) error {
	dir = filepath.Clean(dir)
	root := filepath.Dir(dir)
	if os.MkdirAll(root, 0700) != nil || !privateDir(root) {
		return errors.New("use a private relay root (0700) without symlinks")
	}
	if os.Mkdir(dir, 0700) != nil {
		return errors.New("cannot create mailbox; use a new directory")
	}
	if os.Mkdir(filepath.Join(dir, "packets"), 0700) == nil &&
		issue(dir, "write", writePrefix) && issue(dir, "read", readPrefix) && issue(dir, "view", viewPrefix) {
		return nil
	}
	os.RemoveAll(dir)
	return errors.New("cannot initialize mailbox")
}

func issue(dir, role, prefix string) bool {
	token := prefix + randomHex(32)
	hash := sha256.Sum256([]byte(token))
	path := filepath.Join(dir, role)
	return os.WriteFile(path+".token", []byte(token+"\n"), 0600) == nil &&
		os.WriteFile(path+".sha256", hash[:], 0600) == nil
}

func privatePath(info os.FileInfo) bool {
	return runtime.GOOS == "windows" || info.Mode().Perm()&0077 == 0
}

func privateDir(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir() && privatePath(info)
}

func privateFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || !privatePath(info) || info.Size() > 128 {
		return nil, errConfig
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, errConfig
	}
	return b, nil
}

type mailbox struct {
	mu  sync.Mutex
	dir string
}

// Files are named by random IDs, never sender-supplied paths. Only complete,
// atomically published files appear in this index. Call with mu held.
func (m *mailbox) list() ([]string, error) {
	files, err := os.ReadDir(m.dir)
	if err != nil {
		return nil, err
	}
	cutoff := time.Now().Add(-retention)
	times := make(map[string]time.Time, len(files))
	ids := make([]string, 0, len(files))
	for _, file := range files {
		id := file.Name()
		if strings.HasPrefix(id, ".") {
			continue
		}
		if !mp.ValidID(id) {
			return nil, errConfig
		}
		info, err := file.Info()
		if err != nil || !info.Mode().IsRegular() || !privatePath(info) || info.Size() > maxPacket {
			return nil, errConfig
		}
		if !info.ModTime().After(cutoff) {
			if err := os.Remove(filepath.Join(m.dir, id)); err != nil {
				return nil, err
			}
			continue
		}
		times[id] = info.ModTime()
		ids = append(ids, id)
	}
	// ReadDir sorts by name, providing a stable tiebreaker on coarse clocks.
	slices.SortStableFunc(ids, func(a, b string) int { return times[a].Compare(times[b]) })
	return ids, nil
}

func (m *mailbox) syncDir() error {
	if runtime.GOOS == "windows" {
		return nil
	}
	dir, err := os.Open(m.dir)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// Board packets are named by content, as on the PostgreSQL relay, so a retry
// after a lost response stores nothing new. Each direct upload stays separate.
func packetID(packet []byte) string {
	if !bytes.HasPrefix(packet, []byte("mpb.")) {
		return randomHex(16)
	}
	h := sha256.Sum256(packet)
	return hex.EncodeToString(h[:16])
}

func (m *mailbox) store(id string, packet []byte) error {
	temp := filepath.Join(m.dir, ".pending")
	f, err := os.OpenFile(temp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer os.Remove(temp)
	if _, err = f.Write(packet); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err := os.Rename(temp, filepath.Join(m.dir, id)); err != nil {
		return err
	}
	return m.syncDir()
}
