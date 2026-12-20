package motepost

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

var ErrSpent = errors.New("one-time offer missing, forgotten or already used")

// PQ is independent of the recoverable inbox. A successful Open leaves no
// on-disk recovery key. Keep one authoritative, private, local state directory.
type PQ struct {
	identity *pqIdentity
	dir      string
}

// Address returns the public, dual-key fingerprint to pin out of band.
func (s *PQ) Address() string { return s.identity.Address() }

// Card creates a signed routing hint. The card does not grant access.
func (s *PQ) Card(origin string, ttl int, now time.Time) (*Contact, error) {
	return s.identity.Card(origin, ttl, now)
}

// LoadPQ opens a private state directory. Set create only when provisioning
// an identity. Protect all files and use one authoritative store per device.
func LoadPQ(home string, create bool) (*PQ, error) {
	if create {
		if err := os.MkdirAll(home, 0700); err != nil {
			return nil, err
		}
	}
	if err := private(home, true); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrMissing
		}
		return nil, err
	}
	path := filepath.Join(home, "pq-identity.key")
	if err := private(path, false); errors.Is(err, os.ErrNotExist) {
		if !create {
			return nil, ErrMissing
		}
		identity, err := newPQIdentity()
		if err != nil {
			return nil, err
		}
		// This persistent identity is the only key published via a hard link.
		secret := identity.Secret()
		err = publish(path, secret)
		clear(secret)
		if err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	if err := private(path, false); err != nil {
		return nil, err
	}
	raw, err := read(path, 64)
	if err != nil {
		return nil, err
	}
	identity, err := parsePQIdentity(raw)
	clear(raw)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256([]byte(identity.Address()))
	dir := filepath.Join(home, "pq-"+hex.EncodeToString(h[:]))
	if create {
		if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		if err := syncDir(home); err != nil {
			return nil, err
		}
	}
	if err := private(dir, true); err != nil {
		return nil, err
	}
	return &PQ{identity, dir}, nil
}

// Write one immutable record with no temporary name or second link. A failed
// sync never publishes an offer or releases ciphertext. A crash can strand
// an unadvertised prekey or an unused reservation, which is safe to fail closed.
func (s *PQ) reserve(name string, data []byte) error {
	if err := private(s.dir, true); err != nil {
		return err
	}
	path := filepath.Join(s.dir, name)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if errors.Is(err, os.ErrExist) {
		return ErrSpent
	}
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		os.Remove(path)
		return err
	}
	return syncDir(s.dir)
}

// Both record types begin with expiry in Unix seconds. Only incoming records
// also contain the pinned peer's SHA-256 digest and the single-use private seed.
const keySize = 8 + sha256.Size + 32

// Offer reserves a one-use key for peer and returns its signed public JSON.
func (s *PQ) Offer(peer string, ttl int, now time.Time) ([]byte, error) {
	o, seed, err := s.identity.Offer(peer, ttl, now)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	if !ValidID(o.ID) || len(seed) != 32 {
		return nil, ErrKey
	}
	raw, err := json.Marshal(o)
	if err != nil {
		return nil, err
	}
	var record [keySize]byte
	defer clear(record[:])
	binary.BigEndian.PutUint64(record[:8], uint64(o.Expires))
	pin := sha256.Sum256([]byte(peer))
	copy(record[8:40], pin[:])
	copy(record[40:], seed)
	if err := s.reserve(o.ID+".key", record[:]); err != nil {
		return nil, err
	}
	return raw, nil
}

// Seal checks and consumes a verified offer before releasing a packet.
func (s *PQ) Seal(to string, offer, body []byte, ttl int, now time.Time) (string, error) {
	packet, _, err := s.SealID(to, offer, body, ttl, now)
	return packet, err
}

// SealID returns the signed message ID along with the ciphertext. Neither
// result leaves the sender until the one-time offer is durably reserved.
func (s *PQ) SealID(to string, offer, body []byte, ttl int, now time.Time) (string, string, error) {
	packet, id, o, err := s.identity.Seal(to, offer, body, ttl, now)
	if err != nil {
		return "", "", err
	}
	if !ValidID(o.ID) || o.From != to {
		return "", "", ErrPacket
	}
	// A peer cannot exhaust another issuer's offer namespace.
	h := sha256.Sum256([]byte(to + "\x00" + o.ID))
	name := hex.EncodeToString(h[:]) + ".spent"
	if err := s.reserve(name, binary.BigEndian.AppendUint64(nil, uint64(o.Expires))); err != nil {
		return "", "", err
	}
	return packet, id, nil
}

// Open verifies the expected sender and consumes the private decryption
// key before delivery. A successful open cannot be retried.
func (s *PQ) Open(from, packet string, now time.Time) (*Message, error) {
	id, err := PacketOfferID(packet)
	if err != nil {
		return nil, err
	}
	if !ValidID(id) {
		return nil, ErrPacket
	}
	if err := private(s.dir, true); err != nil {
		return nil, err
	}
	f, err := openPQRecord(filepath.Join(s.dir, id+".key"))
	if err != nil {
		return nil, spentIfAbsent(err)
	}
	record, err := io.ReadAll(io.LimitReader(f, keySize+1))
	// Release the read handle before competing to rename the record.
	if e := f.Close(); err == nil {
		err = e
	}
	defer clear(record)
	if err != nil {
		return nil, spentIfAbsent(err)
	}
	if len(record) != keySize {
		return nil, ErrKey
	}
	pin := sha256.Sum256([]byte(from))
	if !bytes.Equal(record[8:40], pin[:]) {
		return nil, ErrPacket
	}
	expires := int64(binary.BigEndian.Uint64(record[:8]))
	if now.Unix() >= expires {
		return nil, ErrExpired
	}
	m, err := s.identity.Verify(from, packet, record[40:], now)
	clear(record[40:])
	if err != nil {
		return nil, err
	}
	if m.OfferID != id || m.Expires > expires {
		return nil, ErrPacket
	}
	// Only the winner of the cross-process claim can release plaintext.
	// Verification, peer binding and expiry must all succeed first.
	if err := s.Forget(id); err != nil {
		return nil, err
	}
	return m, nil
}

func spentIfAbsent(err error) error {
	if errors.Is(err, os.ErrNotExist) {
		return ErrSpent
	}
	return err
}

// Only retry an individual filesystem operation. Never repeat verification,
// an exclusive reservation, or a rename that already succeeded.
func pqFileOp(op func() error) error {
	if runtime.GOOS != "windows" {
		return op()
	}
	return windowsPQFileOp(op)
}

// A Windows reader can briefly block a rename, and a file pending deletion
// can deny opens until the last handle closes. Limit the wait to seven
// sleeps (127 ms total) and propagate persistent errors, including ACLs.
func windowsPQFileOp(op func() error) error {
	const (
		accessDenied     = syscall.Errno(5)  // ERROR_ACCESS_DENIED
		sharingViolation = syscall.Errno(32) // ERROR_SHARING_VIOLATION
	)
	for delay := time.Millisecond; ; delay *= 2 {
		err := op()
		if delay > 64*time.Millisecond || !(errors.Is(err, sharingViolation) || errors.Is(err, accessDenied)) {
			return err
		}
		time.Sleep(delay)
	}
}

func openPQRecord(path string) (*os.File, error) {
	var f *os.File
	err := pqFileOp(func() error {
		if err := private(path, false); err != nil {
			return err
		}
		var err error
		f, err = os.Open(path)
		return err
	})
	return f, err
}

// Forget retires a pending private key. This cannot revoke backups.
func (s *PQ) Forget(id string) error {
	if !ValidID(id) {
		return ErrSpent
	}
	if err := private(s.dir, true); err != nil {
		return err
	}
	if err := retire(filepath.Join(s.dir, id+".key")); err != nil {
		return spentIfAbsent(err)
	}
	return syncDir(s.dir)
}

// Rename to a distinct destination for each contender. This moves the one
// authoritative file without making any second link. Only the winner can
// remove its destination and sync. If interrupted, Prune reaps the orphan
// at its original expiry and Open cannot use it.
func retire(path string) error {
	var nonce [16]byte
	rand.Read(nonce[:])
	claim := filepath.Join(filepath.Dir(path), hex.EncodeToString(nonce[:])+".retiring")
	err := pqFileOp(func() error {
		if err := private(path, false); err != nil {
			return err
		}
		return os.Rename(path, claim)
	})
	if err != nil {
		return err
	}
	return pqFileOp(func() error { return os.Remove(claim) })
}

func stateRecord(name string) bool {
	if id, ok := strings.CutSuffix(name, ".retiring"); ok {
		return ValidID(id)
	}
	if id, ok := strings.CutSuffix(name, ".key"); ok {
		return ValidID(id)
	}
	h, ok := strings.CutSuffix(name, ".spent")
	if !ok || len(h) != 64 {
		return false
	}
	_, err := hex.DecodeString(h)
	return err == nil
}

// Read only the public expiry. A short header may still be in flight during
// reserve. Leave it alone and fail closed on future attempts to reuse its ID.
func expiredRecord(path string, now time.Time) (bool, error) {
	f, err := openPQRecord(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	var expiry [8]byte
	if _, err := io.ReadFull(f, expiry[:]); err == io.EOF || err == io.ErrUnexpectedEOF {
		return false, nil
	} else if err != nil {
		return false, err
	}
	return int64(binary.BigEndian.Uint64(expiry[:])) <= now.Unix(), nil
}

// Prune assumes a trusted clock, as do the protocol's expiry checks.
func (s *PQ) Prune(now time.Time) (int, error) {
	if err := private(s.dir, true); err != nil {
		return 0, err
	}
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return 0, err
	}
	count := 0
	var firstErr error
	for _, entry := range entries {
		if !stateRecord(entry.Name()) {
			continue
		}
		path := filepath.Join(s.dir, entry.Name())
		expired, err := expiredRecord(path, now)
		if err == nil && expired {
			if err = retire(path); err == nil {
				count++
			}
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) && firstErr == nil {
			firstErr = err
		}
	}
	if count > 0 {
		firstErr = errors.Join(firstErr, syncDir(s.dir))
	}
	return count, firstErr
}
