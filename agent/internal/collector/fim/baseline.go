package fim

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"
)

// Entry is the recorded integrity fingerprint of a single regular file. All
// fields are plain values so Entry is comparable with == and trivially
// JSON-serialisable for persistence.
type Entry struct {
	Path      string `json:"path"`
	Size      int64  `json:"size"`
	Mode      uint32 `json:"mode"`             // fs.FileMode bits
	UID       uint32 `json:"uid"`              // owner uid (0 on non-unix)
	GID       uint32 `json:"gid"`              // owner gid (0 on non-unix)
	Device    uint64 `json:"device,omitempty"` // device number (0 on non-unix/legacy baseline)
	Inode     uint64 `json:"inode"`            // inode number (0 on non-unix)
	Nlink     uint64 `json:"nlink,omitempty"`  // hard-link count (0 on non-unix/legacy baseline)
	MTimeUnix int64  `json:"mtime"`            // modification time, unix seconds
	Hash      string `json:"hash"`             // sha256 hex; empty when hashing was skipped
}

// baselineStore persists the file baseline. The collector keeps the authoritative
// working set in memory and mirrors every mutation through the store, so a store
// implementation only needs to durably reflect Save/Delete and replay via Load.
type baselineStore interface {
	Load() (map[string]Entry, error)
	Save(path string, e Entry) error
	Delete(path string) error
	Close() error
}

// memStore is an in-memory baselineStore used when no BaselinePath is configured
// and by unit tests. It is safe for concurrent use.
type memStore struct {
	mu sync.Mutex
	m  map[string]Entry
}

func newMemStore() *memStore { return &memStore{m: make(map[string]Entry)} }

// Load returns a copy of the stored entries so callers can mutate the result
// without racing the store.
func (s *memStore) Load() (map[string]Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]Entry, len(s.m))
	for k, v := range s.m {
		out[k] = v
	}
	return out, nil
}

func (s *memStore) Save(path string, e Entry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[path] = e
	return nil
}

func (s *memStore) Delete(path string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, path)
	return nil
}

func (s *memStore) Close() error { return nil }

// fimBucket is the single bbolt bucket holding path -> Entry(JSON).
var fimBucket = []byte("fim_baseline")

// boltStore is a durable baselineStore backed by bbolt. Keys are absolute file
// paths, values are the JSON encoding of an Entry.
type boltStore struct {
	db *bolt.DB
}

// openBoltStore opens (creating if needed) the baseline database at path and
// ensures the bucket exists.
func openBoltStore(path string) (*boltStore, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, fmt.Errorf("fim: mkdir baseline dir: %w", err)
	}
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: 3 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("fim: open baseline %s: %w", path, err)
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		_, e := tx.CreateBucketIfNotExists(fimBucket)
		return e
	}); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("fim: init baseline bucket: %w", err)
	}
	return &boltStore{db: db}, nil
}

// Load reads the whole baseline into a map. Any corrupt or inconsistent record
// fails the whole load; silently dropping one record would turn an unknown
// baseline into a false addition/deletion fact and then overwrite evidence.
func (s *boltStore) Load() (map[string]Entry, error) {
	out := make(map[string]Entry)
	err := s.db.View(func(tx *bolt.Tx) error {
		bkt := tx.Bucket(fimBucket)
		if bkt == nil {
			return nil
		}
		return bkt.ForEach(func(k, v []byte) error {
			var e Entry
			if err := json.Unmarshal(v, &e); err != nil {
				return errors.New("fim: corrupt baseline record")
			}
			if e.Path != string(k) {
				return errors.New("fim: inconsistent baseline record")
			}
			out[string(k)] = e
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *boltStore) Save(path string, e Entry) error {
	val, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("fim: marshal entry: %w", err)
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		bucket := tx.Bucket(fimBucket)
		if bucket == nil {
			return errors.New("fim: baseline bucket missing")
		}
		return bucket.Put([]byte(path), val)
	})
}

// SaveAll persists many entries in a single transaction. It is used for the
// cold-start baseline write so building a fresh baseline over a large tree does
// not incur one fsync per file. Discovered via a type assertion; not part of the
// baselineStore contract.
func (s *boltStore) SaveAll(entries map[string]Entry) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		bkt := tx.Bucket(fimBucket)
		if bkt == nil {
			return errors.New("fim: baseline bucket missing")
		}
		for p, e := range entries {
			val, err := json.Marshal(e)
			if err != nil {
				return fmt.Errorf("fim: marshal entry: %w", err)
			}
			if err := bkt.Put([]byte(p), val); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *boltStore) Delete(path string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		bucket := tx.Bucket(fimBucket)
		if bucket == nil {
			return errors.New("fim: baseline bucket missing")
		}
		return bucket.Delete([]byte(path))
	})
}

func (s *boltStore) Close() error { return s.db.Close() }
