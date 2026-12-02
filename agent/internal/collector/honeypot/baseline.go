package honeypot

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const hpMaxBaselineBytes = 2 << 20

// basJSONStore is the durable hpBaselineStore backed by a single JSON file that
// holds the whole decoy map. The decoy set is tiny, so round-tripping the entire
// map on every save is simpler and cheaper than a keyed database and needs no
// external dependency (standard library only). The store pins its parent
// directory descriptor for its lifetime; every Load/SaveAll resolves only the
// final name relative to that descriptor and also verifies the configured path
// still names the same directory.
type basJSONStore struct {
	path string
	name string
	dir  *baselineDirectory
}

// openHoneypotStore prepares the durable JSON baseline store at path, creating
// missing parent components without following links and pinning the resulting
// directory. Load performs the bounded document read lazily on first use.
func openHoneypotStore(path string) (hpBaselineStore, error) {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Base(path) == "." {
		return nil, fmt.Errorf("honeypot: invalid baseline path")
	}
	dir, err := openBaselineDirectory(filepath.Dir(path), true)
	if err != nil {
		return nil, fmt.Errorf("honeypot: open baseline directory: %w", err)
	}
	return &basJSONStore{path: path, name: filepath.Base(path), dir: dir}, nil
}

// Load reads one bounded baseline document. Missing means first run; empty,
// oversized, malformed, trailing or schema-unknown data fails closed so damaged
// state can never silently authorise the current decoy tree as a new baseline.
func (s *basJSONStore) Load() (map[string]Decoy, error) {
	if s == nil || s.dir == nil || !s.dir.unchanged(filepath.Dir(s.path)) {
		return nil, fmt.Errorf("honeypot: baseline directory changed")
	}
	f, err := s.dir.open(s.name)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// First run: no baseline yet — not an error.
			return make(map[string]Decoy), nil
		}
		return nil, fmt.Errorf("honeypot: open baseline: %w", err)
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, hpMaxBaselineBytes+1))
	if err != nil || len(raw) == 0 || len(raw) > hpMaxBaselineBytes {
		return nil, fmt.Errorf("honeypot: invalid baseline")
	}
	m := make(map[string]Decoy)
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("honeypot: decode baseline: %w", err)
	}
	if err := ensureJSONEOF(dec); err != nil || m == nil {
		return nil, fmt.Errorf("honeypot: invalid baseline")
	}
	if !s.dir.unchanged(filepath.Dir(s.path)) {
		return nil, fmt.Errorf("honeypot: baseline directory changed")
	}
	return m, nil
}

func ensureJSONEOF(dec *json.Decoder) error {
	var extra any
	err := dec.Decode(&extra)
	if errors.Is(err, io.EOF) {
		return nil
	}
	return errors.New("trailing baseline data")
}

// SaveAll persists the whole baseline map atomically. The map is small, so it is
// written in one shot as indented JSON via an atomic temp-file-plus-rename.
func (s *basJSONStore) SaveAll(m map[string]Decoy) error {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return fmt.Errorf("honeypot: marshal baseline: %w", err)
	}
	return s.atomicWrite(data)
}

// Close releases the pinned parent-directory descriptor.
func (s *basJSONStore) Close() error {
	if s == nil || s.dir == nil {
		return nil
	}
	err := s.dir.close()
	s.dir = nil
	return err
}

// atomicWrite creates a random O_EXCL temp file relative to the pinned parent,
// writes it durably, then renameat-replaces the final name in that same directory.
// It verifies the configured directory identity before and after mutation; a
// renamed/replaced parent therefore fails instead of redirecting state elsewhere.
func (s *basJSONStore) atomicWrite(data []byte) error {
	if s == nil || s.dir == nil || !s.dir.unchanged(filepath.Dir(s.path)) {
		return fmt.Errorf("honeypot: baseline directory changed")
	}
	tmp, tmpName, err := s.dir.createTemp()
	if err != nil {
		return fmt.Errorf("honeypot: create temp baseline: %w", err)
	}

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		s.dir.unlink(tmpName)
		return fmt.Errorf("honeypot: write temp baseline: %w", err)
	}
	// The anchored O_EXCL creator already uses mode 0600; set it explicitly so
	// the intent remains unambiguous regardless of platform fallback behavior.
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		s.dir.unlink(tmpName)
		return fmt.Errorf("honeypot: chmod temp baseline: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		s.dir.unlink(tmpName)
		return fmt.Errorf("honeypot: sync temp baseline: %w", err)
	}
	if err := tmp.Close(); err != nil {
		s.dir.unlink(tmpName)
		return fmt.Errorf("honeypot: close temp baseline: %w", err)
	}
	if !s.dir.unchanged(filepath.Dir(s.path)) {
		s.dir.unlink(tmpName)
		return fmt.Errorf("honeypot: baseline directory changed")
	}
	if err := s.dir.rename(tmpName, s.name); err != nil {
		s.dir.unlink(tmpName)
		return fmt.Errorf("honeypot: rename baseline: %w", err)
	}
	if err := s.dir.sync(); err != nil {
		return fmt.Errorf("honeypot: sync baseline directory: %w", err)
	}
	if !s.dir.unchanged(filepath.Dir(s.path)) {
		return fmt.Errorf("honeypot: baseline directory changed")
	}
	return nil
}
