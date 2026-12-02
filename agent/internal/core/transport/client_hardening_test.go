package transport

import (
	"context"
	"crypto/ecdsa"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"github.com/sentineledr/agent/internal/model"
)

// TestEnrollPersistFailureStillActivates is the anti-brick regression for M3.28a
// finding A: enroll() redeems the one-time token server-side, so a cert-persist
// failure must NOT discard the just-issued cert. The agent has to keep running
// from the in-memory cert and must never re-enroll with the now-spent token.
//
// Before the fix, ensureEnrolled wrote the cert (fatal) BEFORE activating, so a
// write error returned and threw the valid cert away; the next Send re-enrolled
// with the consumed token and got a permanent 401 — a dark EDR agent.
func TestEnrollPersistFailureStillActivates(t *testing.T) {
	ts, tc, caPath := newTestCenter(t, "persist-tok")
	dir := t.TempDir()

	// Make cert persistence fail deterministically on every OS: point CertPath
	// under a path component that is a regular file, so writeFileAtomic's MkdirAll
	// fails with ENOTDIR. The key still persists to a normal temp dir.
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("not a dir"), 0o644); err != nil {
		t.Fatalf("write blocker: %v", err)
	}
	certPath := filepath.Join(blocker, "sub", "agent.crt")

	c, err := New(Config{
		Endpoint:    ts.URL,
		EnrollToken: "persist-tok",
		CAPath:      caPath,
		CertPath:    certPath,
		KeyPath:     filepath.Join(dir, "agent.key"),
		Hostname:    "web01",
		Version:     "test",
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("new client: %v", err)
	}

	ctx := context.Background()
	// The event must ship over the in-memory mTLS client despite the write failure.
	if err := c.Send(ctx, []model.Event{{Seq: 1, Type: model.EventSSH}}); err != nil {
		t.Fatalf("send after unpersistable cert: %v", err)
	}
	if c.AgentID() == "" {
		t.Fatalf("agent id empty: cert was not activated in-memory")
	}
	// The cert must genuinely be absent from disk — this guards the test against
	// silently exercising the happy path instead of the write-failure branch.
	if _, statErr := os.Stat(certPath); statErr == nil {
		t.Fatalf("cert unexpectedly persisted; test no longer exercises the write-failure path")
	}

	// A second Send must reuse the in-memory cert, NOT re-enroll with the spent
	// token (which the center would 401). This is the core anti-brick assertion.
	if err := c.Send(ctx, []model.Event{{Seq: 2, Type: model.EventFIM}}); err != nil {
		t.Fatalf("second send re-enrolled with a spent token: %v", err)
	}
	tc.mu.Lock()
	defer tc.mu.Unlock()
	if tc.enrollHits != 1 {
		t.Fatalf("enroll hits = %d, want 1 (must not re-enroll after a persist failure)", tc.enrollHits)
	}
	if len(tc.ingested) != 2 {
		t.Fatalf("center ingested %d events, want 2", len(tc.ingested))
	}
}

// TestWriteFileAtomic covers M3.28a finding D: the durable, atomic replacement
// helper used to persist the key and the enrollment cert. It must write content,
// auto-create the parent directory, atomically overwrite, leave no temp files,
// and fail without creating a partial target when the path is unwritable.
func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()

	// (1) Writes content and auto-creates a missing parent directory chain.
	nested := filepath.Join(dir, "a", "b", "c.pem")
	if err := writeFileAtomic(nested, []byte("first"), 0o600); err != nil {
		t.Fatalf("write nested: %v", err)
	}
	if got, err := os.ReadFile(nested); err != nil || string(got) != "first" {
		t.Fatalf("read nested = %q, %v; want %q", got, err, "first")
	}

	// (2) Atomically replaces existing content on overwrite.
	if err := writeFileAtomic(nested, []byte("second-longer"), 0o600); err != nil {
		t.Fatalf("overwrite: %v", err)
	}
	if got, _ := os.ReadFile(nested); string(got) != "second-longer" {
		t.Fatalf("after overwrite content = %q, want %q", got, "second-longer")
	}

	// (3) No stray temp files are left behind after two successful writes.
	entries, err := os.ReadDir(filepath.Dir(nested))
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "c.pem" {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("dir has %v, want only [c.pem] (temp file not cleaned up)", names)
	}

	// (4) A write whose parent path component is a file fails and does NOT create
	// the target — the mechanism TestEnrollPersistFailureStillActivates relies on.
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o644); err != nil {
		t.Fatalf("write blocker: %v", err)
	}
	target := filepath.Join(blocker, "nope.pem")
	if err := writeFileAtomic(target, []byte("data"), 0o600); err == nil {
		t.Fatalf("writeFileAtomic succeeded under a file-blocker parent, want error")
	}
	if _, err := os.Stat(target); err == nil {
		t.Fatalf("target created despite write failure")
	}

	// (5) On POSIX the file mode is honored. Windows only tracks a read-only bit,
	// so skip the exact-perm assertion there (matching os.WriteFile's semantics).
	if runtime.GOOS != "windows" {
		moded := filepath.Join(dir, "moded.pem")
		if err := writeFileAtomic(moded, []byte("m"), 0o600); err != nil {
			t.Fatalf("write moded: %v", err)
		}
		fi, err := os.Stat(moded)
		if err != nil {
			t.Fatalf("stat moded: %v", err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode = %v, want 0600", fi.Mode().Perm())
		}
	}
}

func TestConcurrentKeyCreationConvergesOnOneDurableIdentity(t *testing.T) {
	const workers = 24
	path := filepath.Join(t.TempDir(), "agent.key")
	var candidates sync.WaitGroup
	candidates.Add(workers)
	release := make(chan struct{})
	keyCreateCommitHook = func() {
		candidates.Done()
		<-release
	}
	t.Cleanup(func() { keyCreateCommitHook = nil })

	results := make(chan *ecdsa.PrivateKey, workers)
	errorsSeen := make(chan error, workers)
	for i := 0; i < workers; i++ {
		go func() {
			key, err := loadOrCreateKey(path)
			if err != nil {
				errorsSeen <- err
				return
			}
			results <- key
		}()
	}
	candidates.Wait()
	close(release)

	var winner *ecdsa.PrivateKey
	for i := 0; i < workers; i++ {
		select {
		case err := <-errorsSeen:
			t.Fatalf("concurrent key creation failed: %v", err)
		case key := <-results:
			if winner == nil {
				winner = key
				continue
			}
			if key.D.Cmp(winner.D) != 0 {
				t.Fatal("concurrent callers returned different private identities")
			}
		}
	}
	durable, err := readTrustFile(path, maxPrivateKeyBytes, true)
	if err != nil {
		t.Fatalf("read durable winner: %v", err)
	}
	durableKey, err := parsePrivateKeyPEM(durable)
	if err != nil {
		t.Fatalf("parse durable winner: %v", err)
	}
	if winner == nil || durableKey.D.Cmp(winner.D) != 0 {
		t.Fatal("durable key does not match the identity returned to every caller")
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatalf("read key directory: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != filepath.Base(path) {
		t.Fatalf("key directory has %v, want only the committed key", entries)
	}
}
