// readfile_test.go — tests for the transient-aware read helper. isTransientReadErr
// is the security-relevant decision (retry a momentary failure vs. silently skip a
// file, which would be a detection blind spot), so it is pinned directly with
// synthetic errors; readFileLimited's read contract is checked end-to-end so the
// retry refactor is proven behaviour-preserving on the common paths.
package wordpress

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestIsTransientReadErr(t *testing.T) {
	// A real missing-file error, generated rather than synthesised, so the
	// "permanent — do not retry" contract is anchored to what the OS actually
	// returns for the overwhelmingly common case (file isn't there).
	_, missErr := os.Open(filepath.Join(t.TempDir(), "does-not-exist"))
	if missErr == nil {
		t.Fatal("expected an error opening a missing file")
	}

	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"missing-file", missErr, false},
		{"not-exist-wrapped", &os.PathError{Op: "open", Path: "x", Err: syscall.ENOENT}, false},
		{"permission", &os.PathError{Op: "open", Path: "x", Err: syscall.EACCES}, false},
		{"unknown", errors.New("some novel non-clearing failure"), false},
		{"eintr", &os.PathError{Op: "open", Path: "x", Err: syscall.EINTR}, true},
		{"eagain", &os.PathError{Op: "open", Path: "x", Err: syscall.EAGAIN}, true},
		{"ebusy", &os.PathError{Op: "read", Path: "x", Err: syscall.EBUSY}, true},
		// errors.Is must unwrap through an extra fmt.Errorf %w layer.
		{"ebusy-double-wrapped", fmt.Errorf("scan %s: %w", "x", &os.PathError{Err: syscall.EBUSY}), true},
	}
	for _, tc := range cases {
		if got := isTransientReadErr(tc.err); got != tc.want {
			t.Errorf("%s: isTransientReadErr = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestReadFileLimitedContract proves the retry refactor preserves the original
// ([]byte, bool) behaviour: a readable file returns its bytes (bounded by max), a
// missing file returns ok=false (and returns promptly — a permanent error is not
// retried, so an infinite loop or backoff stall would surface as a test timeout).
func TestReadFileLimitedContract(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "a.php")
	if err := os.WriteFile(good, []byte("<?php echo 1;"), 0o644); err != nil {
		t.Fatal(err)
	}

	if b, ok := readFileLimited(good, 1<<20); !ok || string(b) != "<?php echo 1;" {
		t.Fatalf("readable file: got ok=%v content=%q", ok, string(b))
	}
	// Bounded read: at most max bytes are returned.
	if b, ok := readFileLimited(good, 5); !ok || string(b) != "<?php" {
		t.Fatalf("bounded read: got ok=%v content=%q", ok, string(b))
	}
	if _, ok := readFileLimited(filepath.Join(dir, "nope.php"), 1<<20); ok {
		t.Fatal("missing file must report ok=false")
	}
}
