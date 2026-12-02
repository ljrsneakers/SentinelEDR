package tailer

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const testPoll = 5 * time.Millisecond

func TestRunReadsAppendedCompleteLines(t *testing.T) {
	path := newLogFile(t, "history\n")
	lines, cancel, done := startTestTailer(t, Tailer{Path: path, Poll: testPoll, FromEnd: true}, nil)

	appendLog(t, path, "first\r\nsecond\n")
	wantLine(t, lines, "first")
	wantLine(t, lines, "second")
	stopTestTailer(t, cancel, done)
}

func TestRunHandlesRenameCreateRotation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not permit renaming the tailer's open file")
	}
	path := newLogFile(t, "history\n")
	lines, cancel, done := startTestTailer(t, Tailer{Path: path, Poll: testPoll, FromEnd: true}, nil)

	appendLog(t, path, "before\n")
	wantLine(t, lines, "before")
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("after\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantLine(t, lines, "after")
	stopTestTailer(t, cancel, done)
}

func TestRunDrainsRenamedFileBeforeSwitching(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not permit renaming the tailer's open file")
	}
	// A slow poll makes the reproduction deterministic: the write and the
	// rename+create both land inside one poll interval, so the final line is
	// never drained before the rotation is detected. It is recoverable only by
	// draining the renamed old inode, which our fd still holds open. Before the
	// fix, open() switched to the new file without draining and this line was
	// lost on every rotation under continuous logging.
	const slowPoll = 50 * time.Millisecond
	path := newLogFile(t, "history\n")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	lines := make(chan string, 16)
	done := make(chan error, 1)
	tail := Tailer{Path: path, Poll: slowPoll, FromEnd: true}
	go func() {
		done <- tail.Run(ctx, func(line string) { lines <- line })
	}()
	// Let the initial FromEnd open finish so the tailer is parked on the ticker
	// with an empty drain behind it, then rotate mid-interval.
	time.Sleep(slowPoll / 2)

	appendLog(t, path, "lastbeforerotate\n")
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("afterrotate\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	wantLine(t, lines, "lastbeforerotate")
	wantLine(t, lines, "afterrotate")

	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context cancellation", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("tailer did not stop after cancellation")
	}
}

func TestRunDetectsCopytruncateAfterRapidRegrowth(t *testing.T) {
	old := strings.Repeat("o", 96) + "\n"
	path := newLogFile(t, old)
	lines, cancel, done := startTestTailer(t, Tailer{Path: path, Poll: testPoll, FromEnd: true}, nil)

	replacement := "wanted\n" + strings.Repeat("n", len(old)+32) + "\n"
	if err := os.WriteFile(path, []byte(replacement), 0o600); err != nil {
		t.Fatal(err)
	}
	wantLine(t, lines, "wanted")
	stopTestTailer(t, cancel, done)
}

func TestAdvanceFingerprintMatchesConsumedTail(t *testing.T) {
	fingerprint := advanceFingerprint([]byte("old"), []byte(strings.Repeat("x", fingerprintBytes+8)))
	if got, want := string(fingerprint), strings.Repeat("x", fingerprintBytes); got != want {
		t.Fatalf("fingerprint = %q, want %q", got, want)
	}
	fingerprint = advanceFingerprint([]byte("prefix"), []byte("tail"))
	if got, want := string(fingerprint), "prefixtail"; got != want {
		t.Fatalf("short fingerprint = %q, want %q", got, want)
	}
}

func TestRunDropsOversizedLineAndContinues(t *testing.T) {
	path := newLogFile(t, "")
	lines, cancel, done := startTestTailer(t, Tailer{
		Path: path, Poll: testPoll, FromEnd: true, MaxLineBytes: 16,
	}, nil)

	appendLog(t, path, strings.Repeat("x", 64)+"\nhealthy\n")
	wantLine(t, lines, "healthy")
	select {
	case line := <-lines:
		t.Fatalf("unexpected extra line %q", line)
	case <-time.After(30 * time.Millisecond):
	}
	stopTestTailer(t, cancel, done)
}

func TestRunJoinsPartialLineAcrossPolls(t *testing.T) {
	path := newLogFile(t, "")
	lines, cancel, done := startTestTailer(t, Tailer{Path: path, Poll: testPoll, FromEnd: true}, nil)

	appendLog(t, path, "part")
	time.Sleep(3 * testPoll)
	appendLog(t, path, "ial\n")
	wantLine(t, lines, "partial")
	stopTestTailer(t, cancel, done)
}

func TestRunContainsCallbackPanic(t *testing.T) {
	path := newLogFile(t, "")
	lines, cancel, done := startTestTailer(t, Tailer{Path: path, Poll: testPoll, FromEnd: true}, func(line string) {
		if line == "bad" {
			panic("sensitive callback panic")
		}
	})

	appendLog(t, path, "bad\nhealthy\n")
	wantLine(t, lines, "healthy")
	stopTestTailer(t, cancel, done)
}

func TestRunRejectsNilCallback(t *testing.T) {
	err := (&Tailer{Path: "unused"}).Run(context.Background(), nil)
	if !errors.Is(err, errCallbackRequired) {
		t.Fatalf("Run() error = %v, want fixed callback error", err)
	}
}

func newLogFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "security.log")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func appendLog(t *testing.T, path, content string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(content); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func startTestTailer(t *testing.T, tail Tailer, hook func(string)) (<-chan string, context.CancelFunc, <-chan error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	lines := make(chan string, 16)
	done := make(chan error, 1)
	go func() {
		done <- tail.Run(ctx, func(line string) {
			if hook != nil {
				hook(line)
			}
			lines <- line
		})
	}()
	// Give the initial FromEnd open time to complete before appending fixtures.
	time.Sleep(3 * testPoll)
	return lines, cancel, done
}

func wantLine(t *testing.T, lines <-chan string, want string) {
	t.Helper()
	select {
	case got := <-lines:
		if got != want {
			t.Fatalf("line = %q, want %q", got, want)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for line %q", want)
	}
}

func stopTestTailer(t *testing.T, cancel context.CancelFunc, done <-chan error) {
	t.Helper()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context cancellation", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("tailer did not stop after cancellation")
	}
}
