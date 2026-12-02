package tailer

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// M4.517a: onLine may block on pipeline backpressure (D-30 stage 2), so the
// tailer must check ctx before every line. Cancelling from inside a callback in
// the middle of a large backlog stops dispatch at once: no further line of the
// backlog is delivered and Run returns context.Canceled promptly.

func receiptBacklog(n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		b.WriteString("line-")
		b.WriteString(strconv.Itoa(i))
		b.WriteByte('\n')
	}
	return b.String()
}

func TestRunStopsMidBacklogOnCancel(t *testing.T) {
	const backlog, cancelAt = 5000, 10
	path := filepath.Join(t.TempDir(), "auth.log")
	if err := os.WriteFile(path, []byte(receiptBacklog(backlog)), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var delivered atomic.Int64
	done := make(chan error, 1)
	go func() {
		done <- (&Tailer{Path: path, Poll: time.Hour}).Run(ctx, func(string) {
			if delivered.Add(1) == cancelAt {
				cancel()
			}
		})
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not stop after cancellation")
	}
	if got := delivered.Load(); got != cancelAt {
		t.Fatalf("delivered %d lines, want exactly %d (no line after cancellation)", got, cancelAt)
	}
}

// TestRunStopsDrainingRenamedFileOnCancel covers the rename+create drain: the
// lines appended to the old inode just before rotation are drained with the
// same per-line ctx check.
func TestRunStopsDrainingRenamedFileOnCancel(t *testing.T) {
	const backlog, cancelAt = 5000, 3
	dir := t.TempDir()
	path := filepath.Join(dir, "auth.log")
	if err := os.WriteFile(path, []byte("gate\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	gate := make(chan struct{})
	var afterGate atomic.Int64
	done := make(chan error, 1)
	go func() {
		done <- (&Tailer{Path: path, Poll: 100 * time.Millisecond}).Run(ctx, func(line string) {
			if line == "gate" {
				close(gate)
				return
			}
			if afterGate.Add(1) == cancelAt {
				cancel()
			}
		})
	}()
	select {
	case <-gate:
	case <-time.After(2 * time.Second):
		t.Fatal("tailer never read the gate line")
	}
	// Let the drain reach EOF and park on the ticker, then append a backlog and
	// rotate before the next poll.
	time.Sleep(20 * time.Millisecond)
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(receiptBacklog(backlog)); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(receiptBacklog(backlog)), 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run = %v, want context.Canceled", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not stop after cancellation")
	}
	if got := afterGate.Load(); got != cancelAt {
		t.Fatalf("delivered %d backlog lines, want exactly %d", got, cancelAt)
	}
}
