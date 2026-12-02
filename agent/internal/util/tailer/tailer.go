// Package tailer follows an append-only log file line by line, transparently
// handling truncation and rotation (logrotate copytruncate or create+rename).
// It uses portable polling + os.SameFile so it works across platforms and
// filesystems without inotify.
package tailer

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"time"
)

const (
	defaultMaxLineBytes = 256 << 10
	maximumMaxLineBytes = 1 << 20
	fingerprintBytes    = 64
)

var errCallbackRequired = errors.New("tailer callback is required")

type Tailer struct {
	Path string
	// Poll is how often to check for new data / rotation. Default 500ms.
	Poll time.Duration
	// FromEnd starts reading at the current end of file (skip history) on the
	// first open. After a rotation/truncation the new file is always read from
	// the start so no lines are missed.
	FromEnd bool
	// MaxLineBytes bounds one unterminated line held in memory. Lines exceeding
	// the limit are discarded through their next newline. Default 256 KiB; the
	// hard ceiling is 1 MiB.
	MaxLineBytes int
}

// Run reads lines until ctx is cancelled, calling onLine for each complete
// line (newline stripped). It blocks for the tailer's lifetime.
func (t *Tailer) Run(ctx context.Context, onLine func(string)) error {
	if onLine == nil {
		return errCallbackRequired
	}

	poll := t.Poll
	if poll <= 0 {
		poll = 500 * time.Millisecond
	}
	maxLineBytes := t.MaxLineBytes
	if maxLineBytes <= 0 {
		maxLineBytes = defaultMaxLineBytes
	} else if maxLineBytes > maximumMaxLineBytes {
		maxLineBytes = maximumMaxLineBytes
	}

	var (
		f           *os.File
		rd          *bufio.Reader
		cur         os.FileInfo
		partial     []byte
		discarding  bool
		offset      int64
		fingerprint []byte
	)

	open := func(seekEnd bool) error {
		// openRegularFile (platform-split) opens without ever blocking on a
		// writer-less FIFO and rejects any non-regular file, so a special file at
		// the log path can never wedge this synchronously-called open in a syscall
		// that ctx cannot interrupt.
		nf, err := openRegularFile(t.Path)
		if err != nil {
			return err
		}
		fi, err := nf.Stat()
		if err != nil {
			_ = nf.Close()
			return err
		}
		newOffset := int64(0)
		if seekEnd {
			n, seekErr := nf.Seek(0, io.SeekEnd)
			if seekErr != nil {
				_ = nf.Close()
				return seekErr
			}
			newOffset = n
		}

		old := f
		f, cur, rd = nf, fi, bufio.NewReader(nf)
		offset = newOffset
		partial = partial[:0]
		discarding = false
		fingerprint = readFingerprint(nf, newOffset)
		if old != nil {
			_ = old.Close()
		}
		return nil
	}

	// consume assembles one raw fragment (bytes up to and including a '\n', or a
	// buffer-full slice with no '\n' yet) into the pending line, dispatching it
	// when the terminating newline arrives. It advances offset and the rolling
	// fingerprint so rotation/truncation detection stays accurate.
	consume := func(fragment []byte) {
		if len(fragment) == 0 {
			return
		}
		offset += int64(len(fragment))
		fingerprint = advanceFingerprint(fingerprint, fragment)
		complete := fragment[len(fragment)-1] == '\n'
		content := fragment
		if complete {
			content = content[:len(content)-1]
		}
		if !discarding {
			if len(content) > maxLineBytes-len(partial) {
				partial = partial[:0]
				discarding = true
			} else {
				partial = append(partial, content...)
			}
		}
		if complete {
			if !discarding {
				if n := len(partial); n > 0 && partial[n-1] == '\r' {
					partial = partial[:n-1]
				}
				dispatchLine(onLine, string(partial))
			}
			partial = partial[:0]
			discarding = false
		}
	}

	// drainRenamedFile reads whatever remains in the current fd to EOF after a
	// rename+create rotation is detected. Our fd still points to the renamed old
	// inode, whose bytes are now stable (writers have moved to the new file), so
	// unlike the main drain there is no copytruncate to guard against here.
	// Draining before switching recovers the final lines written after the last
	// poll but before the rename — otherwise lost on every rotation.
	//
	// Like the main drain it re-checks ctx before every fragment: onLine may block
	// on pipeline backpressure, so a large backlog must not delay shutdown by
	// more than the line already being dispatched.
	drainRenamedFile := func() {
		for ctx.Err() == nil {
			fragment, err := rd.ReadSlice('\n')
			consume(fragment)
			if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
				return
			}
		}
	}

	// Initial open, retrying until the file exists or ctx is done.
	for open(t.FromEnd) != nil {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(poll):
		}
	}
	defer func() {
		if f != nil {
			_ = f.Close()
		}
	}()

	ticker := time.NewTicker(poll)
	defer ticker.Stop()

	for {
		// Close the copytruncate window between the preceding stat and this
		// drain. Normal appends preserve bytes immediately before offset.
		if fingerprintChanged(f, offset, fingerprint) {
			_ = open(false)
		}

		// Drain all currently-available lines. ctx is checked per fragment because
		// onLine may wait on event-pipeline backpressure (D-30 stage 2): a large
		// backlog must not keep dispatching lines after shutdown began.
		for {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			checkpointOffset := offset
			checkpointFingerprint := fingerprint
			fragment, err := rd.ReadSlice('\n')
			// Recheck after the read and before dispatch. A copytruncate can land
			// between the outer preflight check and ReadSlice; in that case the
			// returned bytes begin at the stale offset in a new file and must not
			// be delivered as a security-log line.
			if fingerprintChanged(f, checkpointOffset, checkpointFingerprint) {
				_ = open(false)
				break
			}
			consume(fragment)
			if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
				break // EOF or transient; re-evaluate after tick
			}
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}

		// Detect rotation / truncation.
		fi, err := os.Stat(t.Path)
		if err != nil {
			continue // file briefly absent during rotation
		}
		switch {
		case !os.SameFile(cur, fi):
			// Rotated (rename+create): our fd still points to the renamed old
			// inode. Drain its remaining lines before switching to the new file,
			// otherwise lines written after the last poll but before the rename
			// are lost on every rotation.
			drainRenamedFile()
			if ctx.Err() != nil {
				return ctx.Err()
			}
			_ = open(false)
		case fi.Size() < offset || fingerprintChanged(f, offset, fingerprint):
			// Truncated (copytruncate): reopen from the start.
			_ = open(false)
		}
	}
}

func advanceFingerprint(previous, consumed []byte) []byte {
	length := len(previous) + len(consumed)
	if length > fingerprintBytes {
		length = fingerprintBytes
	}
	if length == 0 {
		return nil
	}
	combined := make([]byte, 0, len(previous)+len(consumed))
	combined = append(combined, previous...)
	combined = append(combined, consumed...)
	return append([]byte(nil), combined[len(combined)-length:]...)
}

func readFingerprint(f *os.File, offset int64) []byte {
	if f == nil || offset <= 0 {
		return nil
	}
	length := int64(fingerprintBytes)
	if offset < length {
		length = offset
	}
	b := make([]byte, int(length))
	if n, err := f.ReadAt(b, offset-length); err != nil || n != len(b) {
		return nil
	}
	return b
}

func fingerprintChanged(f *os.File, offset int64, want []byte) bool {
	if len(want) == 0 {
		return false
	}
	got := make([]byte, len(want))
	n, err := f.ReadAt(got, offset-int64(len(want)))
	if err != nil || n != len(got) {
		return true
	}
	return !equalBytes(got, want)
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// dispatchLine contains a parser or emitter panic to the affected line. A
// malformed log entry must not stop every future authentication or web event.
func dispatchLine(onLine func(string), line string) {
	defer func() {
		_ = recover()
	}()
	onLine(line)
}
