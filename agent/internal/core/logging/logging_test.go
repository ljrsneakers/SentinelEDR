package logging

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type failingWriter struct {
	panicValue any
	err        error
	short      bool
}

func (w failingWriter) Write(p []byte) (int, error) {
	if w.panicValue != nil {
		panic(w.panicValue)
	}
	if w.short {
		return len(p) - 1, nil
	}
	return 0, w.err
}

func TestSetupFailuresAreSynthetic(t *testing.T) {
	const secret = "sensitive-logging-setup-sentinel"
	for _, tc := range []struct {
		name       string
		mkdir      mkdirAllFunc
		newRotator rotatingWriterFunc
	}{
		{
			name:       "mkdir error",
			mkdir:      func(string, os.FileMode) error { return errors.New(secret) },
			newRotator: func(Config) (io.Writer, error) { return io.Discard, nil },
		},
		{
			name:       "writer error",
			mkdir:      func(string, os.FileMode) error { return nil },
			newRotator: func(Config) (io.Writer, error) { return nil, errors.New(secret) },
		},
		{
			name:       "nil writer",
			mkdir:      func(string, os.FileMode) error { return nil },
			newRotator: func(Config) (io.Writer, error) { return nil, nil },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logger, err := setup(Config{Dir: secret}, io.Discard, tc.mkdir, tc.newRotator)
			if logger != nil || !errors.Is(err, errLoggingSetup) || strings.Contains(err.Error(), secret) {
				t.Fatalf("setup = (%v,%v), want path-free synthetic error", logger, err)
			}
		})
	}
}

func TestFanoutWriterKeepsHealthySink(t *testing.T) {
	const secret = "sensitive-logging-writer-sentinel"
	for _, broken := range []io.Writer{
		failingWriter{err: errors.New(secret)},
		failingWriter{panicValue: secret},
		failingWriter{short: true},
		nil,
	} {
		var healthy bytes.Buffer
		writer := fanoutWriter{writers: []io.Writer{broken, &healthy}}
		payload := []byte("security record")
		if n, err := writer.Write(payload); n != len(payload) || err != nil {
			t.Fatalf("fanout Write = (%d,%v), want full success", n, err)
		}
		if healthy.String() != string(payload) {
			t.Fatalf("healthy sink got %q, want %q", healthy.String(), payload)
		}
	}
}

func TestFanoutWriterAllFailuresReturnSyntheticError(t *testing.T) {
	const secret = "sensitive-all-writers-sentinel"
	writer := fanoutWriter{writers: []io.Writer{
		failingWriter{err: errors.New(secret)},
		failingWriter{panicValue: secret},
		failingWriter{short: true},
	}}
	n, err := writer.Write([]byte("record"))
	if n != 0 || !errors.Is(err, errLogWrite) || strings.Contains(err.Error(), secret) {
		t.Fatalf("fanout failure = (%d,%v), want synthetic error", n, err)
	}
}

func TestSetupWritesJSONToConfiguredSinks(t *testing.T) {
	var file bytes.Buffer
	var console bytes.Buffer
	logger, err := setup(
		Config{Dir: "logs", Console: true, Level: "warn"},
		&console,
		func(string, os.FileMode) error { return nil },
		func(Config) (io.Writer, error) { return &file, nil },
	)
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	logger.Info("filtered")
	logger.Warn("visible", "key", "value")
	for name, output := range map[string]string{"file": file.String(), "console": console.String()} {
		if strings.Contains(output, "filtered") || !strings.Contains(output, `"msg":"visible"`) || !strings.Contains(output, `"key":"value"`) {
			t.Fatalf("%s output = %s", name, output)
		}
	}
}

func TestSetupCreatesWritableRotatingFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nested", "logs")
	logger, err := Setup(Config{Dir: dir, Level: "info"})
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}
	logger.Info("file-probe-record")
	data, err := os.ReadFile(filepath.Join(dir, "agent.log"))
	if err != nil {
		t.Fatalf("read agent.log: %v", err)
	}
	if !strings.Contains(string(data), `"msg":"file-probe-record"`) {
		t.Fatalf("agent.log missing record: %s", data)
	}
}

func TestParseLevel(t *testing.T) {
	for input, want := range map[string]slog.Level{
		" debug ": slog.LevelDebug,
		"WARN":    slog.LevelWarn,
		"warning": slog.LevelWarn,
		"error":   slog.LevelError,
		"trace":   slog.LevelInfo,
	} {
		if got := parseLevel(input); got != want {
			t.Fatalf("parseLevel(%q)=%v, want %v", input, got, want)
		}
	}
}
