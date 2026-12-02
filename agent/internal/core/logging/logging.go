// Package logging configures structured logging (slog) with size-based rotation.
package logging

import (
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	lumberjack "gopkg.in/natefinch/lumberjack.v2"
)

// Config controls the agent logger. When Dir is empty logs go to stdout only.
type Config struct {
	Dir        string
	Level      string
	MaxSizeMB  int
	MaxBackups int
	MaxAgeDays int
	Console    bool
}

// Setup builds a JSON slog.Logger, installs it as the process default, and
// returns it. File output is rotated by lumberjack.
func Setup(cfg Config) (*slog.Logger, error) {
	return setup(cfg, os.Stdout, os.MkdirAll, newRotatingWriter)
}

var (
	errLoggingSetup = errors.New("logging setup failed")
	errLogWrite     = errors.New("logging write failed")
)

type mkdirAllFunc func(string, os.FileMode) error
type rotatingWriterFunc func(Config) (io.Writer, error)

func setup(cfg Config, console io.Writer, mkdirAll mkdirAllFunc, rotatingWriter rotatingWriterFunc) (*slog.Logger, error) {
	if console == nil {
		return nil, errLoggingSetup
	}
	writers := []io.Writer{console}

	if cfg.Dir != "" {
		if err := mkdirAll(cfg.Dir, 0o750); err != nil {
			return nil, errLoggingSetup
		}
		fileWriter, err := rotatingWriter(cfg)
		if err != nil || fileWriter == nil {
			return nil, errLoggingSetup
		}
		if cfg.Console {
			writers = []io.Writer{fileWriter, console}
		} else {
			writers = []io.Writer{fileWriter}
		}
	}

	w := fanoutWriter{writers: writers}
	h := slog.NewJSONHandler(w, &slog.HandlerOptions{Level: parseLevel(cfg.Level)})
	logger := slog.New(h)
	slog.SetDefault(logger)
	return logger, nil
}

func newRotatingWriter(cfg Config) (io.Writer, error) {
	filename := filepath.Join(cfg.Dir, "agent.log")
	// lumberjack opens lazily on its first Write. Probe the exact target during
	// startup so a bad mount/permission fails closed while main can still report
	// one synthetic setup category through the pre-logger stderr path.
	probe, err := os.OpenFile(filename, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return nil, errLoggingSetup
	}
	if err := probe.Close(); err != nil {
		return nil, errLoggingSetup
	}
	return &lumberjack.Logger{
		Filename:   filename,
		MaxSize:    max(cfg.MaxSizeMB, 10),
		MaxBackups: max(cfg.MaxBackups, 3),
		MaxAge:     max(cfg.MaxAgeDays, 7),
		Compress:   true,
	}, nil
}

// fanoutWriter isolates each output. A broken rotating file must not prevent a
// configured console sink from receiving the same security record, and a writer
// panic must never escape through slog into the caller. Partial success counts
// as success; when every sink fails, return only a fixed error category.
type fanoutWriter struct {
	writers []io.Writer
}

func (w fanoutWriter) Write(p []byte) (int, error) {
	succeeded := false
	for _, writer := range w.writers {
		if callWrite(writer, p) {
			succeeded = true
		}
	}
	if !succeeded {
		return 0, errLogWrite
	}
	return len(p), nil
}

func callWrite(writer io.Writer, p []byte) (succeeded bool) {
	defer func() {
		if recover() != nil {
			succeeded = false
		}
	}()
	n, err := writer.Write(p)
	return err == nil && n == len(p)
}

func parseLevel(s string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}
