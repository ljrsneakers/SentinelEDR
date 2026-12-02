// Command installer-renderer is a networkless package builder. It accepts one
// bounded host identity over a private Unix socket and returns one .run file.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/sentineledr/center/internal/agentinstaller"
)

const defaultSocketPath = "/run/sentineledr-installer/renderer.sock"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	code := run(ctx)
	stop()
	os.Exit(code)
}

func run(ctx context.Context) int {
	if ctx == nil {
		return 1
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	socketPath := envOr("AGENT_INSTALLER_SOCKET", defaultSocketPath)
	assetsPath := envOr("AGENT_INSTALLER_ASSETS", "/opt/sentineledr-installer")
	if !validSocketPath(socketPath) {
		log.Error("agent installer renderer configuration rejected")
		return 1
	}
	builder, err := agentinstaller.NewBuilder(assetsPath)
	if err != nil {
		log.Error("agent installer renderer assets rejected")
		return 1
	}
	if err := prepareSocket(socketPath); err != nil {
		log.Error("agent installer renderer socket initialization failed")
		return 1
	}
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		log.Error("agent installer renderer socket listen failed")
		return 1
	}
	defer func() {
		_ = listener.Close()
		_ = os.Remove(socketPath)
	}()
	if err := os.Chmod(socketPath, 0o600); err != nil {
		log.Error("agent installer renderer socket permission failed")
		return 1
	}
	gate := agentinstaller.NewGate(1)
	handler := agentinstaller.NewHTTPHandler(func(callCtx context.Context, request agentinstaller.Request) (agentinstaller.Result, error) {
		return gate.Run(callCtx, builder.Build, request)
	})
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 45 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8 << 10}
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(listener) }()
	select {
	case err := <-serveErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("agent installer renderer stopped unexpectedly")
			return 1
		}
		return 0
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := server.Shutdown(shutdownCtx)
		cancel()
		if err != nil {
			_ = server.Close()
		}
		return 0
	}
}

func validSocketPath(path string) bool {
	return path != "" && strings.TrimSpace(path) == path && filepath.IsAbs(path) && len(path) <= 104 && strings.IndexByte(path, 0) < 0
}

func prepareSocket(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil
	case err != nil:
		return err
	case info.Mode()&os.ModeSocket == 0:
		return errors.New("socket path is not a socket")
	default:
		return os.Remove(path)
	}
}

func envOr(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}
