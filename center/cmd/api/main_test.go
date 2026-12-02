package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/auth"
)

const (
	mainTestUserID = "22222222-2222-4222-8222-222222222222"
	mainTestOrgID  = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
)

func TestRegisterAnalystReportWriteEnforcesRoleAndPreservesViewerReads(t *testing.T) {
	issuer, err := auth.NewIssuer([]byte(strings.Repeat("s", 32)), time.Hour, "report-route-test")
	if err != nil {
		t.Fatalf("NewIssuer: %v", err)
	}
	mux := http.NewServeMux()
	viewerMux := http.NewServeMux()
	viewerMux.HandleFunc("GET /api/v1/reports", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.Handle("/api/v1/", auth.Middleware(issuer)(auth.RequireRole(string(auth.RoleViewer))(viewerMux)))
	var writes atomic.Int32
	registerAnalystReportWrite(mux, auth.Middleware(issuer), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writes.Add(1)
		w.WriteHeader(http.StatusCreated)
	}))

	serve := func(method, role string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "/api/v1/reports", nil)
		if role != "" {
			token, _, issueErr := issuer.Issue(mainTestUserID, mainTestOrgID, role, 1)
			if issueErr != nil {
				t.Fatalf("Issue(%s): %v", role, issueErr)
			}
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	if got := serve(http.MethodPost, "").Code; got != http.StatusUnauthorized {
		t.Fatalf("unauthenticated POST status=%d, want 401", got)
	}
	if got := serve(http.MethodPost, string(auth.RoleViewer)).Code; got != http.StatusForbidden {
		t.Fatalf("viewer POST status=%d, want 403", got)
	}
	for _, role := range []auth.Role{auth.RoleAnalyst, auth.RoleAdmin, auth.RoleOwner} {
		if got := serve(http.MethodPost, string(role)).Code; got != http.StatusCreated {
			t.Fatalf("%s POST status=%d, want 201", role, got)
		}
	}
	if writes.Load() != 3 {
		t.Fatalf("write handler calls=%d, want 3", writes.Load())
	}
	if got := serve(http.MethodGet, string(auth.RoleViewer)).Code; got != http.StatusOK {
		t.Fatalf("viewer GET status=%d, want 200", got)
	}
}

func TestBuildIssuerBoundsTTLAndIssuerWithoutLoggingRawValue(t *testing.T) {
	t.Setenv("JWT_SECRET", strings.Repeat("s", 32))
	t.Setenv("JWT_PREVIOUS_SECRET", "")
	const rawSentinel = "ttl-secret-sentinel"
	t.Setenv("JWT_TTL_MINUTES", rawSentinel)
	t.Setenv("JWT_ISSUER", "sentineledr-center")
	var logs bytes.Buffer
	issuer, err := buildIssuer(slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil {
		t.Fatalf("buildIssuer invalid ttl fallback: %v", err)
	}
	_, expires, err := issuer.Issue(mainTestUserID, mainTestOrgID, "viewer", 1)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if remaining := time.Until(expires); remaining < 14*time.Minute || remaining > 16*time.Minute {
		t.Fatalf("fallback ttl=%s, want about 15m", remaining)
	}
	if strings.Contains(logs.String(), rawSentinel) {
		t.Fatal("invalid TTL raw value leaked into log")
	}

	t.Setenv("JWT_TTL_MINUTES", strconv.FormatUint(maxJWTTTLMinutes+1, 10))
	if _, err := buildIssuer(discardMainLogger()); err != nil {
		t.Fatalf("overflow ttl should safely fall back: %v", err)
	}
	t.Setenv("JWT_TTL_MINUTES", strconv.FormatUint(maxJWTTTLMinutes, 10))
	if _, err := buildIssuer(discardMainLogger()); err != nil {
		t.Fatalf("max representable ttl rejected: %v", err)
	}

	t.Setenv("JWT_ISSUER", strings.Repeat("i", 65))
	if _, err := buildIssuer(discardMainLogger()); err == nil {
		t.Fatal("oversized issuer should fail startup")
	}
}

func TestBuildIssuerSupportsBoundedRollingJWTKeyring(t *testing.T) {
	oldSecret := strings.Repeat("o", 32)
	newSecret := strings.Repeat("n", 32)
	t.Setenv("JWT_TTL_MINUTES", "15")
	t.Setenv("JWT_ISSUER", "sentineledr-center")

	t.Setenv("JWT_SECRET", oldSecret)
	t.Setenv("JWT_PREVIOUS_SECRET", "")
	oldOnly, err := buildIssuer(discardMainLogger())
	if err != nil {
		t.Fatal(err)
	}
	oldToken, _, err := oldOnly.Issue(mainTestUserID, mainTestOrgID, "viewer", 1)
	if err != nil {
		t.Fatal(err)
	}

	// 先将新密钥作为 previous 分发，确保旧 active 实例签发的访问令牌仍可验证。
	t.Setenv("JWT_PREVIOUS_SECRET", newSecret)
	prepare, err := buildIssuer(discardMainLogger())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := prepare.Verify(oldToken); err != nil {
		t.Fatalf("prepare rejected old token: %v", err)
	}

	// 再交换 active/previous；旧 token 在重叠窗口有效，新 token 仅由新 active 签发。
	t.Setenv("JWT_SECRET", newSecret)
	t.Setenv("JWT_PREVIOUS_SECRET", oldSecret)
	activate, err := buildIssuer(discardMainLogger())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := activate.Verify(oldToken); err != nil {
		t.Fatalf("activate rejected old token: %v", err)
	}
	newToken, _, err := activate.Issue(mainTestUserID, mainTestOrgID, "viewer", 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := oldOnly.Verify(newToken); !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("old-only verifier accepted new token: %v", err)
	}

	// 等待完整 JWT TTL 后清退 previous，旧 token 必须失效。
	t.Setenv("JWT_PREVIOUS_SECRET", "")
	newOnly, err := buildIssuer(discardMainLogger())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newOnly.Verify(oldToken); !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("new-only verifier accepted retired old token: %v", err)
	}
}

func TestBuildIssuerRejectsInvalidPreviousWithoutLeakingValue(t *testing.T) {
	const previousSentinel = "previous-secret-sentinel-value-123456"
	t.Setenv("JWT_SECRET", "")
	t.Setenv("JWT_PREVIOUS_SECRET", previousSentinel)
	issuer, err := buildIssuer(discardMainLogger())
	if issuer != nil || err == nil {
		t.Fatalf("previous-only keyring accepted: issuer=%v err=%v", issuer, err)
	}
	if strings.Contains(err.Error(), previousSentinel) {
		t.Fatal("previous secret leaked into error")
	}

	t.Setenv("JWT_SECRET", strings.Repeat("a", 32))
	for name, previous := range map[string]string{
		"weak":      "too-short",
		"duplicate": strings.Repeat("a", 32),
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("JWT_PREVIOUS_SECRET", previous)
			if _, err := buildIssuer(discardMainLogger()); err == nil {
				t.Fatal("invalid previous key accepted")
			} else if strings.Contains(err.Error(), previous) {
				t.Fatal("previous secret leaked into error")
			}
		})
	}
}

func TestParseStrictBooleanDoesNotDefaultAmbiguousSecurityConfiguration(t *testing.T) {
	for _, value := range []string{"", "true", "false", "yes", "2", " 1x "} {
		if _, ok := parseStrictBoolean(value); ok {
			t.Fatalf("accepted ambiguous boolean %q", value)
		}
	}
	if value, ok := parseStrictBoolean("0"); !ok || value {
		t.Fatalf("zero parsed as value=%v ok=%v", value, ok)
	}
	if value, ok := parseStrictBoolean(" 1 "); !ok || !value {
		t.Fatalf("one parsed as value=%v ok=%v", value, ok)
	}
}

func TestParseOptionalStrictBooleanDefaultsRewrapOffOnlyWhenUnset(t *testing.T) {
	for _, value := range []string{"", "   "} {
		if enabled, ok := parseOptionalStrictBoolean(value); !ok || enabled {
			t.Fatalf("optional %q parsed as enabled=%v ok=%v", value, enabled, ok)
		}
	}
	if enabled, ok := parseOptionalStrictBoolean("1"); !ok || !enabled {
		t.Fatalf("one parsed as enabled=%v ok=%v", enabled, ok)
	}
	for _, value := range []string{"true", "yes", "2"} {
		if _, ok := parseOptionalStrictBoolean(value); ok {
			t.Fatalf("accepted ambiguous optional boolean %q", value)
		}
	}
}

func discardMainLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestNewAPIServerFreezesTransportBudgets(t *testing.T) {
	handler := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	srv := newAPIServer("127.0.0.1:0", handler)

	if srv.Addr != "127.0.0.1:0" || srv.Handler == nil {
		t.Fatalf("server wiring mismatch: addr=%q handler_nil=%v", srv.Addr, srv.Handler == nil)
	}
	if srv.ReadHeaderTimeout != 5*time.Second {
		t.Fatalf("ReadHeaderTimeout=%s, want 5s", srv.ReadHeaderTimeout)
	}
	if srv.ReadTimeout != 15*time.Second {
		t.Fatalf("ReadTimeout=%s, want 15s", srv.ReadTimeout)
	}
	if srv.WriteTimeout != 90*time.Second {
		t.Fatalf("WriteTimeout=%s, want 90s", srv.WriteTimeout)
	}
	if srv.IdleTimeout != 120*time.Second {
		t.Fatalf("IdleTimeout=%s, want 120s", srv.IdleTimeout)
	}
	if srv.MaxHeaderBytes != 32<<10 {
		t.Fatalf("MaxHeaderBytes=%d, want %d", srv.MaxHeaderBytes, 32<<10)
	}
}

type fakeAPIServer struct {
	listen    func() error
	shutdown  func(context.Context) error
	close     func() error
	listens   atomic.Int32
	shutdowns atomic.Int32
	closes    atomic.Int32
}

func (s *fakeAPIServer) ListenAndServe() error {
	s.listens.Add(1)
	if s.listen == nil {
		return http.ErrServerClosed
	}
	return s.listen()
}

func (s *fakeAPIServer) Shutdown(ctx context.Context) error {
	s.shutdowns.Add(1)
	if s.shutdown == nil {
		return nil
	}
	return s.shutdown(ctx)
}

func (s *fakeAPIServer) Close() error {
	s.closes.Add(1)
	if s.close == nil {
		return nil
	}
	return s.close()
}

func TestServeAPICancelGracefullyStops(t *testing.T) {
	started := make(chan struct{})
	stopped := make(chan struct{})
	var once sync.Once
	srv := &fakeAPIServer{
		listen: func() error {
			close(started)
			<-stopped
			return http.ErrServerClosed
		},
		shutdown: func(ctx context.Context) error {
			deadline, ok := ctx.Deadline()
			if !ok || time.Until(deadline) <= 0 || time.Until(deadline) > time.Second {
				t.Errorf("shutdown context has invalid deadline")
			}
			once.Do(func() { close(stopped) })
			return nil
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serveAPI(ctx, srv, 200*time.Millisecond, slog.Default()) }()
	<-started
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serveAPI: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("serveAPI did not finish after graceful shutdown")
	}
	if srv.shutdowns.Load() != 1 || srv.closes.Load() != 0 {
		t.Fatalf("shutdowns=%d closes=%d, want 1/0", srv.shutdowns.Load(), srv.closes.Load())
	}
}

func TestServeAPIShutdownDeadlineForcesClose(t *testing.T) {
	started := make(chan struct{})
	stopped := make(chan struct{})
	var once sync.Once
	srv := &fakeAPIServer{
		listen: func() error {
			close(started)
			<-stopped
			return http.ErrServerClosed
		},
		shutdown: func(ctx context.Context) error {
			<-ctx.Done()
			return ctx.Err()
		},
		close: func() error {
			once.Do(func() { close(stopped) })
			return nil
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serveAPI(ctx, srv, 30*time.Millisecond, slog.Default()) }()
	<-started
	cancel()

	select {
	case err := <-done:
		if err != errAPIServerShutdown {
			t.Fatalf("serveAPI error=%v, want fixed shutdown error", err)
		}
	case <-time.After(time.Second):
		t.Fatal("serveAPI did not force close after shutdown deadline")
	}
	if srv.shutdowns.Load() != 1 || srv.closes.Load() != 1 {
		t.Fatalf("shutdowns=%d closes=%d, want 1/1", srv.shutdowns.Load(), srv.closes.Load())
	}
}

type hostileServeError struct{}

func (hostileServeError) Error() string { panic("secret-error-body") }
func (hostileServeError) Is(error) bool { panic("secret-is-body") }

func TestServeAPIFailureAndPanicAreSynthetic(t *testing.T) {
	tests := []struct {
		name   string
		listen func() error
	}{
		{name: "unexpected nil", listen: func() error { return nil }},
		{name: "unexpected closed", listen: func() error { return http.ErrServerClosed }},
		{name: "hostile error", listen: func() error { return hostileServeError{} }},
		{name: "panic", listen: func() error { panic("secret-panic-body") }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := &fakeAPIServer{listen: tt.listen}
			err := serveAPI(context.Background(), srv, time.Second, slog.Default())
			if err != errAPIServerStopped {
				t.Fatalf("error identity=%T, want fixed server error", err)
			}
			if srv.shutdowns.Load() != 0 || srv.closes.Load() != 0 {
				t.Fatalf("unexpected shutdown side effects: shutdowns=%d closes=%d", srv.shutdowns.Load(), srv.closes.Load())
			}
		})
	}
}

func TestServeAPIPreCanceledContextDoesNotListen(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	srv := &fakeAPIServer{listen: func() error { return errors.New("must not run") }}
	if err := serveAPI(ctx, srv, time.Second, slog.Default()); err != nil {
		t.Fatalf("pre-canceled serveAPI: %v", err)
	}
	if srv.listens.Load() != 0 {
		t.Fatalf("ListenAndServe calls=%d, want 0", srv.listens.Load())
	}
}

func TestAPIServerReadTimeoutStopsSlowBodyAndRemainsHealthy(t *testing.T) {
	readFailed := make(chan struct{}, 1)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusOK)
			return
		}
		if _, err := io.ReadAll(r.Body); err != nil {
			readFailed <- struct{}{}
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	srv := newAPIServer("", handler)
	srv.ReadHeaderTimeout = 50 * time.Millisecond
	srv.ReadTimeout = 100 * time.Millisecond
	srv.WriteTimeout = time.Second
	srv.IdleTimeout = time.Second
	addr, closeServer := startTCPServer(t, srv)
	defer closeServer()

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := io.WriteString(conn, "POST / HTTP/1.1\r\nHost: test\r\nContent-Length: 10\r\n\r\nx"); err != nil {
		t.Fatalf("write partial body: %v", err)
	}
	select {
	case <-readFailed:
	case <-time.After(time.Second):
		t.Fatal("slow request body was not bounded by ReadTimeout")
	}

	client := &http.Client{Timeout: time.Second}
	resp, err := client.Get("http://" + addr + "/healthz")
	if err != nil {
		t.Fatalf("healthy request after slow body: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("healthy status=%d, want 200", resp.StatusCode)
	}
}

func TestAPIServerHeaderBudgetRejectsOversizeAndAcceptsNormalAuth(t *testing.T) {
	srv := newAPIServer("", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	addr, closeServer := startTCPServer(t, srv)
	defer closeServer()

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial oversize: %v", err)
	}
	request := "GET / HTTP/1.1\r\nHost: test\r\nX-Fill: " + strings.Repeat("a", 40<<10) + "\r\n\r\n"
	if _, err := io.WriteString(conn, request); err != nil {
		_ = conn.Close()
		t.Fatalf("write oversize header: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	status, err := bufio.NewReader(conn).ReadString('\n')
	_ = conn.Close()
	if err != nil {
		t.Fatalf("read oversize response: %v", err)
	}
	if !strings.Contains(status, "431 Request Header Fields Too Large") {
		t.Fatalf("oversize status=%q, want 431", strings.TrimSpace(status))
	}

	req, err := http.NewRequest(http.MethodGet, "http://"+addr+"/", nil)
	if err != nil {
		t.Fatalf("new normal request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+strings.Repeat("b", 2048))
	client := &http.Client{Timeout: time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("normal auth header request: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("normal auth header status=%d, want 200", resp.StatusCode)
	}
}

func TestAPIServerWriteTimeoutStopsSlowReader(t *testing.T) {
	writeFailed := make(chan struct{}, 1)
	chunk := make([]byte, 64<<10)
	srv := newAPIServer("", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		for range 1024 {
			if _, err := w.Write(chunk); err != nil {
				writeFailed <- struct{}{}
				return
			}
		}
	}))
	srv.ReadTimeout = time.Second
	srv.WriteTimeout = 75 * time.Millisecond
	addr, closeServer := startTCPServer(t, srv)
	defer closeServer()

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.Close() }()
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.SetReadBuffer(4 << 10)
	}
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: test\r\n\r\n"); err != nil {
		t.Fatalf("write request: %v", err)
	}
	select {
	case <-writeFailed:
	case <-time.After(2 * time.Second):
		t.Fatal("slow response reader was not bounded by WriteTimeout")
	}
}

func TestAPIServerIdleTimeoutClosesKeepAlive(t *testing.T) {
	srv := newAPIServer("", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "2")
		_, _ = w.Write([]byte("ok"))
	}))
	srv.IdleTimeout = 75 * time.Millisecond
	addr, closeServer := startTCPServer(t, srv)
	defer closeServer()

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.Close() }()
	reader := bufio.NewReader(conn)
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: test\r\n\r\n"); err != nil {
		t.Fatalf("write first request: %v", err)
	}
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatalf("read first response: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	time.Sleep(250 * time.Millisecond)
	_ = conn.SetDeadline(time.Now().Add(500 * time.Millisecond))
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: test\r\n\r\n")
	if _, err := http.ReadResponse(reader, nil); err == nil {
		t.Fatal("idle keep-alive connection remained usable past IdleTimeout")
	}
}

func startTCPServer(t *testing.T, srv *http.Server) (string, func()) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	done := make(chan struct{})
	go func() {
		_ = srv.Serve(listener)
		close(done)
	}()
	return listener.Addr().String(), func() {
		_ = srv.Close()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("test server did not stop")
		}
	}
}
