package sdnotify

import (
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeNotifyConn struct {
	written    string
	writeErr   error
	shortWrite bool
	panicWrite any
	panicClose any
	closed     bool
}

func (c *fakeNotifyConn) Write(p []byte) (int, error) {
	if c.panicWrite != nil {
		panic(c.panicWrite)
	}
	c.written = string(p)
	if c.shortWrite {
		return len(p) - 1, nil
	}
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	return len(p), nil
}

func (c *fakeNotifyConn) Close() error {
	if c.panicClose != nil {
		panic(c.panicClose)
	}
	c.closed = true
	return nil
}

func TestNotifyUnsetSocketIsNoop(t *testing.T) {
	called := false
	err := notify("READY=1", func(string) string { return "" }, func(string) (notifyConn, error) {
		called = true
		return nil, nil
	})
	if err != nil || called {
		t.Fatalf("unset notify socket = (err=%v, dialed=%v), want no-op", err, called)
	}
}

func TestNotifyFilesystemAndAbstractAddresses(t *testing.T) {
	for _, tc := range []struct {
		name string
		env  string
		want string
	}{
		{name: "filesystem", env: "/run/systemd/notify", want: "/run/systemd/notify"},
		{name: "abstract", env: "@systemd-notify", want: "\x00systemd-notify"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := &fakeNotifyConn{panicClose: "close sentinel"}
			var address string
			err := notify("WATCHDOG=1", func(string) string { return tc.env }, func(addr string) (notifyConn, error) {
				address = addr
				return conn, nil
			})
			if err != nil || address != tc.want || conn.written != "WATCHDOG=1" {
				t.Fatalf("notify = (err=%v,address=%q,written=%q), want (%q,%q)", err, address, conn.written, tc.want, "WATCHDOG=1")
			}
		})
	}
}

func TestNotifyRealUnixgramRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "notify.sock")
	listener, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatalf("ListenUnixgram: %v", err)
	}
	defer func() { _ = listener.Close() }()
	if err := notify("READY=1", func(string) string { return path }, dialUnixgram); err != nil {
		t.Fatalf("notify: %v", err)
	}
	if err := listener.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	buffer := make([]byte, 32)
	n, _, err := listener.ReadFromUnix(buffer)
	if err != nil {
		t.Fatalf("ReadFromUnix: %v", err)
	}
	if got := string(buffer[:n]); got != "READY=1" {
		t.Fatalf("notification = %q, want READY=1", got)
	}
}

func TestNotifyFailuresAreSynthetic(t *testing.T) {
	const secret = "sensitive-sdnotify-sentinel"
	for _, tc := range []struct {
		name  string
		state string
		env   string
		dial  notifyDialer
	}{
		{name: "invalid state", state: secret, env: "/run/notify", dial: func(string) (notifyConn, error) { return &fakeNotifyConn{}, nil }},
		{name: "nul address", state: "READY=1", env: "bad\x00" + secret, dial: func(string) (notifyConn, error) { return &fakeNotifyConn{}, nil }},
		{name: "dial error", state: "READY=1", env: secret, dial: func(string) (notifyConn, error) { return nil, errors.New(secret) }},
		{name: "nil conn", state: "READY=1", env: secret, dial: func(string) (notifyConn, error) { return nil, nil }},
		{name: "dial panic", state: "READY=1", env: secret, dial: func(string) (notifyConn, error) { panic(secret) }},
		{name: "write error", state: "READY=1", env: secret, dial: func(string) (notifyConn, error) { return &fakeNotifyConn{writeErr: errors.New(secret)}, nil }},
		{name: "short write", state: "READY=1", env: secret, dial: func(string) (notifyConn, error) { return &fakeNotifyConn{shortWrite: true}, nil }},
		{name: "write panic", state: "READY=1", env: secret, dial: func(string) (notifyConn, error) { return &fakeNotifyConn{panicWrite: secret}, nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := notify(tc.state, func(string) string { return tc.env }, tc.dial)
			if !errors.Is(err, errNotifyFailed) || strings.Contains(err.Error(), secret) {
				t.Fatalf("notify error = %v, want synthetic failure", err)
			}
		})
	}
}
