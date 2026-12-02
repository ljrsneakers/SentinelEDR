// Package sdnotify implements the minimal subset of the systemd sd_notify
// protocol needed for Type=notify services and the watchdog. It is a safe
// no-op when NOTIFY_SOCKET is unset (non-systemd hosts / other platforms).
package sdnotify

import (
	"errors"
	"net"
	"os"
	"strings"
)

var errNotifyFailed = errors.New("systemd notification failed")

type notifyConn interface {
	Write([]byte) (int, error)
	Close() error
}

type notifyDialer func(string) (notifyConn, error)

// Notify sends state to the systemd notification socket. Returns nil when no
// socket is configured.
func Notify(state string) error {
	return notify(state, os.Getenv, dialUnixgram)
}

func notify(state string, getenv func(string) string, dial notifyDialer) (err error) {
	defer func() {
		if recover() != nil {
			err = errNotifyFailed
		}
	}()
	if state != "READY=1" && state != "WATCHDOG=1" {
		return errNotifyFailed
	}
	addr := getenv("NOTIFY_SOCKET")
	if addr == "" {
		return nil
	}
	if strings.IndexByte(addr, 0) >= 0 {
		return errNotifyFailed
	}
	// Abstract namespace sockets start with '@'.
	if addr[0] == '@' {
		addr = "\x00" + addr[1:]
	}
	conn, dialErr := dial(addr)
	if dialErr != nil || conn == nil {
		return errNotifyFailed
	}
	defer func() { safeNotifyClose(conn) }()
	n, writeErr := conn.Write([]byte(state))
	if writeErr != nil || n != len(state) {
		return errNotifyFailed
	}
	return nil
}

func dialUnixgram(addr string) (notifyConn, error) {
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: addr, Net: "unixgram"})
	if err != nil {
		return nil, errNotifyFailed
	}
	return conn, nil
}

func safeNotifyClose(conn notifyConn) {
	defer func() { _ = recover() }()
	_ = conn.Close()
}

// Ready signals that the agent has finished startup (READY=1).
func Ready() error { return Notify("READY=1") }

// Watchdog pings the systemd watchdog (WATCHDOG=1).
func Watchdog() error { return Notify("WATCHDOG=1") }
