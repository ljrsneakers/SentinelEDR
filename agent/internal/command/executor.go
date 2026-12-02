// Package command executes center→agent instructions (decoded from the
// heartbeat response) by driving a host firewall backend, and produces acks
// that report each outcome back to the center on the next heartbeat.
//
// The package is deliberately decoupled from the transport/wire types: package
// main is the composition root that translates between the wire representation
// and the Command/Ack types defined here. It is likewise decoupled from the
// concrete response manager and depends only on the small Firewaller interface,
// which response.Manager satisfies.
//
// Because this code drives host firewall changes, every command's IP is
// validated before any firewall dispatch. Execution is resilient: a single bad
// command (invalid action or unparseable IP) yields a StatusFailed ack rather
// than aborting the batch or wedging the heartbeat loop.
package command

import (
	"context"
	"log/slog"
	"net"
	"strings"
	"time"
	"unicode/utf8"
)

// Command actions.
const (
	ActionBlockIP   = "block_ip"
	ActionUnblockIP = "unblock_ip"
)

// Ack status values (must match the center's expected wire values).
const (
	StatusAcked  = "acked"
	StatusFailed = "failed"
)

const (
	maxCommandIDBytes     = 36
	maxCommandActionBytes = 32
	maxCommandIPBytes     = 64
	maxCommandReasonBytes = 4096
	maxCommandTTLSeconds  = int64(9223372036) // floor(MaxInt64 / time.Second)
)

// Command is a center→agent instruction to execute (already decoded from the
// heartbeat response by package main). Action is ActionBlockIP/ActionUnblockIP;
// IP is the textual target; TTLSec is a block-lease hint (0 => manager default).
// Reason remains wire-compatible input but is validated and discarded before
// the privileged Firewaller boundary.
type Command struct {
	ID     string
	Action string
	IP     string
	Reason string
	TTLSec int
}

// Ack reports one command's outcome, echoed back to the center on the next
// heartbeat. Status is StatusAcked (executed) or StatusFailed; Detail carries
// the error/skip reason when failed.
type Ack struct {
	ID     string
	Status string
	Detail string
}

// Firewaller is the subset of the host response manager the executor drives.
// IPs handed to it are already validated (non-nil). BlockIP applies a lease of
// ttl (0 => manager default/permanent). Free-form command reason text is never
// handed to this privileged extension boundary. Both operations are idempotent
// host-side, so re-delivery of a command is safe.
type Firewaller interface {
	BlockIP(ctx context.Context, ip net.IP, ttl time.Duration) error
	UnblockIP(ctx context.Context, ip net.IP) error
}

// Executor runs commands against a Firewaller.
type Executor struct {
	fw  Firewaller
	log *slog.Logger
}

// New builds an Executor. log nil => slog.Default().
func New(fw Firewaller, log *slog.Logger) *Executor {
	if log == nil {
		log = slog.Default()
	}
	return &Executor{fw: fw, log: log}
}

// Run executes each command in order and returns one Ack per command (same
// order). It never returns an error and never panics on bad input: an invalid
// action or unparseable IP yields a StatusFailed ack with a descriptive Detail,
// so one bad command cannot abort the batch or wedge the heartbeat loop. A nil
// receiver or nil Firewaller returns a StatusFailed ack for every command
// (executor disabled) rather than panicking.
func (e *Executor) Run(ctx context.Context, cmds []Command) []Ack {
	acks := make([]Ack, 0, len(cmds))
	for _, c := range cmds {
		acks = append(acks, e.safeRunOne(ctx, c))
	}
	return acks
}

// safeRunOne isolates the host firewall boundary per command. A broken backend
// must not terminate the agent or suppress later commands in the same batch,
// and recovered values must never become logs or heartbeat acknowledgements.
func (e *Executor) safeRunOne(ctx context.Context, c Command) (ack Ack) {
	ack = Ack{ID: safeCommandAckID(c.ID), Status: StatusFailed, Detail: "command execution failed"}
	defer func() {
		if recover() != nil && e != nil {
			safeCommandLog(e.log, slog.LevelError, "command execution failed")
		}
	}()
	return e.runOne(ctx, c)
}

// runOne executes a single command and produces its ack. It is a helper for Run
// and applies the exact per-command behavior documented on Run.
func (e *Executor) runOne(ctx context.Context, c Command) Ack {
	ack := Ack{ID: safeCommandAckID(c.ID)}

	// Executor disabled: nil receiver or no firewall backend wired up.
	if e == nil || e.fw == nil {
		ack.Status = StatusFailed
		ack.Detail = "executor disabled"
		return ack
	}
	if !validCommandID(c.ID) ||
		!validCommandText(c.Action, maxCommandActionBytes, false) ||
		!validCommandText(c.IP, maxCommandIPBytes, false) ||
		!validCommandText(c.Reason, maxCommandReasonBytes, true) ||
		c.TTLSec < 0 || int64(c.TTLSec) > maxCommandTTLSeconds {
		ack.Status = StatusFailed
		ack.Detail = "invalid command"
		safeCommandLog(e.log, slog.LevelWarn, "command rejected: invalid fields")
		return ack
	}

	// Validate the target IP before touching the host firewall.
	ip := net.ParseIP(strings.TrimSpace(c.IP))
	if ip == nil {
		ack.Status = StatusFailed
		ack.Detail = "invalid ip"
		safeCommandLog(e.log, slog.LevelWarn, "command rejected: invalid ip")
		return ack
	}

	var err error
	switch c.Action {
	case ActionBlockIP:
		err = e.fw.BlockIP(ctx, ip, time.Duration(c.TTLSec)*time.Second)
	case ActionUnblockIP:
		err = e.fw.UnblockIP(ctx, ip)
	default:
		ack.Status = StatusFailed
		ack.Detail = "unknown action"
		safeCommandLog(e.log, slog.LevelWarn, "command rejected: unknown action")
		return ack
	}

	if err != nil {
		ack.Status = StatusFailed
		ack.Detail = "command execution failed"
		safeCommandLog(e.log, slog.LevelError, "command execution failed", "id", ack.ID, "action", c.Action, "ip", ip.String())
		return ack
	}

	ack.Status = StatusAcked
	safeCommandLog(e.log, slog.LevelInfo, "command executed", "id", ack.ID, "action", c.Action, "ip", ip.String())
	return ack
}

func safeCommandAckID(id string) string {
	if validCommandID(id) {
		return id
	}
	return ""
}

func validCommandID(value string) bool {
	if len(value) != maxCommandIDBytes || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	for i, c := range []byte(value) {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f', c >= 'A' && c <= 'F':
		default:
			return false
		}
	}
	return true
}

// Logging is best-effort diagnostics. A broken Handler must not turn a
// completed firewall mutation into a failed ack or escape the per-command
// recovery boundary while it is already handling another dependency panic.
func safeCommandLog(log *slog.Logger, level slog.Level, message string, args ...any) {
	if log == nil {
		return
	}
	defer func() { _ = recover() }()
	log.Log(context.Background(), level, message, args...)
}

func validCommandText(value string, maxBytes int, allowEmpty bool) bool {
	if (!allowEmpty && value == "") || len(value) > maxBytes || !utf8.ValidString(value) {
		return false
	}
	return !strings.ContainsAny(value, "\x00\r\n")
}
