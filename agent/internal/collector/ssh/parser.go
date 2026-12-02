// Package ssh parses sshd auth logs and detects brute-force activity.
package ssh

import (
	"net"
	"regexp"
	"strconv"
	"strings"
)

// Outcome classifies an authentication log line.
type Outcome string

const (
	OutcomeFailed   Outcome = "failed"       // Failed password/publickey
	OutcomeAccepted Outcome = "accepted"     // Accepted password/publickey
	OutcomeInvalid  Outcome = "invalid_user" // Invalid user X from Y
)

// Record is the structured result of parsing one auth.log line.
type Record struct {
	Outcome Outcome
	User    string
	IP      string
	Port    int
	Method  string // password | publickey | keyboard-interactive[/submethod]
	Invalid bool   // login attempt targeted a non-existent user
	Times   int    // syslog "message repeated N times" collapsing (>=1)
}

// IsFailure reports whether the record counts toward brute-force scoring.
func (r Record) IsFailure() bool {
	return r.Outcome == OutcomeFailed || r.Outcome == OutcomeInvalid
}

// The auth-method alternation must include the keyboard-interactive family, not
// just password/publickey: on PAM-based distros (RHEL/CentOS/Fedora, and any host
// with KbdInteractiveAuthentication yes) sshd logs password guessing as
// "Failed keyboard-interactive/pam for <user> ...". Because a brute-force against
// a VALID account emits no "Invalid user" line either, omitting this method left
// every such attack completely uncounted. The "/submethod" suffix (e.g. /pam) is
// optional. none/hostbased/gssapi-* are deliberately excluded — they are not
// password-guessing and would only add noise to the failure count.
//
// The OUTER group is capturing on purpose: Parse() reads the method out of
// m[1], so every subsequent submatch index (invalid/user/ip/port) keeps its
// original position. Only the inner "/submethod" group is non-capturing.
const authMethodAlt = `(password|publickey|keyboard-interactive(?:/\S+)?)`

// procTag matches the syslog program tag that carries an sshd authentication
// message, across the OpenSSH privilege-separation refactor. Through 9.7 every
// auth line was tagged "sshd[pid]". OpenSSH 9.8 (2024-07) split the per-session
// work into a separate "sshd-session[pid]" binary, so on any host shipping >= 9.8
// (Debian 13, Ubuntu 24.10+, Fedora 40+, and the 2024.11+ rolling distros) the
// Failed/Accepted/"Invalid user" lines are tagged "sshd-session[pid]" instead;
// 9.9 (2024-09) further split the pre-auth phase into "sshd-auth[pid]". The auth
// message text is byte-identical across all three — only the program tag changed.
// Anchoring on the bare "sshd[" tag therefore went TOTALLY BLIND to every auth
// event on a modern server (no brute-force scoring, no accepted-login tracking,
// no invalid-user signal). The "-session"/"-auth" suffix is optional and kept
// exact (an unknown "sshd-<other>" tag is deliberately NOT matched, so unrelated
// programs cannot spoof an auth event); the non-capturing group keeps every
// downstream submatch index (method/invalid/user/ip/port) in its original slot.
const procTag = `sshd(?:-session|-auth)?\[\d+\]:`

// The username field is captured with a greedy `.+` (not `\S+`) so the source
// IP anchors to the LAST " from <ip> port <port>" in the message, not the first.
// The SSH protocol permits arbitrary usernames including spaces, and sshd logs a
// failed/invalid login's username VERBATIM. An attacker who authenticates as the
// literal username `x from 1.2.3.4 port 22` produces
//
//	Failed password for invalid user x from 1.2.3.4 port 22 from <REAL_IP> port <REAL_PORT> ssh2
//
// A `\S+` username stops at the first space, so ` from (\S+) port (\d+)` then
// binds the ATTACKER-CHOSEN `1.2.3.4` — a spoofed source that would be scored,
// trace-keyed, and (with auto-response) proposed for block_ip, letting an
// attacker poison brute-force attribution and get an innocent third party
// blocked. Because sshd always appends its own ` from <real> port <real>` AFTER
// the username, the real source is the LAST such pattern; the greedy `.+`
// backtracks to it (RE2, linear — no ReDoS). The username itself is never
// emitted (the SSH collector deliberately omits usernames), so a `.+` that
// absorbs the injected text into the User field leaks nothing.
var (
	reFailed   = regexp.MustCompile(procTag + ` (?:message repeated \d+ times: \[ )?Failed ` + authMethodAlt + ` for (invalid user )?(.+) from (\S+) port (\d+)`)
	reAccepted = regexp.MustCompile(procTag + ` Accepted ` + authMethodAlt + ` for (.+) from (\S+) port (\d+)`)
	reInvalid  = regexp.MustCompile(procTag + ` Invalid user (.+) from (\S+)(?: port (\d+))?`)
	reRepeated = regexp.MustCompile(procTag + ` message repeated (\d+) times:`)
)

const maxRepeatedAttempts = 4096

// Parse extracts a Record from a single log line. ok is false for lines that
// are not authentication-relevant. It tolerates any timestamp prefix (syslog
// or journald) because it matches on the message substring.
func Parse(line string) (rec Record, ok bool) {
	times := 1
	if m := reRepeated.FindStringSubmatch(line); m != nil {
		if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
			times = n
			if times > maxRepeatedAttempts {
				times = maxRepeatedAttempts
			}
		}
	}

	if m := reFailed.FindStringSubmatch(line); m != nil {
		port, portOK := sshPort(m[5])
		ip, ipOK := sshIP(m[4])
		if !portOK || !ipOK {
			return Record{}, false
		}
		return Record{
			Outcome: OutcomeFailed,
			Method:  m[1],
			Invalid: m[2] != "",
			User:    m[3],
			IP:      ip,
			Port:    port,
			Times:   times,
		}, true
	}

	if m := reAccepted.FindStringSubmatch(line); m != nil {
		port, portOK := sshPort(m[4])
		ip, ipOK := sshIP(m[3])
		if !portOK || !ipOK {
			return Record{}, false
		}
		return Record{
			Outcome: OutcomeAccepted,
			Method:  m[1],
			User:    m[2],
			IP:      ip,
			Port:    port,
			Times:   times,
		}, true
	}

	if m := reInvalid.FindStringSubmatch(line); m != nil {
		port := 0
		if m[3] != "" {
			var portOK bool
			port, portOK = sshPort(m[3])
			if !portOK {
				return Record{}, false
			}
		}
		ip, ipOK := sshIP(m[2])
		if !ipOK {
			return Record{}, false
		}
		return Record{
			Outcome: OutcomeInvalid,
			User:    m[1],
			IP:      ip,
			Port:    port,
			Invalid: true,
			Times:   times,
		}, true
	}

	return Record{}, false
}

func sshIP(value string) (string, bool) {
	ip := net.ParseIP(strings.Trim(value, "[]"))
	if ip == nil {
		return "", false
	}
	return ip.String(), true
}

func sshPort(value string) (int, bool) {
	port, err := strconv.Atoi(value)
	return port, err == nil && port >= 1 && port <= 65535
}
