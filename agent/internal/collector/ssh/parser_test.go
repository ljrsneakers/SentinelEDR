package ssh

import "testing"

func TestParse(t *testing.T) {
	cases := []struct {
		name string
		line string
		ok   bool
		want Record
	}{
		{
			name: "failed password root",
			line: "May 5 03:22:01 host sshd[1234]: Failed password for root from 1.2.3.4 port 54321 ssh2",
			ok:   true,
			want: Record{Outcome: OutcomeFailed, Method: "password", User: "root", IP: "1.2.3.4", Port: 54321, Times: 1},
		},
		{
			name: "failed password invalid user",
			line: "May 5 03:22:02 host sshd[1234]: Failed password for invalid user admin from 5.6.7.8 port 40000 ssh2",
			ok:   true,
			want: Record{Outcome: OutcomeFailed, Method: "password", User: "admin", IP: "5.6.7.8", Port: 40000, Invalid: true, Times: 1},
		},
		{
			name: "accepted publickey",
			line: "May 5 03:23:00 host sshd[1300]: Accepted publickey for deploy from 10.0.0.9 port 22000 ssh2",
			ok:   true,
			want: Record{Outcome: OutcomeAccepted, Method: "publickey", User: "deploy", IP: "10.0.0.9", Port: 22000, Times: 1},
		},
		{
			// PAM distros (RHEL/CentOS) log password guessing against a VALID
			// account as "Failed keyboard-interactive/pam for <user> ..." with no
			// "invalid user" and no "Invalid user" line — the previously-uncounted
			// brute-force. Method must be captured verbatim (m[1]) with the user in
			// its original position (m[3]).
			name: "failed keyboard-interactive pam valid user",
			line: "May 5 03:22:10 host sshd[1234]: Failed keyboard-interactive/pam for root from 45.9.148.99 port 40000 ssh2",
			ok:   true,
			want: Record{Outcome: OutcomeFailed, Method: "keyboard-interactive/pam", User: "root", IP: "45.9.148.99", Port: 40000, Times: 1},
		},
		{
			name: "accepted keyboard-interactive pam",
			line: "May 5 03:23:10 host sshd[1300]: Accepted keyboard-interactive/pam for deploy from 10.0.0.9 port 22000 ssh2",
			ok:   true,
			want: Record{Outcome: OutcomeAccepted, Method: "keyboard-interactive/pam", User: "deploy", IP: "10.0.0.9", Port: 22000, Times: 1},
		},
		{
			// The "/submethod" suffix is optional: a bare keyboard-interactive line
			// must parse too.
			name: "failed keyboard-interactive no submethod",
			line: "May 5 03:22:20 host sshd[1234]: Failed keyboard-interactive for admin from 45.9.148.99 port 40001 ssh2",
			ok:   true,
			want: Record{Outcome: OutcomeFailed, Method: "keyboard-interactive", User: "admin", IP: "45.9.148.99", Port: 40001, Times: 1},
		},
		{
			name: "invalid user line",
			line: "May 5 03:24:00 host sshd[1400]: Invalid user oracle from 9.9.9.9 port 33333",
			ok:   true,
			want: Record{Outcome: OutcomeInvalid, User: "oracle", IP: "9.9.9.9", Port: 33333, Invalid: true, Times: 1},
		},
		{
			name: "repeated collapse",
			line: "May 5 03:25:00 host sshd[1500]: message repeated 5 times: [ Failed password for root from 1.2.3.4 port 54321 ssh2]",
			ok:   true,
			want: Record{Outcome: OutcomeFailed, Method: "password", User: "root", IP: "1.2.3.4", Port: 54321, Times: 5},
		},
		{
			name: "irrelevant line",
			line: "May 5 03:26:00 host sshd[1600]: Server listening on 0.0.0.0 port 22.",
			ok:   false,
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := Parse(c.line)
			if ok != c.ok {
				t.Fatalf("ok = %v, want %v", ok, c.ok)
			}
			if !ok {
				return
			}
			if got.Outcome != c.want.Outcome || got.User != c.want.User || got.IP != c.want.IP ||
				got.Port != c.want.Port || got.Method != c.want.Method || got.Invalid != c.want.Invalid ||
				got.Times != c.want.Times {
				t.Errorf("Parse() = %+v, want %+v", got, c.want)
			}
		})
	}
}

func TestParseModernOpenSSHProcessTag(t *testing.T) {
	// OpenSSH 9.8 split the per-session work into an "sshd-session[pid]" binary
	// and 9.9 further split the pre-auth phase into "sshd-auth[pid]"; the auth
	// message text is unchanged, only the syslog program tag. A parser anchored
	// on the bare "sshd[" tag goes completely blind to every Failed/Accepted/
	// Invalid line on any host running OpenSSH >= 9.8 (Debian 13, Ubuntu 24.10+,
	// Fedora 40+). These cases lock in that all three tags parse identically.
	cases := []struct {
		name string
		line string
		want Record
	}{
		{
			name: "sshd-session failed password",
			line: "2026-06-13T01:24:26+00:00 host sshd-session[256]: Failed password for root from 45.9.148.99 port 54218 ssh2",
			want: Record{Outcome: OutcomeFailed, Method: "password", User: "root", IP: "45.9.148.99", Port: 54218, Times: 1},
		},
		{
			name: "sshd-session failed invalid user",
			line: "2026-06-13T01:24:27+00:00 host sshd-session[261]: Failed password for invalid user cloud from 45.9.148.99 port 57404 ssh2",
			want: Record{Outcome: OutcomeFailed, Method: "password", User: "cloud", IP: "45.9.148.99", Port: 57404, Invalid: true, Times: 1},
		},
		{
			name: "sshd-session invalid user line",
			line: "2026-06-13T01:24:27+00:00 host sshd-session[261]: Invalid user cloud from 45.9.148.99 port 57404",
			want: Record{Outcome: OutcomeInvalid, User: "cloud", IP: "45.9.148.99", Port: 57404, Invalid: true, Times: 1},
		},
		{
			name: "sshd-session accepted publickey",
			line: "2026-06-13T01:25:00+00:00 host sshd-session[300]: Accepted publickey for deploy from 45.9.148.99 port 22000 ssh2",
			want: Record{Outcome: OutcomeAccepted, Method: "publickey", User: "deploy", IP: "45.9.148.99", Port: 22000, Times: 1},
		},
		{
			name: "sshd-auth failed password (9.9 pre-auth split)",
			line: "2026-06-13T01:26:00+00:00 host sshd-auth[412]: Failed password for root from 45.9.148.99 port 40000 ssh2",
			want: Record{Outcome: OutcomeFailed, Method: "password", User: "root", IP: "45.9.148.99", Port: 40000, Times: 1},
		},
		{
			name: "sshd-session repeated collapse",
			line: "2026-06-13T01:27:00+00:00 host sshd-session[500]: message repeated 5 times: [ Failed password for root from 45.9.148.99 port 54321 ssh2]",
			want: Record{Outcome: OutcomeFailed, Method: "password", User: "root", IP: "45.9.148.99", Port: 54321, Times: 5},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := Parse(c.line)
			if !ok {
				t.Fatalf("Parse() ok = false, want true (modern OpenSSH tag went unparsed)")
			}
			if got.Outcome != c.want.Outcome || got.User != c.want.User || got.IP != c.want.IP ||
				got.Port != c.want.Port || got.Method != c.want.Method || got.Invalid != c.want.Invalid ||
				got.Times != c.want.Times {
				t.Errorf("Parse() = %+v, want %+v", got, c.want)
			}
		})
	}
}

// TestParseRejectsUnknownSSHDSuffixTag locks in the precision half of the fix:
// only the two known auth-carrying tags (sshd-session, sshd-auth) are accepted.
// An unrelated program whose tag merely starts with "sshd-" (or any other tag)
// must not be able to inject a spoofed auth event.
func TestParseRejectsUnknownSSHDSuffixTag(t *testing.T) {
	lines := []string{
		"May 5 host sshd-keygen[1]: Failed password for root from 45.9.148.99 port 22 ssh2",
		"May 5 host sshd-monitor[1]: Invalid user root from 45.9.148.99 port 22",
		"May 5 host sshd-session-helper[1]: Accepted password for root from 45.9.148.99 port 22 ssh2",
	}
	for _, line := range lines {
		if rec, ok := Parse(line); ok {
			t.Errorf("unknown sshd-suffix tag parsed as auth event: %q -> %+v", line, rec)
		}
	}
}

func TestIsFailure(t *testing.T) {
	if !(Record{Outcome: OutcomeFailed}).IsFailure() {
		t.Error("failed should count as failure")
	}
	if !(Record{Outcome: OutcomeInvalid}).IsFailure() {
		t.Error("invalid_user should count as failure")
	}
	if (Record{Outcome: OutcomeAccepted}).IsFailure() {
		t.Error("accepted must not count as failure")
	}
}

func TestParseRejectsSpoofedSourceInvalidIPAndPort(t *testing.T) {
	lines := []string{
		"May 5 host app[1]: Failed password for root from 45.9.148.99 port 22",
		"May 5 host sshd[1]: Failed password for root from not-an-ip port 22",
		"May 5 host sshd[1]: Failed password for root from 45.9.148.99 port 0",
		"May 5 host sshd[1]: Accepted password for root from 45.9.148.99 port 65536",
	}
	for _, line := range lines {
		if rec, ok := Parse(line); ok {
			t.Errorf("spoofed or malformed line parsed: %+v", rec)
		}
	}
}

func TestParseCapsRepeatedAttempts(t *testing.T) {
	line := "May 5 host sshd[1]: message repeated 999999999 times: [ Failed password for root from 45.9.148.99 port 22]"
	rec, ok := Parse(line)
	if !ok || rec.Times != maxRepeatedAttempts {
		t.Fatalf("repeated attempts: ok=%v times=%d", ok, rec.Times)
	}
}

func TestParseCanonicalizesIPv6(t *testing.T) {
	rec, ok := Parse("May 5 host sshd[1]: Failed password for root from 2001:0db8:0:0::1 port 22")
	if !ok || rec.IP != "2001:db8::1" {
		t.Fatalf("IPv6 parse: ok=%v ip=%q", ok, rec.IP)
	}
}

// TestParseAnchorsIPToRealSourceUnderUsernameInjection locks in M4.447a: the
// SSH protocol allows arbitrary usernames (spaces included) and sshd logs a
// failed/invalid login's username verbatim, so an attacker can authenticate as
// the literal username `x from 1.2.3.4 port 22` to embed a spoofed
// " from <ip> port <port>" BEFORE sshd's own real one. A username captured with
// `\S+` stops at the first space and binds the attacker-chosen IP; the greedy
// `.+` capture anchors to the LAST " from <ip> port <port>" — sshd's real
// suffix — so brute-force attribution (and any block_ip recommendation) targets
// the genuine source, not the injected decoy.
func TestParseAnchorsIPToRealSourceUnderUsernameInjection(t *testing.T) {
	const real = "45.9.148.99"
	cases := []struct {
		name string
		line string
		want Record
	}{
		{
			name: "failed password invalid user with injected from/port",
			line: "May 5 host sshd[1]: Failed password for invalid user x from 1.2.3.4 port 22 from 45.9.148.99 port 33333 ssh2",
			want: Record{Outcome: OutcomeFailed, Method: "password", IP: real, Port: 33333, Invalid: true, Times: 1},
		},
		{
			name: "invalid user line with injected from/port",
			line: "May 5 host sshd[1]: Invalid user x from 1.2.3.4 port 22 from 45.9.148.99 port 33333",
			want: Record{Outcome: OutcomeInvalid, IP: real, Port: 33333, Invalid: true, Times: 1},
		},
		{
			name: "accepted line with injected from/port",
			line: "May 5 host sshd[1]: Accepted password for x from 1.2.3.4 port 22 from 45.9.148.99 port 33333 ssh2",
			want: Record{Outcome: OutcomeAccepted, Method: "password", IP: real, Port: 33333, Times: 1},
		},
		{
			name: "modern sshd-session tag with injected from/port",
			line: "2026-06-13T01:24:27+00:00 host sshd-session[261]: Failed password for invalid user x from 1.2.3.4 port 22 from 45.9.148.99 port 33333 ssh2",
			want: Record{Outcome: OutcomeFailed, Method: "password", IP: real, Port: 33333, Invalid: true, Times: 1},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := Parse(c.line)
			if !ok {
				t.Fatalf("Parse() ok = false, want true")
			}
			if got.IP != c.want.IP {
				t.Errorf("IP = %q, want the REAL source %q (spoofed decoy must not win)", got.IP, c.want.IP)
			}
			if got.Port != c.want.Port || got.Outcome != c.want.Outcome ||
				got.Method != c.want.Method || got.Invalid != c.want.Invalid || got.Times != c.want.Times {
				t.Errorf("Parse() = %+v, want IP/Port/Outcome/Method/Invalid/Times %+v", got, c.want)
			}
		})
	}
}
