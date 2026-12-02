package network

// Network-security rule catalog. This file owns the pure detection logic that
// maps a single ConnInfo (plus the set of local listening ports) onto zero or
// more Detections.
//
// All package-level identifiers introduced here are prefixed with "rule" to
// avoid colliding with the sibling netfs.go (which uses the "netfs" prefix) and
// network.go (which owns the unprefixed core names). The only exception is the
// required entry point classify, whose signature is frozen by the collector
// contract.
//
// Every attack_type emitted here (c2, cryptominer, reverse_shell, backdoor,
// web_rce) resolves in the center's ATT&CK tacticLookup, so these events land on
// the kill chain with no center change.

import (
	"net"
	"strings"
)

// ruleMaxEvidence caps the length of an Evidence snippet in runes so a single
// detection never carries an over-long endpoint string into the event layer.
const ruleMaxEvidence = 120

// ruleC2Ports is a conservative set of TCP ports strongly associated with C2 /
// remote-access frameworks (Metasploit's 4444/4445, common bind-shell and IRC
// bot ports). Kept deliberately small and DISJOINT from ruleMinerPorts to hold
// down false positives.
var ruleC2Ports = map[int]bool{
	4444:  true,
	4445:  true,
	1337:  true,
	31337: true,
	6666:  true,
	6667:  true,
	12345: true,
	9001:  true,
}

// ruleMinerPorts is a conservative set of TCP ports used by public cryptomining
// pools (stratum). DISJOINT from ruleC2Ports so a port maps to at most one of
// the two "known bad port" rules.
var ruleMinerPorts = map[int]bool{
	3333:  true,
	5555:  true,
	7777:  true,
	14444: true,
	45700: true,
	3032:  true,
}

// ruleCommonEgressPorts are the ports a web server may legitimately reach out on
// (HTTP/S, DNS, and the usual backing stores). A web server connecting anywhere
// else is the SSRF/RCE-egress tell that webserver_outbound looks for.
var ruleCommonEgressPorts = map[int]bool{
	80:    true,
	443:   true,
	53:    true,
	3306:  true,
	5432:  true,
	6379:  true,
	11211: true,
	27017: true,
}

// ruleShellToolComms is the set of bare shells and netcat/socat-family tools. A
// process with one of these comms in TCP LISTEN is a classic bind backdoor
// regardless of bind address or port — no legitimate daemon is named
// sh/bash/nc/socat and listens.
var ruleShellToolComms = map[string]bool{
	"sh":     true,
	"bash":   true,
	"dash":   true,
	"zsh":    true,
	"ksh":    true,
	"nc":     true,
	"ncat":   true,
	"netcat": true,
	"socat":  true,
}

// ruleInterpreterComms is the set of scripting interpreters. These legitimately
// run app servers (Flask/Django `python … runserver`, `php -S`, Ruby WEBrick)
// that LISTEN on ordinary ports AND make routine outbound calls (a Laravel queue
// worker to a managed Redis/MySQL, a python cron to an HTTPS API, certbot to
// Let's Encrypt). So an interpreter socket is only treated as malicious with
// extra context: a LISTEN backdoor needs an exposed bind on a classic C2 port
// (rule 5), and an *outbound* reverse shell needs the remote port to be a classic
// C2 port (rule 3). Bare shells and nc/socat-family tools (ruleShellToolComms)
// carry no such benign case and stay unconditional in both rules.
var ruleInterpreterComms = map[string]bool{
	"perl":    true,
	"python":  true,
	"python3": true,
	"ruby":    true,
	"php":     true,
}

// ruleWebServerComms is the set of comms that indicate a web server / PHP
// worker. One of these making an outbound connection to an unusual port is the
// SSRF/RCE-egress tell.
var ruleWebServerComms = map[string]bool{
	"php-fpm": true,
	"php":     true,
	"php7":    true,
	"php8":    true,
	"nginx":   true,
	"apache2": true,
	"httpd":   true,
	"lsphp":   true,
	"caddy":   true,
}

// ruleIsTCP reports whether proto is a TCP variant ("tcp" or "tcp6").
func ruleIsTCP(proto string) bool {
	return strings.HasPrefix(proto, "tcp")
}

// ruleIsOutbound reports whether the socket is genuinely outbound: our local
// side is an ephemeral port, not a bound service. If the local port is a known
// listener in this snapshot, the socket is an inbound connection to a legitimate
// local service and must not be flagged as an outbound beacon.
func ruleIsOutbound(c ConnInfo, listeners map[int]bool) bool {
	return !listeners[c.LocalPort]
}

// ruleRoutableRemote reports whether ip is a real routable remote worth treating
// as a cross-host endpoint. It excludes the unspecified, loopback and link-local
// addresses that carry no cross-host meaning. Unlike a bare string match on
// "127.0.0.1", the net.IP classification covers the WHOLE loopback range
// (127.0.0.0/8 — including systemd-resolved's stub 127.0.0.53 and nginx
// same-host upstreams on 127.0.0.x — plus ::1 and IPv4-mapped ::ffff:127.x), the
// unspecified addresses (0.0.0.0, ::) and link-local unicast (169.254.0.0/16,
// fe80::/10). So a php/python worker doing a loopback DNS/IPC call is never
// mistaken for a cross-host beacon. Private RFC1918 space stays routable so
// LAN-internal C2 is still caught.
func ruleRoutableRemote(ip string) bool {
	p := net.ParseIP(ip)
	return p != nil && !p.IsUnspecified() && !p.IsLoopback() && !p.IsLinkLocalUnicast()
}

// ruleExposedListener reports whether a listener bound to ip is reachable from
// off-host. A loopback bind (127.0.0.0/8, ::1) is only reachable locally, so it
// cannot be a remotely-usable bind backdoor; every other bind — including the
// all-interfaces wildcard 0.0.0.0/:: — is externally exposed. An unparseable or
// empty bind address fails open (treated as exposed) so a genuine backdoor is
// never silently dropped on a parse miss.
func ruleExposedListener(ip string) bool {
	p := net.ParseIP(ip)
	return p == nil || !p.IsLoopback()
}

// ruleClip trims s to at most ruleMaxEvidence runes, appending an ellipsis when
// truncated. It is our local, dependency-free evidence shortener (the shared
// truncate helper is owned by network.go).
func ruleClip(s string) string {
	r := []rune(s)
	if len(r) <= ruleMaxEvidence {
		return s
	}
	return string(r[:ruleMaxEvidence]) + "..."
}

// classify runs the network-security rule catalog over one connection, using
// listeners (the set of local TCP LISTEN ports in the same snapshot) to tell an
// inbound connection to a legitimate local service from a genuinely outbound
// socket. Returns one Detection per fired rule (nil when clean); a single
// connection may fire more than one rule.
func classify(c ConnInfo, listeners map[int]bool) []Detection {
	// Lower-case the comm once for set lookups; keep the raw Comm for evidence.
	comm := strings.ToLower(c.Comm)

	var out []Detection

	tcp := ruleIsTCP(c.Proto)
	outbound := ruleIsOutbound(c, listeners)
	// "Live" outbound state for the port-based rules: an established beacon or a
	// half-open connect in progress.
	activeOut := tcp && outbound && (c.State == StateEstablished || c.State == StateSynSent)

	// 1) c2_port — outbound TCP to a known C2 / suspicious port. Gated on a
	// routable remote (like rules 3/4 and the ip-entity layer) so a loopback IPC
	// endpoint that happens to sit on a C2 port — e.g. supervisord's
	// inet_http_server on 127.0.0.1:9001, polled by the BaoTa panel — is not
	// mistaken for a beacon.
	if activeOut && ruleRoutableRemote(c.RemoteIP) && ruleC2Ports[c.RemotePort] {
		out = append(out, Detection{
			ID:         "c2_port",
			AttackType: "c2",
			Desc:       "outbound TCP to known C2 port",
			Weight:     88,
			Evidence:   "outbound connection to known C2 port",
		})
	}

	// 2) miner_pool — outbound TCP to a known cryptomining pool port. Carries the
	// same routable-remote gate as c2_port for structural symmetry: a real pool
	// is always cross-host, so this only precludes a loopback false positive and
	// never drops a genuine miner beacon.
	if activeOut && ruleRoutableRemote(c.RemoteIP) && ruleMinerPorts[c.RemotePort] {
		out = append(out, Detection{
			ID:         "miner_pool",
			AttackType: "cryptominer",
			Desc:       "outbound TCP to known cryptomining pool port",
			Weight:     90,
			Evidence:   "outbound connection to known mining-pool port",
		})
	}

	// 3) reverse_shell_conn — a shell / interpreter holding an established
	// outbound TCP socket to a routable remote. Composes with the process
	// collector. Bare shells and nc/socat-family tools fire unconditionally (no
	// daemon named sh/bash/nc/socat holds an outbound socket). Interpreters run
	// app servers and cron jobs that make routine outbound calls, so — mirroring
	// the backdoor_listener interpreter gate (rule 5) — they only fire when the
	// remote port is a classic C2 port; a benign python/php/ruby worker reaching a
	// normal service port is left to the behavioural process-collector signal.
	if tcp && c.State == StateEstablished && outbound && ruleRoutableRemote(c.RemoteIP) &&
		(ruleShellToolComms[comm] ||
			(ruleInterpreterComms[comm] && ruleC2Ports[c.RemotePort])) {
		out = append(out, Detection{
			ID:         "reverse_shell_conn",
			AttackType: "reverse_shell",
			Desc:       "shell/interpreter holds an established outbound connection",
			Weight:     85,
			Evidence:   "shell/interpreter has an established outbound socket",
		})
	}

	// 4) webserver_outbound — a web server reaching out to a non-standard port
	// suggests SSRF/RCE egress.
	if tcp && c.State == StateEstablished && outbound &&
		ruleRoutableRemote(c.RemoteIP) && ruleWebServerComms[comm] &&
		!ruleCommonEgressPorts[c.RemotePort] {
		out = append(out, Detection{
			ID:         "webserver_outbound",
			AttackType: "web_rce",
			Desc:       "web server made an outbound connection to an unusual port",
			Weight:     80,
			Evidence:   "web server outbound socket uses an unusual port",
		})
	}

	// 5) backdoor_listener — a listening bind backdoor. A bare shell or
	// nc/socat-family tool in LISTEN is a backdoor on any bind/port. An
	// interpreter in LISTEN is only treated as a backdoor when it is externally
	// exposed AND on a classic bind-shell/C2 port, because interpreters
	// legitimately run app servers (Flask/Django `runserver`, `php -S`, Ruby
	// WEBrick) that LISTEN on ordinary ports — reusing ruleShellComms here would
	// flag every such app server SevHigh.
	if tcp && c.State == StateListen &&
		(ruleShellToolComms[comm] ||
			(ruleInterpreterComms[comm] && ruleExposedListener(c.LocalIP) && ruleC2Ports[c.LocalPort])) {
		out = append(out, Detection{
			ID:         "backdoor_listener",
			AttackType: "backdoor",
			Desc:       "shell-like process is listening for inbound connections",
			Weight:     78,
			Evidence:   "shell-like process owns a listening socket",
		})
	}

	return out
}
