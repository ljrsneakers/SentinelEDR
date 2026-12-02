package process

// Process-security rule catalog. This file owns the pure detection logic that
// maps a single ProcInfo (plus PID lineage) onto zero or more Detections.
//
// All package-level identifiers introduced here are prefixed with "rule" to
// avoid colliding with the sibling procfs.go (which uses the "proc" prefix).
// The only exception is the required entry point classify, whose signature is
// frozen by the collector contract.

import (
	"regexp"
	"strings"
)

// ruleMinerNames holds known cryptominer process / executable base names.
var ruleMinerNames = map[string]bool{
	"xmrig":        true,
	"xmr-stak":     true,
	"minerd":       true,
	"cpuminer":     true,
	"cgminer":      true,
	"bfgminer":     true,
	"kinsing":      true,
	"kdevtmpfsi":   true,
	"sysrv":        true,
	"ddgs":         true,
	"watchdogs":    true,
	"nanominer":    true,
	"phoenixminer": true,
	"t-rex":        true,
	"lolminer":     true,
}

// ruleWebServerComms is the set of parent comms that indicate a web server.
// A shell/recon child of one of these is the classic webshell-RCE tell.
var ruleWebServerComms = map[string]bool{
	"php-fpm":      true,
	"php":          true,
	"php7":         true,
	"php8":         true,
	"nginx":        true,
	"apache2":      true,
	"httpd":        true,
	"httpd.worker": true,
	"caddy":        true,
	"lsphp":        true,
}

// ruleShellReconComms is the set of shell / recon tool comms that are
// suspicious when spawned directly by a web server.
var ruleShellReconComms = map[string]bool{
	"sh":      true,
	"bash":    true,
	"dash":    true,
	"zsh":     true,
	"ksh":     true,
	"python":  true,
	"python3": true,
	"perl":    true,
	"ruby":    true,
	"nc":      true,
	"ncat":    true,
	"netcat":  true,
	"curl":    true,
	"wget":    true,
	"whoami":  true,
	"id":      true,
	"uname":   true,
}

// ruleFakeKthreadNames are userland names that mimic real kernel threads.
var ruleFakeKthreadNames = map[string]bool{
	"kdevtmpfsi":   true,
	"kthreaddi":    true,
	"kworkerr":     true,
	"kswap0":       true,
	"kaudit":       true,
	"kacpi_notify": true,
}

// ruleInteractiveShellRe matches an interactive shell invocation ("sh -i",
// "bash -i", "dash -i", "zsh -i", "ksh -i", "ash -i") with both the shell name
// and the -i flag anchored to a token boundary. The leading \b stops "ssh -i
// <keyfile>" (and rsync/git/scp-over-ssh, whose argv embeds it) from matching:
// there is no word boundary inside "ssh". The trailing \b stops a benign script
// flag such as "deploy.sh -input" from matching the bare -i token.
var ruleInteractiveShellRe = regexp.MustCompile(`\b(bash|dash|zsh|ksh|ash|sh) -i\b`)

// ruleMinerPortRe matches a known mining-pool port, but ONLY when the host:port
// endpoint is introduced by a pool-URL flag ("-o <host>:<port>" or
// "--url=<host>:<port>"). The pool port still ends at a non-digit or
// end-of-string, so a benign 5-digit port such as ":33333" (which only has the
// pool port ":3333" as a prefix) is not misread as a mining signature.
//
// The "-o"/"--url" gate is essential. The bare port list — 3333/5555/7777 in
// particular — collides with ubiquitous benign host:port endpoints that a bare
// ":<pool-port>" match read as a cryptominer at Weight 92 (SevCritical, an
// auto-block tier), false-blocking the host: Android Debug Bridge
// ("adb connect 10.0.0.5:5555"), a Docker port map ("-p 7777:7777"), an SSH
// tunnel ("-L 3333:localhost:3333"), a dev/proxy upstream. None of these carry
// a pool-URL flag. Real miner cmdlines (xmrig/minerd) introduce the pool with
// "-o"/"--url", so the gate keeps recall for the pool-endpoint form while
// dropping the bare collision. The flag must be separately spelled (space- or
// '='-separated): a glued short form ("-o<host>:<port>") is out of scope, as is
// a pool referenced without either flag — those are still caught by the miner
// name list, the stratum scheme, or the pool-host token.
var ruleMinerPortRe = regexp.MustCompile(`(?:^|\s)(?:-o|--url)[=\s]\S*:(3333|5555|7777|14444|45700)(\D|$)`)

// ruleDownloadPipeShellRe matches a pipe into a shell interpreter ("| sh",
// "|sh", "| bash", "| dash", ...) where the shell name ends at a word boundary.
// An optional run of leading wrapper tokens — environment assignments
// ("LC_ALL=C", "http_proxy=..."), or one of sudo/env/exec/nice/command/setsid/
// nohup — is skipped between the pipe and the shell: the download-and-execute is
// identical whether the payload is fed to a bare "| bash" or to "| LC_ALL=C bash"
// / "| sudo bash" / "| exec bash", and writing an env prefix or a privilege/exec
// wrapper was a trivial evasion of the bare-name form. A wrapper carrying its own
// flag arguments ("sudo -u nobody bash", "stdbuf -oL bash") is out of scope here:
// skipping arbitrary flag/value tokens cannot be done safely without a per-flag
// arity model, so it is left to a future refinement.
//
// The optional (\S*/)? group swallows an absolute or relative path prefix so a
// path-spelled interpreter — "| /bin/sh", "| /bin/bash", "| ./dash" — is caught
// too: the download-and-execute is identical, and writing the full path was a
// trivial one-character evasion of the bare-name form. \S* cannot cross
// whitespace, so the path stays glued to the pipe (a later "tee /var/log/x.sh"
// argument is unreachable). The trailing \b still keeps the extremely common
// "| sha256sum" / "| shasum" (and their path-spelled "| /usr/bin/sha256sum")
// checksum-verification idiom from matching on the "sh" prefix, while still
// allowing the shell token to be followed by a quote/space/semicolon/end (as in
// the wrapped one-liner `sh -c "curl ... | sh"`).
var ruleDownloadPipeShellRe = regexp.MustCompile(`\|\s*(?:(?:\w+=\S*|sudo|env|exec|nice|command|setsid|nohup)\s+)*(\S*/)?(ba|da|z|k|a)?sh\b`)

// ruleNetcatExecRe matches netcat's command-execution / reverse-shell flag
// ("nc -e", "ncat -e") with the tool name anchored to a token boundary. The
// leading \b is essential: the bare substring "nc -e" is embedded in the
// extremely common, benign "rsync -e ssh ..." backup/deploy idiom — "rsy(nc -e)"
// — and in any token that ends in "nc"/"ncat" before " -e" (sync, franc, vnc...),
// each of which a substring test would misread as a reverse shell. The trailing
// \b keeps a longer flag such as "-encrypt" from matching the bare "-e" token.
// This mirrors the ssh-vs-"sh -i" boundary fix on ruleInteractiveShellRe. A
// path-prefixed invocation ("/usr/bin/nc -e") still matches because '/' is a
// non-word char, so \b holds at the "/nc" boundary.
var ruleNetcatExecRe = regexp.MustCompile(`\b(nc|ncat) -e\b`)

// ruleBaseName returns the final path segment of a slash-separated path.
func ruleBaseName(path string) string {
	if i := strings.LastIndex(path, "/"); i >= 0 {
		return path[i+1:]
	}
	return path
}

// ruleFirstToken returns the first whitespace-delimited token of a cmdline.
func ruleFirstToken(cmd string) string {
	cmd = strings.TrimSpace(cmd)
	if cmd == "" {
		return ""
	}
	if i := strings.IndexAny(cmd, " \t"); i >= 0 {
		return cmd[:i]
	}
	return cmd
}

// ruleIsReverseShell reports whether the (lower-cased) cmdline carries an
// interactive reverse-shell signature.
func ruleIsReverseShell(cmd string) bool {
	if cmd == "" {
		return false
	}
	switch {
	case ruleInteractiveShellRe.MatchString(cmd),
		strings.Contains(cmd, "/dev/tcp/"),
		strings.Contains(cmd, "/dev/udp/"),
		ruleNetcatExecRe.MatchString(cmd),
		strings.Contains(cmd, "ruby -rsocket"):
		return true
	}
	if strings.Contains(cmd, "mkfifo") &&
		(strings.Contains(cmd, "nc ") || strings.Contains(cmd, "ncat ")) {
		return true
	}
	if strings.Contains(cmd, "socat") && strings.Contains(cmd, "exec") {
		return true
	}
	// python / python3: needs socket + connect + (dup2 or pty.spawn).
	if strings.Contains(cmd, "python") &&
		strings.Contains(cmd, "socket") &&
		strings.Contains(cmd, "connect") &&
		(strings.Contains(cmd, "dup2") || strings.Contains(cmd, "pty.spawn")) {
		return true
	}
	if strings.Contains(cmd, "perl") &&
		strings.Contains(cmd, "socket") &&
		strings.Contains(cmd, "connect") {
		return true
	}
	if strings.Contains(cmd, "php -r") && strings.Contains(cmd, "fsockopen") {
		return true
	}
	return false
}

// ruleMinerName reports whether the comm or exe base name is a known miner.
// The returned string is the matched name (for evidence).
func ruleMinerName(comm, exe string) (string, bool) {
	if comm != "" && ruleMinerNames[comm] {
		return comm, true
	}
	if exe != "" {
		if base := ruleBaseName(exe); base != "" && ruleMinerNames[base] {
			return base, true
		}
	}
	return "", false
}

// ruleMinerCmd reports whether the (lower-cased) cmdline carries a mining
// signature (pool protocol, known pool host, miner flag, or a pool port).
func ruleMinerCmd(cmd string) bool {
	if cmd == "" {
		return false
	}
	sigs := []string{
		"--donate-level",
		"stratum+tcp://",
		"stratum+ssl://",
		"minexmr",
		"supportxmr",
		"nanopool",
		"--coin",
		"--cpu-priority",
	}
	for _, s := range sigs {
		if strings.Contains(cmd, s) {
			return true
		}
	}
	// Pool port, boundary-anchored so ":33333" (a benign 5-digit port) does not
	// match on the ":3333" prefix.
	if ruleMinerPortRe.MatchString(cmd) {
		return true
	}
	// Generic mining pool host referencing monero.
	if strings.Contains(cmd, "pool.") && strings.Contains(cmd, "xmr") {
		return true
	}
	return false
}

// ruleIsSuspiciousDownload reports whether the (lower-cased) cmdline shows a
// download piped straight to a shell, or a chmod+exec staging chain in a
// world-writable directory.
func ruleIsSuspiciousDownload(cmd string) bool {
	if cmd == "" {
		return false
	}
	if strings.Contains(cmd, "curl ") || strings.Contains(cmd, "wget ") {
		if ruleDownloadPipeShellRe.MatchString(cmd) {
			return true
		}
		// Process substitution: bash <(curl ...) / sh <(curl ...).
		if strings.Contains(cmd, "bash <(") || strings.Contains(cmd, "sh <(") {
			return true
		}
	}
	if strings.Contains(cmd, "chmod +x") &&
		(strings.Contains(cmd, "/tmp/") || strings.Contains(cmd, "/dev/shm/")) {
		return true
	}
	return false
}

// ruleInSuspiciousDir reports whether the (lower-cased) path lives under a
// world-writable / transient directory (/tmp, /dev/shm, /var/tmp, /run). It does
// NOT treat an arbitrary hidden path segment as suspicious: on a real server a lot
// of benign tooling lives under dot-directories (~/.local/bin, ~/.cargo/bin,
// ~/.nvm/.../bin, ~/.pyenv/...), so a bare "/.name" match raised a High-severity
// false positive on every such binary. tmp_exec is scoped to genuinely transient
// roots to match its own name and description; hidden-directory execution, if it
// is ever wanted, belongs in a separately-scoped rule, not folded in here.
func ruleInSuspiciousDir(path string) bool {
	if path == "" {
		return false
	}
	prefixes := []string{"/tmp/", "/dev/shm/", "/var/tmp/", "/run/"}
	for _, pre := range prefixes {
		if strings.HasPrefix(path, pre) {
			return true
		}
	}
	return false
}

// classify runs the process-security rule catalog over one process, using byPID
// to resolve parent lineage where a rule needs it. Returns one Detection per
// fired rule (nil when clean).
func classify(p ProcInfo, byPID map[int]ProcInfo) []Detection {
	// Lower-case once for matching; keep the raw fields for readable evidence.
	comm := strings.ToLower(p.Comm)
	cmd := strings.ToLower(p.Cmdline)
	exe := strings.ToLower(p.Exe)

	var out []Detection

	// 1) reverse_shell
	if ruleIsReverseShell(cmd) {
		out = append(out, Detection{
			ID:         "reverse_shell",
			AttackType: "reverse_shell",
			Desc:       "interactive reverse shell pattern in cmdline",
			Weight:     95,
			Evidence:   "reverse-shell command pattern matched",
		})
	}

	// 2) miner (name match wins; otherwise cmdline signature). One detection.
	if _, ok := ruleMinerName(comm, exe); ok {
		out = append(out, Detection{
			ID:         "miner",
			AttackType: "cryptominer",
			Desc:       "known cryptominer signature",
			Weight:     92,
			Evidence:   "known cryptominer process name matched",
		})
	} else if ruleMinerCmd(cmd) {
		out = append(out, Detection{
			ID:         "miner",
			AttackType: "cryptominer",
			Desc:       "known cryptominer signature",
			Weight:     92,
			Evidence:   "known cryptominer command pattern matched",
		})
	}

	// 3) webserver_spawns_shell (needs a resolvable, non-empty parent comm).
	if parent, ok := byPID[p.PPID]; ok && parent.Comm != "" {
		if ruleWebServerComms[strings.ToLower(parent.Comm)] && ruleShellReconComms[comm] {
			out = append(out, Detection{
				ID:         "webserver_spawns_shell",
				AttackType: "web_rce",
				Desc:       "web server spawned a shell or reconnaissance process",
				Weight:     85,
				Evidence:   "web-server parent and shell-like child matched",
			})
		}
	}

	// 4) masquerade (real kernel threads have no exe; a fake one does).
	if p.Exe != "" {
		masq := false
		switch {
		// A '[' prefix alone is the tell; the closing ']' is intentionally not
		// required. comm is kernel-truncated to 15 chars (TASK_COMM_LEN-1), so a
		// longer bracketed kthread lookalike such as "[ksoftirqd/1234]" arrives as
		// "[ksoftirqd/1234" with the ']' already stripped. This branch is gated on
		// p.Exe != "" and genuine kernel threads have no exe, so a real thread never
		// reaches here; no benign userland comm begins with '['.
		case strings.HasPrefix(p.Comm, "["):
			masq = true
		case ruleFakeKthreadNames[comm]:
			masq = true
		case p.Comm != strings.TrimSpace(p.Comm):
			masq = true
		}
		if masq {
			out = append(out, Detection{
				ID:         "masquerade",
				AttackType: "masquerade",
				Desc:       "process masquerading as kernel thread",
				Weight:     80,
				Evidence:   "kernel-thread masquerade pattern matched",
			})
		}
	}

	// 5) suspicious_download
	if ruleIsSuspiciousDownload(cmd) {
		out = append(out, Detection{
			ID:         "suspicious_download",
			AttackType: "suspicious_download",
			Desc:       "download piped to shell",
			Weight:     72,
			Evidence:   "download-and-execute command pattern matched",
		})
	}

	// 6) tmp_exec (Exe if present, else first cmdline token).
	{
		path := p.Exe
		if path == "" {
			path = ruleFirstToken(p.Cmdline)
		}
		if path != "" && ruleInSuspiciousDir(strings.ToLower(path)) {
			out = append(out, Detection{
				ID:         "tmp_exec",
				AttackType: "tmp_exec",
				Desc:       "executable in temporary/world-writable directory",
				Weight:     70,
				Evidence:   "executable path is under a temporary directory",
			})
		}
	}

	// 7) deleted_binary (running from a deleted on-disk image).
	if p.ExeDeleted {
		out = append(out, Detection{
			ID:         "deleted_binary",
			AttackType: "fileless",
			Desc:       "running from a deleted on-disk binary",
			Weight:     68,
			Evidence:   "executable image is deleted",
		})
	}

	return out
}
