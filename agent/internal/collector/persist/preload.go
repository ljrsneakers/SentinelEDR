package persist

import (
	"io"
	"path/filepath"
	"strings"

	"github.com/sentineledr/agent/internal/model"
)

// preMaxRead bounds every file read: these config files are tiny, so a 1 MiB
// cap defends against a hostile symlink to a huge/pseudo file without erroring.
const preMaxRead = 1 << 20

// preCategory is the shared Category for all findings emitted here.
const preCategory = "preload"

// checkPreload scans for loader-preload persistence: /etc/ld.so.preload hooks
// and a system-wide LD_PRELOAD forced through /etc/environment. Read-only and
// best-effort; missing/unreadable inputs yield no finding. Returns nil if clean.
func checkPreload(root string) []Finding {
	var findings []Finding
	// Deterministic order: global loader hook first, then the env-var injection.
	if f := preCheckLdSoPreload(root); f != nil {
		findings = append(findings, *f)
	}
	if f := preCheckEnvironment(root); f != nil {
		findings = append(findings, *f)
	}
	return findings
}

// preReadFile reads at most preMaxRead bytes. Any failure (missing file, no
// permission, directory) returns nil so the caller simply skips the check.
func preReadFile(path string) []byte {
	// FIFO-safe open: a special file at /etc/ld.so.preload or /etc/environment
	// must not wedge the synchronously-run collector on a blocking open.
	f, err := persistOpenRegularFile(path)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, preMaxRead))
	if err != nil {
		return nil
	}
	return data
}

// preCountLibs counts the non-comment, non-blank library lines from an
// ld.so.preload body. Raw entries are deliberately not returned: an event only
// needs the fact and count, never config-file content supplied by an attacker.
func preCountLibs(data []byte) int {
	count := 0
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		count++
	}
	return count
}

// preCheckLdSoPreload flags a populated /etc/ld.so.preload. Any listed library
// is injected into EVERY dynamically linked process, the classic userland
// rootkit hook (e.g. libprocesshider hiding a miner).
func preCheckLdSoPreload(root string) *Finding {
	path := filepath.Join(root, "etc", "ld.so.preload")
	data := preReadFile(path)
	if data == nil {
		return nil
	}
	libraryCount := preCountLibs(data)
	if libraryCount == 0 {
		// Missing, empty, or comments-only: nothing forced into processes.
		return nil
	}
	// Aggregate into one finding: the file (not each lib) is the unique Target,
	// avoiding duplicate-key collisions on the dedup/trace key.
	return &Finding{
		ID:         "ld_so_preload",
		Category:   preCategory,
		Title:      "Global loader preload hook set (/etc/ld.so.preload)",
		Severity:   model.SevHigh,
		AttackType: "ld_preload",
		Target:     path,
		Detail:     "Libraries listed here are injected into every process — a common userland-rootkit persistence and hiding technique. Verify each entry is expected.",
		Evidence:   "loader preload entries present",
		Entities:   map[string]string{"file": path},
		Data:       map[string]any{"library_count": libraryCount},
	}
}

// preHasLDPreload reports whether a line assigns LD_PRELOAD. Key match is
// case-sensitive and anchored to "LD_PRELOAD=" so lookalikes
// such as LD_LIBRARY_PATH or LD_PRELOAD_FOO are not flagged (false-positive
// prone). An optional "export " prefix is tolerated.
func preHasLDPreload(data []byte) bool {
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		s := line
		if strings.HasPrefix(s, "export ") {
			s = strings.TrimSpace(strings.TrimPrefix(s, "export "))
		}
		if strings.HasPrefix(s, "LD_PRELOAD=") {
			return true
		}
	}
	return false
}

// preCheckEnvironment flags a system-wide LD_PRELOAD in /etc/environment, which
// injects a library into every login session's processes.
func preCheckEnvironment(root string) *Finding {
	path := filepath.Join(root, "etc", "environment")
	data := preReadFile(path)
	if data == nil {
		return nil
	}
	if !preHasLDPreload(data) {
		return nil
	}
	return &Finding{
		ID:         "ld_preload_env",
		Category:   preCategory,
		Title:      "LD_PRELOAD forced globally via /etc/environment",
		Severity:   model.SevHigh,
		AttackType: "ld_preload",
		Target:     path,
		Detail:     "A system-wide LD_PRELOAD injects a library into every login session's processes — a persistence/hooking technique.",
		Evidence:   "global LD_PRELOAD assignment present",
		Entities:   map[string]string{"file": path},
	}
}
