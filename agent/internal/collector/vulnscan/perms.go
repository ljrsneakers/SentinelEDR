package vulnscan

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/sentineledr/agent/internal/model"
)

// checkPerms scans well-known sensitive files under root for over-permissive
// modes. It never errors or panics: any path that cannot be stat'd is skipped.
// Every finding uses Category "perms" and Target set to the joined path.
func checkPerms(root string) []Finding {
	findings, _ := checkPermsComplete(root)
	return findings
}

func checkPermsComplete(root string) ([]Finding, bool) {
	var findings []Finding
	complete := true
	stat := func(path string) (os.FileMode, bool) {
		perm, state := vsRootedPerm(root, path)
		if state == vsOpenUnsafe {
			complete = false
		}
		return perm, state == vsOpenOK
	}
	dirNames := func(path string) []string {
		names, state := vsReadRootedDirNames(root, path)
		if state == vsOpenUnsafe {
			complete = false
		}
		return names
	}

	// Rule 1: /etc/shadow and /etc/gshadow must not be world-accessible. The
	// shadow-/gshadow- backups (auto-created by passwd/pwconv/usermod) hold the
	// same password hashes, so they are held to the same bar.
	for _, rel := range []string{"etc/shadow", "etc/gshadow", "etc/shadow-", "etc/gshadow-"} {
		path := filepath.Join(root, rel)
		perm, ok := stat(path)
		if !ok {
			continue
		}
		if permWorldReadable(perm) || permWorldWritable(perm) {
			findings = append(findings, Finding{
				ID:       "shadow_world_accessible",
				Category: "perms",
				Title:    "World-accessible /" + rel,
				Severity: model.SevCritical,
				Target:   path,
				Detail:   fmt.Sprintf("/%s is world-accessible; password hashes exposed", rel),
				Evidence: permEvidence(perm),
				Data:     permModeData(perm),
			})
		}
	}

	// Rule 2: /etc/passwd and /etc/group must not be world-writable
	// (world-readable is normal for these files).
	for _, rel := range []string{"etc/passwd", "etc/group"} {
		path := filepath.Join(root, rel)
		perm, ok := stat(path)
		if !ok {
			continue
		}
		if permWorldWritable(perm) {
			findings = append(findings, Finding{
				ID:       "passwd_world_writable",
				Category: "perms",
				Title:    "World-writable /" + rel,
				Severity: model.SevCritical,
				Target:   path,
				Detail:   fmt.Sprintf("/%s is world-writable; account tampering possible", rel),
				Evidence: permEvidence(perm),
				Data:     permModeData(perm),
			})
		}
	}

	// Rule 3: /etc/sudoers must not be world-accessible.
	{
		path := filepath.Join(root, "etc/sudoers")
		if perm, ok := stat(path); ok {
			if permWorldReadable(perm) || permWorldWritable(perm) {
				findings = append(findings, Finding{
					ID:       "sudoers_world_accessible",
					Category: "perms",
					Title:    "World-accessible /etc/sudoers",
					Severity: model.SevHigh,
					Target:   path,
					Detail:   "/etc/sudoers is world-accessible",
					Evidence: permEvidence(perm),
					Data:     permModeData(perm),
				})
			}
		}
	}

	// Rule 3b: each regular file inside /etc/sudoers.d must not be
	// world-accessible. sudoers.d drop-ins are pulled in by sudo's
	// `#includedir /etc/sudoers.d` and carry the same authority as /etc/sudoers
	// itself, so the same bar applies. Mirrors Rule 4b's /etc/cron.d walk.
	{
		sudoersDir := filepath.Join(root, "etc/sudoers.d")
		for _, name := range dirNames(sudoersDir) {
			path := filepath.Join(sudoersDir, name)
			perm, ok := stat(path)
			if !ok {
				continue
			}
			if !permWorldReadable(perm) && !permWorldWritable(perm) {
				continue
			}
			findings = append(findings, Finding{
				ID:       "sudoers_world_accessible",
				Category: "perms",
				Title:    "World-accessible sudoers drop-in",
				Severity: model.SevHigh,
				Target:   path,
				Detail:   "A sudoers drop-in is world-accessible",
				Evidence: permEvidence(perm),
				Data:     permModeData(perm),
			})
		}
	}

	// Rule 4a: /etc/crontab must not be world-writable.
	{
		path := filepath.Join(root, "etc/crontab")
		if perm, ok := stat(path); ok && permWorldWritable(perm) {
			findings = append(findings, Finding{
				ID:       "crontab_world_writable",
				Category: "perms",
				Title:    "World-writable /etc/crontab",
				Severity: model.SevHigh,
				Target:   path,
				Detail:   "/etc/crontab is world-writable; arbitrary scheduled command execution",
				Evidence: permEvidence(perm),
				Data:     permModeData(perm),
			})
		}
	}

	// Rule 4b: each regular file directly inside /etc/cron.d must not be
	// world-writable.
	{
		cronDir := filepath.Join(root, "etc/cron.d")
		for _, name := range dirNames(cronDir) {
			path := filepath.Join(cronDir, name)
			perm, ok := stat(path)
			if !ok || !permWorldWritable(perm) {
				continue
			}
			findings = append(findings, Finding{
				ID:       "crontab_world_writable",
				Category: "perms",
				Title:    "World-writable cron drop-in",
				Severity: model.SevHigh,
				Target:   path,
				Detail:   "A cron drop-in is world-writable; arbitrary scheduled command execution is possible",
				Evidence: permEvidence(perm),
				Data:     permModeData(perm),
			})
		}
	}

	// Rule 5: private SSH host keys in /etc/ssh must not be world-accessible or
	// group-writable (group-read alone is normal on Debian).
	{
		sshDir := filepath.Join(root, "etc/ssh")
		for _, name := range dirNames(sshDir) {
			if !strings.HasPrefix(name, "ssh_host_") || !strings.HasSuffix(name, "_key") {
				continue
			}
			path := filepath.Join(sshDir, name)
			perm, ok := stat(path)
			if !ok {
				continue
			}
			if !permWorldReadable(perm) && !permWorldWritable(perm) && !permGroupWritable(perm) {
				continue
			}
			findings = append(findings, Finding{
				ID:       "ssh_host_key_exposed",
				Category: "perms",
				Title:    "Over-permissive SSH host key",
				Severity: model.SevHigh,
				Target:   path,
				Detail:   "An SSH private host key is over-permissive",
				Evidence: permEvidence(perm),
				Data:     permModeData(perm),
			})
		}
	}

	// Rule 6: authorized_keys files must not be world-writable. Candidate paths
	// are root's plus every home directory entry, processed in fixed order.
	{
		candidates := []string{"root/.ssh/authorized_keys"}
		homeDir := filepath.Join(root, "home")
		for _, name := range dirNames(homeDir) {
			candidates = append(candidates, filepath.Join("home", name, ".ssh", "authorized_keys"))
		}
		for _, rel := range candidates {
			path := filepath.Join(root, rel)
			perm, ok := stat(path)
			if !ok {
				continue
			}
			if permWorldWritable(perm) {
				findings = append(findings, Finding{
					ID:       "authorized_keys_world_writable",
					Category: "perms",
					Title:    "World-writable authorized_keys",
					Severity: model.SevHigh,
					Target:   path,
					Detail:   fmt.Sprintf("%s is world-writable; attacker can add SSH keys (persistence)", path),
					Evidence: permEvidence(perm),
					Data:     permModeData(perm),
				})
			}
		}
	}

	return findings, complete
}

// permWorldReadable reports whether the world-read bit (0004) is set.
func permWorldReadable(perm os.FileMode) bool {
	return perm&0004 != 0
}

// permWorldWritable reports whether the world-write bit (0002) is set.
func permWorldWritable(perm os.FileMode) bool {
	return perm&0002 != 0
}

// permGroupWritable reports whether the group-write bit (0020) is set.
func permGroupWritable(perm os.FileMode) bool {
	return perm&0020 != 0
}

// permEvidence renders a short evidence snippet for a permission mode.
func permEvidence(perm os.FileMode) string {
	return fmt.Sprintf("mode %04o", perm)
}

// permModeData builds the optional Data map carrying the octal mode.
func permModeData(perm os.FileMode) map[string]any {
	return map[string]any{"mode": fmt.Sprintf("%04o", perm)}
}
