package privesc

// caps.go implements the file-capability audit: capAudit turns the decoded
// capability names on each enumerated file into Findings, and decodeCaps parses a
// raw security.capability xattr blob (the kernel's vfs_cap_data structure) into
// capability names. decodeCaps is pure byte-parsing with no syscalls, so it is
// fully unit-testable on any platform; only the *reading* of the xattr is
// build-tagged (xattr_linux.go / xattr_other.go). All package-level identifiers
// here use the "cap" prefix except decodeCaps/capAudit (the frozen contract with
// the owner file).

import (
	"encoding/binary"
	"sort"
	"strconv"
	"strings"

	"github.com/sentineledr/agent/internal/model"
)

// Linux vfs_cap_data revision magics (from <linux/capability.h>). The low byte(s)
// of magic_etc also carry the VFS_CAP_FLAGS_EFFECTIVE flag, so revision is isolated
// with capRevisionMask before comparison.
const (
	capRevisionMask = 0xFF000000
	capRevision1    = 0x01000000 // 1 32-bit word:  magic + permitted + inheritable (12 bytes)
	capRevision2    = 0x02000000 // 2 32-bit words: magic + [p0 i0 p1 i1]           (20 bytes)
	capRevision3    = 0x03000000 // rev2 + rootid                                   (24 bytes)
)

// capNames maps a capability bit number to its lowercase name. Covers the current
// kernel range (0..40); bits outside the table render as "cap_<n>" so an unknown
// future capability is still reported rather than dropped.
var capNames = map[int]string{
	0:  "cap_chown",
	1:  "cap_dac_override",
	2:  "cap_dac_read_search",
	3:  "cap_fowner",
	4:  "cap_fsetid",
	5:  "cap_kill",
	6:  "cap_setgid",
	7:  "cap_setuid",
	8:  "cap_setpcap",
	9:  "cap_linux_immutable",
	10: "cap_net_bind_service",
	11: "cap_net_broadcast",
	12: "cap_net_admin",
	13: "cap_net_raw",
	14: "cap_ipc_lock",
	15: "cap_ipc_owner",
	16: "cap_sys_module",
	17: "cap_sys_rawio",
	18: "cap_sys_chroot",
	19: "cap_sys_ptrace",
	20: "cap_sys_pacct",
	21: "cap_sys_admin",
	22: "cap_sys_boot",
	23: "cap_sys_nice",
	24: "cap_sys_resource",
	25: "cap_sys_time",
	26: "cap_sys_tty_config",
	27: "cap_mknod",
	28: "cap_lease",
	29: "cap_audit_write",
	30: "cap_audit_control",
	31: "cap_setfcap",
	32: "cap_mac_override",
	33: "cap_mac_admin",
	34: "cap_syslog",
	35: "cap_wake_alarm",
	36: "cap_block_suspend",
	37: "cap_audit_read",
	38: "cap_perfmon",
	39: "cap_bpf",
	40: "cap_checkpoint_restore",
}

// capDangerous is the set of capabilities that grant, or are a well-trodden path
// to, full root — bypassing file permissions, becoming another uid/gid, loading
// kernel code, tracing privileged processes, reading kernel memory, or handing out
// capabilities. A file carrying any of these is treated as a high-value escalation
// surface (critical when it also sits in an attacker-writable path).
var capDangerous = map[string]bool{
	"cap_setuid":             true, // become any uid, incl. root
	"cap_setgid":             true, // become any gid
	"cap_setfcap":            true, // grant capabilities to other files -> escalate
	"cap_setpcap":            true, // manipulate process/bounding capability sets & securebits -> hand out capabilities
	"cap_dac_override":       true, // bypass all file read/write/exec permission checks
	"cap_dac_read_search":    true, // bypass all file read/traverse checks (read /etc/shadow)
	"cap_fowner":             true, // bypass owner checks (chmod/chown-adjacent abuses)
	"cap_chown":              true, // change file ownership
	"cap_mknod":              true, // create device nodes -> /dev/mem-style access
	"cap_sys_admin":          true, // near-omnipotent (mount, namespaces, ...)
	"cap_sys_module":         true, // load/unload kernel modules -> full kernel compromise
	"cap_sys_ptrace":         true, // attach to and inject into privileged processes
	"cap_sys_rawio":          true, // raw port/memory/disk IO
	"cap_sys_boot":           true, // reboot / kexec a new kernel
	"cap_bpf":                true, // load BPF programs -> kernel read primitives
	"cap_perfmon":            true, // perf/tracing -> kernel memory read
	"cap_syslog":             true, // read the kernel ring buffer (KASLR leak)
	"cap_net_admin":          true, // reconfigure networking/firewall
	"cap_mac_admin":          true, // configure MAC (SELinux/AppArmor) policy
	"cap_mac_override":       true, // bypass MAC policy
	"cap_audit_control":      true, // disable/blind the audit subsystem
	"cap_linux_immutable":    true, // clear immutable/append-only flags to tamper protected files
	"cap_checkpoint_restore": true, // map arbitrary pids / restore state
}

// capBenign is the set of capabilities routinely present on stock distribution
// binaries (ping, web servers binding low ports) with low standalone escalation
// value. capAudit consults it as the middle tier of a three-way split: a benign cap
// in a standard path is expected and silent; a cap that is neither dangerous nor
// benign (e.g. cap_sys_chroot, cap_sys_time) is anomalous even in a standard path and
// is reported at medium; the same benign cap in a writable/temp/web/home path is also
// reported (medium) because its presence there is anomalous.
var capBenign = map[string]bool{
	"cap_net_raw":          true, // ping / traceroute ICMP sockets
	"cap_net_bind_service": true, // bind ports < 1024
	"cap_net_broadcast":    true, // send broadcast / multicast
	"cap_ipc_lock":         true, // mlock memory
	"cap_wake_alarm":       true, // set wake-from-suspend alarms
	"cap_audit_write":      true, // write audit records (login helpers)
	"cap_sys_nice":         true, // adjust scheduling priority
}

// decodeCaps parses a raw security.capability xattr value (the kernel vfs_cap_data
// blob) into the sorted list of capability names in its PERMITTED set — the set the
// binary can wield at exec regardless of the effective flag. It returns nil for an
// empty, truncated, or unknown-revision blob, so a caller can treat "no
// capabilities" and "unparseable" identically (skip). It performs no syscalls and
// never panics on malformed input.
func decodeCaps(blob []byte) []string {
	if len(blob) < 4 {
		return nil
	}
	magic := binary.LittleEndian.Uint32(blob[0:4])
	var permitted uint64
	switch magic & capRevisionMask {
	case capRevision1:
		if len(blob) < 12 {
			return nil
		}
		permitted = uint64(binary.LittleEndian.Uint32(blob[4:8]))
	case capRevision2, capRevision3:
		if len(blob) < 20 {
			return nil
		}
		// Layout is interleaved words: [magic][p0][i0][p1][i1]; the permitted set is
		// the low word (bits 0-31) OR the high word (bits 32-63) shifted up.
		lo := uint64(binary.LittleEndian.Uint32(blob[4:8]))
		hi := uint64(binary.LittleEndian.Uint32(blob[12:16]))
		permitted = lo | (hi << 32)
	default:
		return nil
	}

	var names []string
	for bit := 0; bit < 64; bit++ {
		if permitted&(uint64(1)<<uint(bit)) == 0 {
			continue
		}
		names = append(names, capNameFor(bit))
	}
	return names
}

// capNameFor resolves a capability bit to its name, falling back to "cap_<n>" for a
// bit outside the known table (a capability newer than this build).
func capNameFor(bit int) string {
	if name, ok := capNames[bit]; ok {
		return name
	}
	return "cap_" + strconv.Itoa(bit)
}

// capAudit turns the enumerated files' capability sets into Findings using a
// three-way classification of each cap: dangerous (grants or parlays to root),
// benign (expected on stock binaries), or unexpected (neither — anomalous anywhere).
// A file whose only capabilities are benign and which sits in a standard path is
// silent (e.g. /usr/bin/ping with cap_net_raw). Anything else is reported: a
// dangerous cap escalates to critical in a writable/temp/web/home path and high
// elsewhere; an unexpected cap (or any cap in a suspicious path) is medium.
func capAudit(files []privFile) []Finding {
	var findings []Finding
	for _, f := range files {
		if len(f.Caps) == 0 {
			continue
		}
		dangerous := capFilterDangerous(f.Caps)
		unexpected := capFilterUnexpected(f.Caps)
		reason, suspicious := suSuspiciousPath(f.Path)

		// Legit stock binary: only benign caps in a standard location -> no finding.
		if len(dangerous) == 0 && len(unexpected) == 0 && !suspicious {
			continue
		}

		sev := model.SevMedium
		switch {
		case len(dangerous) > 0 && suspicious:
			sev = model.SevCritical
		case len(dangerous) > 0:
			sev = model.SevHigh
		}

		// Tier-aware finding ID, mirroring the setuid side's per-tier IDs, so the dedup
		// key (Category|ID|Target) encodes the danger tier. Without this, a benign-cap
		// finding that later escalates to a dangerous cap on the SAME path would share
		// one key with the earlier, lower-tier finding and be suppressed as a duplicate,
		// silently swallowing the escalation. The three IDs are exhaustive: a finding is
		// only emitted when dangerous, unexpected, or suspicious holds.
		id := "cap_suspicious_path"
		switch {
		case len(dangerous) > 0:
			id = "cap_dangerous"
		case len(unexpected) > 0:
			id = "cap_unexpected"
		}

		detail := "file carries Linux capabilities: " + strings.Join(f.Caps, ", ")
		if suspicious {
			detail += " (in " + reason + ")"
		}

		data := map[string]any{
			"caps": append([]string(nil), f.Caps...),
			"mode": modeString(f.Mode),
		}
		if len(dangerous) > 0 {
			data["dangerous_caps"] = dangerous
		}
		if len(unexpected) > 0 {
			data["unexpected_caps"] = unexpected
		}
		if suspicious {
			data["path_reason"] = reason
		}

		findings = append(findings, Finding{
			ID:         id,
			Category:   catCap,
			Title:      "File carries privileged capabilities",
			Detail:     detail,
			Evidence:   truncate(strings.Join(f.Caps, ", "), maxEvidenceLen),
			Severity:   sev,
			Target:     f.Path,
			AttackType: attackCapEscalation,
			Data:       data,
		})
	}
	return findings
}

// capFilterDangerous returns, in sorted order, the subset of caps in the dangerous
// set. Nil when none are dangerous.
func capFilterDangerous(caps []string) []string {
	var out []string
	for _, c := range caps {
		if capDangerous[c] {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		return nil
	}
	sort.Strings(out)
	return out
}

// capFilterUnexpected returns, in sorted order, the caps that are neither dangerous
// nor in the benign baseline — capabilities with real (if lower) escalation or
// tampering value that no stock binary is expected to carry (e.g. cap_sys_chroot,
// cap_sys_time, cap_kill). Wiring this into capAudit makes classification a genuine
// three-way split (dangerous / benign / unexpected) rather than "dangerous vs.
// everything-else-is-benign", which would silently ignore these on a standard path.
// Nil when every cap is either dangerous or benign.
func capFilterUnexpected(caps []string) []string {
	var out []string
	for _, c := range caps {
		if capDangerous[c] || capBenign[c] {
			continue
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil
	}
	sort.Strings(out)
	return out
}
