package honeypot

// watch.go implements the pure metadata-diff engine for the honeypot collector.
//
// checkWatch takes an immutable baseline snapshot (old) and a fresh snapshot
// (cur) — both keyed by absolute path — and returns one Finding per tripwire. It
// touches nothing on disk and never references decoy content: every comparison is
// over the stat(2)-derived fields captured in the Decoy structs, and every
// Evidence string is synthesised metadata only.
//
// Every package-level identifier in this file is prefixed with "wat" (to avoid
// collisions with sibling checker files) except the single frozen entry point
// checkWatch, which the owning collector calls directly.

import (
	"fmt"
	"sort"
	"strings"

	"github.com/sentineledr/agent/internal/model"
)

// checkWatch diffs the fresh snapshot cur against the baseline old and returns a
// deterministically ordered slice of findings, one per tripwire:
//
//   - write  (hp_decoy_modified): a path in both snapshots whose Size, MTimeUnix,
//     CTimeUnix, Mode or Inode changed. A write shadows a read on the same path.
//   - read   (hp_decoy_read):     ONLY when watchReads is true, a path in both
//     snapshots with no write-field change but an advanced ATimeUnix.
//   - delete (hp_decoy_deleted):  a path present in old but absent from cur.
//   - new    (hp_dir_intruder):   a path present in cur but absent from old.
//
// The result is sorted by (Target, Category) so the ordering is total and stable
// regardless of Go map iteration order.
func checkWatch(old, cur map[string]Decoy, watchReads bool) []Finding {
	findings := make([]Finding, 0, len(old)+len(cur))

	// Paths in cur: new intruders, tampered decoys, or (opt-in) reads.
	for path, c := range cur {
		o, ok := old[path]
		if !ok {
			findings = append(findings, watNewFinding(path, c))
			continue
		}
		if watMetaChanged(o, c) {
			// A modified file must never also be reported as a read: write wins.
			findings = append(findings, watWriteFinding(path, o, c))
			continue
		}
		if watchReads && c.ATimeUnix > o.ATimeUnix {
			findings = append(findings, watReadFinding(path, o, c))
		}
	}

	// Paths only in old: deleted decoys.
	for path, o := range old {
		if _, ok := cur[path]; !ok {
			findings = append(findings, watDeleteFinding(path, o))
		}
	}

	// Total, stable ordering independent of map iteration order.
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Target != findings[j].Target {
			return findings[i].Target < findings[j].Target
		}
		return findings[i].Category < findings[j].Category
	})
	return findings
}

// watMetaChanged reports whether any of the write-signal fields (Size, MTimeUnix,
// CTimeUnix, Mode, Inode) differ between the baseline and fresh Decoy.
func watMetaChanged(o, c Decoy) bool {
	return o.Size != c.Size ||
		o.MTimeUnix != c.MTimeUnix ||
		o.CTimeUnix != c.CTimeUnix ||
		o.Mode != c.Mode ||
		o.Inode != c.Inode
}

// watChangedFields returns the human-readable names of the write-signal fields
// that changed, in a fixed order, for use in the Detail message.
func watChangedFields(o, c Decoy) []string {
	fields := make([]string, 0, 5)
	if o.Size != c.Size {
		fields = append(fields, "size")
	}
	if o.MTimeUnix != c.MTimeUnix {
		fields = append(fields, "mtime")
	}
	if o.CTimeUnix != c.CTimeUnix {
		fields = append(fields, "ctime")
	}
	if o.Mode != c.Mode {
		fields = append(fields, "mode")
	}
	if o.Inode != c.Inode {
		fields = append(fields, "inode")
	}
	return fields
}

// watTimeDir describes the direction of a timestamp change without leaking the
// raw values: "advanced" when the new stamp is later, otherwise "changed" (e.g.
// an attacker resetting mtime backwards to hide an edit).
func watTimeDir(o, c int64) string {
	if c > o {
		return "advanced"
	}
	return "changed"
}

// watWriteEvidence synthesises a bounded, content-free description of exactly the
// write-signal fields that changed, e.g. "size 12->340; mtime advanced; ctime
// advanced; mode 0644->0755".
func watWriteEvidence(o, c Decoy) string {
	parts := make([]string, 0, 5)
	if o.Size != c.Size {
		parts = append(parts, fmt.Sprintf("size %d->%d", o.Size, c.Size))
	}
	if o.MTimeUnix != c.MTimeUnix {
		parts = append(parts, "mtime "+watTimeDir(o.MTimeUnix, c.MTimeUnix))
	}
	if o.CTimeUnix != c.CTimeUnix {
		parts = append(parts, "ctime "+watTimeDir(o.CTimeUnix, c.CTimeUnix))
	}
	if o.Mode != c.Mode {
		parts = append(parts, fmt.Sprintf("mode %#o->%#o", o.Mode, c.Mode))
	}
	if o.Inode != c.Inode {
		parts = append(parts, fmt.Sprintf("inode %d->%d", o.Inode, c.Inode))
	}
	return truncate(strings.Join(parts, "; "), maxEvidenceLen)
}

// watWriteFinding builds the tamper (write) finding for a modified decoy.
func watWriteFinding(path string, o, c Decoy) Finding {
	changed := watChangedFields(o, c)
	return Finding{
		ID:         "hp_decoy_modified",
		Category:   accessWrite,
		Severity:   model.SevCritical,
		Title:      "Honeypot decoy modified",
		Detail:     fmt.Sprintf("decoy %s was modified (%s changed)", hpDisplayPath(path), strings.Join(changed, ", ")),
		Evidence:   watWriteEvidence(o, c),
		Target:     path,
		Kind:       c.Kind,
		AccessKind: accessWrite,
		AttackType: attackWrite,
		Data: map[string]any{
			"old_size":      o.Size,
			"new_size":      c.Size,
			"old_mtime":     o.MTimeUnix,
			"new_mtime":     c.MTimeUnix,
			"old_ctime":     o.CTimeUnix,
			"new_ctime":     c.CTimeUnix,
			"old_mode":      int(o.Mode),
			"new_mode":      int(c.Mode),
			"inode_changed": o.Inode != c.Inode,
		},
	}
}

// watReadFinding builds the access (read) finding for a decoy whose atime
// advanced with no write-signal change. Only emitted when watchReads is enabled.
func watReadFinding(path string, o, c Decoy) Finding {
	return Finding{
		ID:         "hp_decoy_read",
		Category:   accessRead,
		Severity:   model.SevHigh,
		Title:      "Honeypot decoy read",
		Detail:     fmt.Sprintf("decoy %s was accessed (read) with content unchanged", hpDisplayPath(path)),
		Evidence:   truncate(fmt.Sprintf("atime advanced %d->%d (content/size unchanged)", o.ATimeUnix, c.ATimeUnix), maxEvidenceLen),
		Target:     path,
		Kind:       c.Kind,
		AccessKind: accessRead,
		AttackType: attackRead,
		Data: map[string]any{
			"old_atime": o.ATimeUnix,
			"new_atime": c.ATimeUnix,
		},
	}
}

// watDeleteFinding builds the delete finding for a baselined decoy that vanished.
func watDeleteFinding(path string, o Decoy) Finding {
	return Finding{
		ID:         "hp_decoy_deleted",
		Category:   accessDelete,
		Severity:   model.SevCritical,
		Title:      "Honeypot decoy deleted",
		Detail:     fmt.Sprintf("decoy %s was deleted", hpDisplayPath(path)),
		Evidence:   truncate(fmt.Sprintf("baselined decoy no longer present (last size %d)", o.Size), maxEvidenceLen),
		Target:     path,
		Kind:       o.Kind,
		AccessKind: accessDelete,
		AttackType: attackDelete,
		Data: map[string]any{
			"last_size":  o.Size,
			"last_mtime": o.MTimeUnix,
		},
	}
}

// watNewFinding builds the intruder (new) finding for an unexpected file that
// appeared inside a honeypot directory.
func watNewFinding(path string, c Decoy) Finding {
	return Finding{
		ID:         "hp_dir_intruder",
		Category:   accessNew,
		Severity:   model.SevHigh,
		Title:      "Unexpected file in honeypot directory",
		Detail:     fmt.Sprintf("unexpected file %s appeared inside a honeypot directory", hpDisplayPath(path)),
		Evidence:   truncate(fmt.Sprintf("new file in honeypot dir (size %d)", c.Size), maxEvidenceLen),
		Target:     path,
		Kind:       c.Kind,
		AccessKind: accessNew,
		AttackType: attackNew,
		Data: map[string]any{
			"new_size":  c.Size,
			"new_mtime": c.MTimeUnix,
		},
	}
}
