package fim

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"os"
	"time"

	"github.com/sentineledr/agent/internal/detect/webshell"
	"github.com/sentineledr/agent/internal/model"
)

// webshellEvent runs the content webshell scanner over a sensitive file that was
// just added or modified and, on a malicious verdict, returns a dedicated
// webshell event correlated to the FIM integrity event by shared file path.
//
// It is strictly best-effort and must never break or materially slow the
// integrity path: every failure mode — scanning disabled (nil scanner),
// non-sensitive path, unreadable file, or a benign verdict — returns ok=false
// with a zero Event and no side effects. All of those guards live here so the
// call sites in scan() stay a single clean line:
//
//	if we, ok := c.webshellEvent(root, path, entry); ok { events = append(events, we) }
//
// The file is read exactly once, bounded by webshellMaxBytes through an
// io.LimitReader: webshells are small, and an unbounded read over an
// attacker-controlled tree is a memory-exhaustion risk we refuse to take. The
// emitted event carries the same TraceKey (the file path) as the FIM diff event
// for that file, so the center-side attack-chain correlator can stitch the
// integrity and content signals into one incident.
func (c *Collector) webshellEvent(root *monitoredRoot, path string, expected Entry) (model.Event, bool) {
	// Feature disabled, or the file is not one of the sensitive types we scan.
	// Guarding here keeps the caller's two branches identical and trivial.
	if c.webshell == nil || !c.isSensitive(path) {
		return model.Event{}, false
	}

	content, identity, err := c.readCapped(root, path, expected)
	if err != nil {
		// Best-effort: a race with a delete/rename or a permission error must not
		// disturb FIM. Debug only, since transient read failures are expected on a
		// live web root and carry no security signal on their own. Keep the log
		// category fixed: paths and dependency errors may contain sensitive data.
		logFIM(c.log, slog.LevelDebug, "fim: webshell read skipped")
		return model.Event{}, false
	}

	v, failed := callWebshellScan(c.scanWebshell, path, content)
	if failed {
		logFIM(c.log, slog.LevelDebug, "fim: webshell scan failed")
		return model.Event{}, false
	}
	if !v.Malicious() {
		return model.Event{}, false
	}

	// A malicious verdict is at least "medium" (Malicious == Score >= 40). Reserve
	// the softer title for that band and the definitive one for high/critical.
	title := "PHP webshell detected"
	if v.SeverityLabel() == string(model.SevMedium) {
		title = "Suspicious PHP content"
	}

	// The strongest rule drives the message (Matches are weight-sorted). An
	// obfuscation-only verdict can be malicious with no rule match, so guard the
	// slice before indexing it.
	topDesc := "obfuscated content"
	if len(v.Matches) > 0 {
		topDesc = v.Matches[0].Desc
	}

	data := map[string]any{
		"attack_type":   v.AttackType(),
		"rules":         v.RuleIDs(),
		"obfuscated":    v.Obfuscated,
		"layers":        v.Layers,
		"scanned_bytes": v.Bytes,
		"match_count":   len(v.Matches),
	}
	if len(v.Matches) > 0 {
		// Synthetic classifier metadata for triage context. The scanner never
		// copies PHP source bytes into Evidence. No "recommend" key: unlike a
		// network source, a file drop has no auto-block.
		data["evidence"] = v.Matches[0].Evidence
	}
	if identity != nil {
		data["response_identity_v1"] = identity
	}

	display := fimDisplayPath(path)
	return model.Event{
		Type:     model.EventWebshell,
		Severity: model.Severity(v.SeverityLabel()),
		Score:    v.Score,
		Title:    title,
		Message:  fmt.Sprintf("%s scored %d (%s): %s", display, v.Score, v.AttackType(), topDesc),
		// TraceKey MUST equal the FIM event's TraceKey (fimDisplayPath(cur.Path))
		// so the integrity and webshell events for the same file correlate
		// center-side.
		TraceKey:  display,
		Entities:  map[string]string{"file": display},
		Data:      data,
		Timestamp: time.Now(),
	}, true
}

// readCapped reads at most webshellMaxBytes leading bytes of path. It opens the
// file and copies through an io.LimitReader so a huge (or actively growing) file
// can never pull an unbounded amount into memory during a scan. webshellMaxBytes
// is normalised to a positive default in New; the guard below is kept defensive
// in case a Collector is ever constructed without it.
func (c *Collector) readCapped(root *monitoredRoot, path string, expected Entry) ([]byte, map[string]any, error) {
	if root == nil {
		return nil, nil, os.ErrInvalid
	}
	f, err := root.open(path)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = f.Close() }()

	limit := c.webshellMaxBytes
	if limit <= 0 {
		limit = defaultWebshellMaxBytes
	}

	identity, eligible := responseFileIdentity(opAdded, root, expected)
	before, statErr := f.Stat()
	if !eligible || statErr != nil || !descriptorMatchesEntry(before, expected) {
		content, readErr := io.ReadAll(io.LimitReader(f, limit))
		return content, nil, readErr
	}

	prefix := &boundedPrefix{remaining: limit}
	hasher := sha256.New()
	read, readErr := io.Copy(io.MultiWriter(hasher, prefix), io.LimitReader(f, expected.Size+1))
	if readErr != nil {
		return nil, nil, readErr
	}
	after, statErr := f.Stat()
	if statErr != nil || !descriptorMatchesEntry(after, expected) || read != expected.Size ||
		hex.EncodeToString(hasher.Sum(nil)) != expected.Hash {
		return prefix.Bytes(), nil, nil
	}
	return prefix.Bytes(), identity, nil
}

func descriptorMatchesEntry(info os.FileInfo, expected Entry) bool {
	if info == nil || !info.Mode().IsRegular() || info.Size() != expected.Size {
		return false
	}
	_, _, device, inode, nlink := ownerInode(info)
	return device == expected.Device && inode == expected.Inode && nlink == expected.Nlink
}

type boundedPrefix struct {
	buffer    bytes.Buffer
	remaining int64
}

func (w *boundedPrefix) Write(p []byte) (int, error) {
	if w.remaining > 0 {
		keep := int64(len(p))
		if keep > w.remaining {
			keep = w.remaining
		}
		_, _ = w.buffer.Write(p[:keep])
		w.remaining -= keep
	}
	return len(p), nil
}

func (w *boundedPrefix) Bytes() []byte { return w.buffer.Bytes() }

func callWebshellScan(scan func(string, []byte) webshell.Verdict, path string, content []byte) (verdict webshell.Verdict, failed bool) {
	failed = true
	defer func() {
		if recover() != nil {
			verdict = webshell.Verdict{}
			failed = true
		}
	}()
	if scan == nil {
		return webshell.Verdict{}, true
	}
	return scan(path, content), false
}
