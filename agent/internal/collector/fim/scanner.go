package fim

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/sentineledr/agent/internal/collector"
	"github.com/sentineledr/agent/internal/model"
)

var errScanIncomplete = errors.New("fim scan incomplete")

// op labels the kind of change a diff event describes.
const (
	opAdded    = "added"
	opModified = "modified"
	opDeleted  = "deleted"
	// opAttr marks a permission/ownership change on a file whose content is
	// byte-identical (same hash). It is reported separately from opModified so a
	// silent chmod/chown — the classic privilege-escalation and persistence move
	// that never touches file content — is not absorbed as benign metadata drift.
	opAttr = "attributes"
)

// scan walks the configured roots, diffs the fresh state against the working-set
// baseline and emits one event per change. On a cold start it instead builds the
// baseline silently and emits a single summary event. It returns ctx.Err() if
// the traversal is cancelled.
func (c *Collector) scan(ctx context.Context, emit collector.Emit, cold bool) error {
	// Snapshot the baseline so the (potentially long) walk runs without holding
	// the lock. Scans are sequential, so this snapshot is an exact copy.
	c.mu.Lock()
	old := make(map[string]Entry, len(c.baseline))
	for k, v := range c.baseline {
		old[k] = v
	}
	c.mu.Unlock()

	current := make(map[string]Entry)
	roots, err := c.walk(ctx, current)
	if err != nil {
		return err
	}
	defer closeMonitoredRoots(roots)
	if !monitoredRootsUnchanged(roots) {
		logFIM(c.log, slog.LevelDebug, "fim: monitored root changed")
		return errScanIncomplete
	}

	if cold {
		if err := c.persistAll(current); err != nil {
			logFIM(c.log, slog.LevelWarn, "fim: baseline persist failed")
			return errBaselineUnavailable
		}
		c.mu.Lock()
		c.baseline = current
		c.mu.Unlock()
		// The cold baseline records pre-existing state, not a detection, so it is
		// established before its summary is offered: deferring it until the
		// summary is accepted would silently absorb every change made before the
		// retry. A rejected summary stays pending and is re-offered first on the
		// next scan.
		c.summaryPending, c.summaryFiles = true, len(current)
		return c.flushBaselineSummary(emit)
	}

	// Offer a still-pending cold-start summary before any diff so events keep
	// their natural order; if it is rejected again, nothing below is committed.
	if err := c.flushBaselineSummary(emit); err != nil {
		return err
	}

	type mutation struct {
		path   string
		entry  Entry
		remove bool
		events []model.Event
	}
	mutations := make([]mutation, 0)

	// Additions and modifications.
	for path, cur := range current {
		prev, existed := old[path]
		switch {
		case !existed:
			root := rootForPath(roots, path)
			events := []model.Event{c.diffEvent(opAdded, cur, Entry{}, root)}
			// A newly created sensitive file is the classic webshell drop; scan its
			// content and emit a correlated webshell event when it flags.
			if we, ok := c.webshellEvent(root, path, cur); ok {
				events = append(events, we)
			}
			mutations = append(mutations, mutation{path: path, entry: cur, events: events})
		case modifiedEntry(prev, cur):
			root := rootForPath(roots, path)
			events := []model.Event{c.diffEvent(opModified, cur, prev, root)}
			// A modified sensitive file may have had a shell injected into it; rescan
			// its content the same way.
			if we, ok := c.webshellEvent(root, path, cur); ok {
				events = append(events, we)
			}
			mutations = append(mutations, mutation{path: path, entry: cur, events: events})
		case permsOrOwnerChanged(prev, cur):
			// Content is byte-identical but the permission bits or ownership
			// changed: a chmod that adds setuid/setgid, a world-writable
			// relaxation, or a chown to root is a textbook privilege-escalation /
			// persistence step (MITRE T1548.001, T1222) that leaves the hash
			// untouched. Emit a dedicated permission-change event rather than
			// letting the silent branch below swallow it. No webshell rescan: the
			// content did not change, so a re-scan would see exactly what the prior
			// added/modified event already covered.
			root := rootForPath(roots, path)
			events := []model.Event{c.diffEvent(opAttr, cur, prev, root)}
			mutations = append(mutations, mutation{path: path, entry: cur, events: events})
		case cur != prev:
			// Only benign metadata drifted (inode/nlink/mtime with identical
			// content, mode and owner — e.g. an atomic write-and-rename). Refresh
			// the baseline silently, no event.
			mutations = append(mutations, mutation{path: path, entry: cur})
		}
	}

	// Deletions: anything previously baselined but no longer present.
	for path, prev := range old {
		if _, present := current[path]; !present {
			mutations = append(mutations, mutation{
				path: path, remove: true, events: []model.Event{c.diffEvent(opDeleted, prev, prev, nil)},
			})
		}
	}

	// Every event of a mutation must be accepted before its baseline entry is
	// saved and committed. The first rejection stops the pass: the remaining
	// mutations stay uncommitted (in memory and on disk) and are recomputed and
	// re-reported by the next scan's diff.
	for _, mutation := range mutations {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		for _, event := range mutation.events {
			if callEmit(emit, event) {
				return errEventDeliveryFailed
			}
		}
		if mutation.remove {
			if callStoreDelete(c.store, mutation.path) {
				logFIM(c.log, slog.LevelWarn, "fim: baseline delete failed")
				return errBaselineUnavailable
			}
			c.commitRemove(mutation.path)
			continue
		}
		if callStoreSave(c.store, mutation.path, mutation.entry) {
			logFIM(c.log, slog.LevelWarn, "fim: baseline save failed")
			return errBaselineUnavailable
		}
		c.commitApply(mutation.path, mutation.entry)
	}
	return nil
}

// walk traverses every configured root, collecting an Entry for each regular
// file into out. Linux reads are anchored to a pinned root descriptor and no
// symbolic-link component is followed. Any unreadable or unstable entry fails
// the complete scan; the caller preserves the previous baseline. The walk
// checks ctx per entry so a long traversal cancels promptly.
func (c *Collector) walk(ctx context.Context, out map[string]Entry) ([]*monitoredRoot, error) {
	visited := 0
	roots := make([]*monitoredRoot, 0, len(c.cfg.Paths))
	for _, root := range c.cfg.Paths {
		monitored, err := openMonitoredRoot(root)
		if err != nil {
			logFIM(c.log, slog.LevelDebug, "fim: monitored root unavailable")
			closeMonitoredRoots(roots)
			return nil, errScanIncomplete
		}
		roots = append(roots, monitored)
		err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if walkErr != nil {
				// d may be nil here (e.g. the root does not exist).
				logFIM(c.log, slog.LevelDebug, "fim: walk entry failed")
				return errScanIncomplete
			}
			visited++
			if visited > c.cfg.MaxEntries {
				return errScanIncomplete
			}
			if d.IsDir() {
				return nil
			}
			if !d.Type().IsRegular() {
				// Skip symlinks, sockets, devices and pipes; WalkDir does not
				// descend into symlinked directories either.
				return nil
			}
			info, err := d.Info()
			if err != nil {
				logFIM(c.log, slog.LevelDebug, "fim: stat failed")
				return errScanIncomplete
			}
			entry, err := c.entryFor(monitored, path, info)
			if err != nil {
				logFIM(c.log, slog.LevelDebug, "fim: fingerprint failed")
				return errScanIncomplete
			}
			if len(out) >= c.cfg.MaxFiles {
				return errScanIncomplete
			}
			out[path] = entry
			return nil
		})
		if err != nil {
			if ctx.Err() != nil {
				closeMonitoredRoots(roots)
				return nil, ctx.Err()
			}
			logFIM(c.log, slog.LevelDebug, "fim: walk root failed")
			closeMonitoredRoots(roots)
			return nil, errScanIncomplete
		}
	}
	return roots, nil
}

// entryFor builds the integrity fingerprint from a descriptor opened beneath
// root. Files larger than MaxFileSize keep an empty Hash (only metadata is
// recorded); genuinely unreadable files fail the complete scan.
func (c *Collector) entryFor(root *monitoredRoot, path string, _ os.FileInfo) (Entry, error) {
	f, err := root.open(path)
	if err != nil {
		return Entry{}, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return Entry{}, errScanIncomplete
	}
	uid, gid, device, inode, nlink := ownerInode(info)
	e := Entry{
		Path:      path,
		Size:      info.Size(),
		Mode:      uint32(info.Mode()),
		UID:       uid,
		GID:       gid,
		Device:    device,
		Inode:     inode,
		Nlink:     nlink,
		MTimeUnix: info.ModTime().Unix(),
	}
	if e.Size > c.cfg.MaxFileSize {
		return e, nil // hash intentionally skipped for oversize files
	}
	h, skipped, err := hashFile(f, c.cfg.MaxFileSize)
	if err != nil {
		return Entry{}, err
	}
	if skipped {
		// A symlink/non-regular swap after the walk's lstat, or a file that grew
		// past the cap between lstat and read: keep the metadata entry (so a later
		// reversion is still diffed) but record no hash, exactly like the oversize
		// short-circuit above.
		return e, nil
	}
	e.Hash = h
	return e, nil
}

// hashFile streams an already rooted and verified descriptor through SHA-256
// and returns the lowercase hex digest.
//
// The descriptor was opened with the Linux openat chain's O_NOFOLLOW,
// O_NONBLOCK and regular-file fstat checks. The copy remains bounded to
// maxSize+1 so a file that grows after fstat is reported as skipped rather than
// read to an attacker-controlled EOF. skipped is true when the descriptor is no
// longer regular or exceeds the cap; err is reserved for genuine read failures.
func hashFile(f *os.File, maxSize int64) (hash string, skipped bool, err error) {
	fi, err := f.Stat()
	if err != nil {
		return "", false, err
	}
	if !fi.Mode().IsRegular() {
		// Swapped to a FIFO/device/socket/dir after the walk's lstat: never read it.
		return "", true, nil
	}

	h := sha256.New()
	// maxSize+1 so a file sitting exactly at the cap still hashes; one extra byte
	// means it grew past the cap and is treated as oversize (skipped) rather than
	// read to an attacker-controlled EOF.
	n, err := io.Copy(h, io.LimitReader(f, maxSize+1))
	if err != nil {
		return "", false, err
	}
	if n > maxSize {
		return "", true, nil
	}
	return hex.EncodeToString(h.Sum(nil)), false, nil
}

func closeMonitoredRoots(roots []*monitoredRoot) {
	for _, root := range roots {
		root.close()
	}
}

func monitoredRootsUnchanged(roots []*monitoredRoot) bool {
	for _, root := range roots {
		if !root.unchanged() {
			return false
		}
	}
	return true
}

func rootForPath(roots []*monitoredRoot, path string) *monitoredRoot {
	var best *monitoredRoot
	for _, root := range roots {
		if _, ok := monitoredRelative(root.path, path); ok && (best == nil || len(root.path) > len(best.path)) {
			best = root
		}
	}
	return best
}

// modifiedEntry reports whether cur represents a content change versus old. When
// both sides carry a hash the hashes are authoritative; when a hash is missing
// (an oversize file was skipped) it falls back to size/mtime.
func modifiedEntry(old, cur Entry) bool {
	if cur.Hash != "" && old.Hash != "" {
		return cur.Hash != old.Hash
	}
	return cur.Size != old.Size || cur.MTimeUnix != old.MTimeUnix
}

// permsOrOwnerChanged reports whether cur differs from old in a security-relevant
// metadata dimension — permission/type bits (Mode) or ownership (UID/GID). Mode
// carries the setuid/setgid/sticky and the world-writable bits, so a chmod that
// gains setuid or relaxes permissions is caught here even when the file content
// (and therefore the hash) is unchanged. Pure inode/nlink/mtime drift is left to
// the caller's silent branch so a benign atomic rewrite does not raise an event.
func permsOrOwnerChanged(old, cur Entry) bool {
	return cur.Mode != old.Mode || cur.UID != old.UID || cur.GID != old.GID
}

// setIDMask is the setuid|setgid bit pair (in fs.FileMode's high bits). A file
// that gains either bit is the strongest privilege-escalation signal a metadata
// change can carry, so diffEvent raises such a change to High regardless of path.
const setIDMask = uint32(os.ModeSetuid | os.ModeSetgid)

// attrGainedSetID reports whether newMode carries a setuid/setgid bit that
// oldMode did not.
func attrGainedSetID(oldMode, newMode uint32) bool {
	return newMode&^oldMode&setIDMask != 0
}

// attrBecameWorldWritable reports whether newMode added the world-writable
// permission bit (o+w) that oldMode lacked.
func attrBecameWorldWritable(oldMode, newMode uint32) bool {
	const worldWrite = uint32(0o002)
	return newMode&worldWrite != 0 && oldMode&worldWrite == 0
}

func (c *Collector) commitApply(path string, e Entry) {
	c.mu.Lock()
	c.baseline[path] = e
	c.mu.Unlock()
}

func (c *Collector) commitRemove(path string) {
	c.mu.Lock()
	delete(c.baseline, path)
	c.mu.Unlock()
}

// persistAll writes a whole baseline, preferring a single batched transaction
// when the store supports it.
func (c *Collector) persistAll(entries map[string]Entry) error {
	if batch, ok := c.store.(interface {
		SaveAll(map[string]Entry) error
	}); ok {
		if callStoreSaveAll(batch, entries) {
			return errBaselineUnavailable
		}
		return nil
	}
	for p, e := range entries {
		if callStoreSave(c.store, p, e) {
			return errBaselineUnavailable
		}
	}
	return nil
}

// flushBaselineSummary offers the pending cold-start summary, clearing it only
// once the pipeline accepts it.
func (c *Collector) flushBaselineSummary(emit collector.Emit) error {
	if !c.summaryPending {
		return nil
	}
	if callEmit(emit, c.baselineEvent(c.summaryFiles)) {
		return errEventDeliveryFailed
	}
	c.summaryPending = false
	return nil
}

// callEmit reports whether the pipeline rejected event (or the emitter
// panicked); only a nil Emit result counts as accepted.
func callEmit(emit collector.Emit, event model.Event) (failed bool) {
	failed = true
	defer func() {
		if recover() != nil {
			failed = true
		}
	}()
	if emit == nil {
		return true
	}
	return emit(event) != nil
}

func callStoreSave(store baselineStore, path string, entry Entry) (failed bool) {
	failed = true
	defer func() {
		if recover() != nil {
			failed = true
		}
	}()
	return store == nil || store.Save(path, entry) != nil
}

func callStoreDelete(store baselineStore, path string) (failed bool) {
	failed = true
	defer func() {
		if recover() != nil {
			failed = true
		}
	}()
	return store == nil || store.Delete(path) != nil
}

func callStoreSaveAll(store interface{ SaveAll(map[string]Entry) error }, entries map[string]Entry) (failed bool) {
	failed = true
	defer func() {
		if recover() != nil {
			failed = true
		}
	}()
	return store == nil || store.SaveAll(entries) != nil
}

// baselineEvent is the single informational summary emitted on a cold start so a
// first run does not spam one event per pre-existing file.
func (c *Collector) baselineEvent(count int) model.Event {
	return model.Event{
		Type:     model.EventFIM,
		Severity: model.SevInfo,
		Score:    0,
		Title:    "FIM baseline established",
		Message:  fmt.Sprintf("integrity baseline established over %d files", count),
		Data: map[string]any{
			"file_count": count,
			"paths":      c.cfg.Paths,
		},
		Timestamp: time.Now(),
	}
}

// diffEvent builds a model.Event for a single change. For added/modified events
// cur is the fresh Entry and prev the previous one (used for old_hash); for
// deleted events both are the last known Entry.
func (c *Collector) diffEvent(op string, cur, prev Entry, root *monitoredRoot) model.Event {
	sensitive := c.isSensitive(cur.Path)

	var (
		sev   model.Severity
		score int
		title string
	)
	switch op {
	case opAdded:
		if sensitive {
			sev, score, title = model.SevHigh, 80, "New sensitive file created"
		} else {
			sev, score, title = model.SevLow, 20, "New file created"
		}
	case opModified:
		switch {
		case attrGainedSetID(prev.Mode, cur.Mode):
			// A modification that ALSO turns on a setuid/setgid bit in the same scan
			// interval is a modify-and-escalate step (drop a payload into an existing
			// file, then make it setuid-root). modifiedEntry wins the event op over
			// the opAttr branch below, but the escalation still deserves that branch's
			// weight — otherwise a co-occurring content+chmod on a non-sensitive path
			// scores SevLow/15 and buries a fresh setuid backdoor.
			sev, score, title = model.SevHigh, 75, "File modified and gained setuid/setgid bit"
		case sensitive:
			sev, score, title = model.SevHigh, 70, "Sensitive file modified"
		default:
			sev, score, title = model.SevLow, 15, "File modified"
		}
	case opAttr:
		switch {
		case attrGainedSetID(prev.Mode, cur.Mode):
			// A gained setuid/setgid bit is a strong privilege-escalation signal on
			// any path, sensitive or not, so it outranks the sensitivity tiering.
			sev, score, title = model.SevHigh, 75, "File gained setuid/setgid bit"
		case sensitive:
			sev, score, title = model.SevHigh, 65, "Sensitive file permissions or ownership changed"
		default:
			sev, score, title = model.SevLow, 15, "File permissions or ownership changed"
		}
	case opDeleted:
		sev, score, title = model.SevLow, 10, "File removed"
	}

	data := map[string]any{
		"op":    op,
		"hash":  cur.Hash,
		"mode":  cur.Mode,
		"uid":   cur.UID,
		"gid":   cur.GID,
		"inode": cur.Inode,
		"size":  cur.Size,
		"mtime": cur.MTimeUnix,
	}
	if op == opModified {
		data["old_hash"] = prev.Hash
	}
	// A permission/ownership transition is recorded for a standalone attribute
	// change (opAttr) AND for a modification that co-occurred with one (opModified
	// where perms/owner also moved). The content change wins the event op, but the
	// escalation signal must still ride along on that one event or it is lost until
	// a later attribute-only cycle that may never come.
	if op == opAttr || (op == opModified && permsOrOwnerChanged(prev, cur)) {
		// Carry the previous permission/ownership so the center sees the exact
		// transition (e.g. 0644 -> 4755, uid 33 -> 0) without re-deriving it.
		data["old_mode"] = prev.Mode
		data["old_uid"] = prev.UID
		data["old_gid"] = prev.GID
		if attrGainedSetID(prev.Mode, cur.Mode) {
			data["gained_setid"] = true
		}
		if attrBecameWorldWritable(prev.Mode, cur.Mode) {
			data["world_writable"] = true
		}
		if prev.UID != cur.UID || prev.GID != cur.GID {
			data["owner_changed"] = true
		}
	}
	if cur.Hash == "" && cur.Size > c.cfg.MaxFileSize {
		data["skipped_hash"] = true
	}
	if sensitive {
		// Flag for the center-side AI gate to prioritise this candidate.
		data["sensitive"] = true
	}
	if identity, ok := responseFileIdentity(op, root, cur); ok {
		data["response_identity_v1"] = identity
	}

	// The event text uses the bounded evidence form; the baseline, sensitivity
	// and response identity above keep the raw path.
	display := fimDisplayPath(cur.Path)
	return model.Event{
		Type:     model.EventFIM,
		Severity: sev,
		Score:    score,
		Title:    title,
		Message:  fmt.Sprintf("%s %s", display, verbForOp(op)),
		TraceKey: display,
		Entities: map[string]string{
			"file": display,
			"uid":  strconv.FormatUint(uint64(cur.UID), 10),
			"gid":  strconv.FormatUint(uint64(cur.GID), 10),
		},
		Data:      data,
		Timestamp: time.Now(),
	}
}

const maxResponseFileBytes = int64(128 << 20)

// responseFileIdentity creates a path-free-root action identity from facts
// already obtained through the pinned FIM descriptor. It authorizes nothing by
// itself; a future executor must map RootID back to its local configured root
// and re-prove every field immediately before mutation.
func responseFileIdentity(op string, root *monitoredRoot, entry Entry) (map[string]any, bool) {
	if op != opAdded && op != opModified {
		return nil, false
	}
	if root == nil || root.path == "" || entry.Hash == "" || entry.Device == 0 ||
		entry.Inode == 0 || entry.Nlink != 1 || entry.Size < 0 || entry.Size > maxResponseFileBytes {
		return nil, false
	}
	relative, ok := monitoredRelative(root.path, entry.Path)
	if !ok {
		return nil, false
	}
	relative = filepath.ToSlash(relative)
	rootID := ResponseRootID(root.path)
	if rootID == "" || relative == "" {
		return nil, false
	}
	return map[string]any{
		"root_id":       rootID,
		"relative_path": relative,
		"device":        strconv.FormatUint(entry.Device, 10),
		"inode":         strconv.FormatUint(entry.Inode, 10),
		"nlink":         strconv.FormatUint(entry.Nlink, 10),
		"size":          strconv.FormatInt(entry.Size, 10),
		"sha256":        entry.Hash,
	}, true
}

// ResponseRootID returns the stable, path-free identifier used in FIM event
// action identities. Production host-response wiring may use it only to map a
// locally configured FIM root back to the same identifier; it grants no
// authority by itself.
func ResponseRootID(root string) string {
	if root == "" || !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return ""
	}
	sum := sha256.Sum256([]byte("sentineledr-fim-root-v1\x00" + root))
	return "fim-" + hex.EncodeToString(sum[:16])
}

// verbForOp renders the human-readable verb used in an event message.
func verbForOp(op string) string {
	switch op {
	case opAdded:
		return "created"
	case opModified:
		return "modified"
	case opDeleted:
		return "removed"
	case opAttr:
		return "permissions/ownership changed"
	default:
		return op
	}
}
