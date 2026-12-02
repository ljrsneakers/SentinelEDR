package privesc

// discover.go implements the frozen entry point discover: a strictly read-only,
// doubly-bounded walk of the configured roots that returns every privilege-bearing
// file (setuid/setgid, or carrying a security.capability xattr) as a privFile. It
// never writes, never executes, and never follows symlinks. All package-level
// identifiers here use the "dis" prefix except discover (the frozen contract with
// the owner file).

import (
	"errors"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
)

// capReader reads the raw security.capability xattr for a rooted path, defaulting to the
// build-tagged readCaps. It is a package variable so tests can inject a synthetic
// blob and exercise the discovery -> decodeCaps -> privFile.Caps wiring and the
// exec-bit gate deterministically on any platform (readCaps returns nil off Linux,
// so the real wire is otherwise unobservable in a portable unit test).
var capReader = readCaps

// discover walks every configured root and collects the privilege-bearing files.
// The walk is bounded twice — a per-directory depth cap (peMaxWalkDepth) and a
// global visited-entry cap (cfg.MaxEntries across all roots) — so it stays cheap on
// a host with a huge /usr or /home. The global cap is partitioned with a per-root
// floor (disRootLimit) so a single packed early root cannot exhaust it and starve a
// later root: every root is guaranteed a minimum walk. That matters because the
// attacker-favoured roots (/tmp, /dev/shm, web and home dirs — the only place the
// critical suid_suspicious_path finding fires) would otherwise be skipped entirely
// behind a large /usr. Overlapping roots (e.g. /bin symlinked to /usr/bin) collect
// each real file once. The result is sorted by path for stable, replayable output. A
// host with no privileged files (or a non-Linux build with no setuid bits under the
// roots) yields nil.
func discover(cfg Config) []privFile {
	files, _ := discoverComplete(cfg)
	return files
}

// discoverComplete returns complete=false when an unexpected filesystem error
// or entry-budget truncation prevents this pass from being authoritative.
func discoverComplete(cfg Config) ([]privFile, bool) {
	budget := cfg.MaxEntries
	if budget <= 0 {
		budget = defaultMaxEntries
	}
	// Guarantee every root a floor of the budget, but never reserve more than an even
	// split — floor*(n-1) must stay below the total or the earliest roots would get no
	// walk at all on a small budget.
	floor := disRootFloor
	if n := len(cfg.Roots); n > 0 && floor > budget/n {
		floor = budget / n
	}
	w := &disWalker{seen: make(map[string]bool), complete: true}
	for i, root := range cfg.Roots {
		if !filepath.IsAbs(root) || filepath.Clean(root) != root {
			w.complete = false
			continue
		}
		w.rootLimit = disRootLimit(budget, floor, i, len(cfg.Roots))
		w.walk(root)
	}
	disSortFiles(w.out)
	return w.out, w.complete
}

// disRootFloor is the minimum number of filesystem entries every configured root is
// guaranteed to be walked, no matter how large an earlier root is. It stops a packed
// system tree (a big /usr) from consuming the whole shared entry budget before the
// attacker-favoured roots are visited. It is capped down to an even split when the
// total budget is too small to grant every root this many (see discover).
const disRootFloor = 16384

// disRootLimit returns the cumulative visited-entry ceiling at which the walk of root
// i (of n) must stop. It reserves `floor` entries for each of the (n-i-1) roots after
// i, so every later root is guaranteed at least `floor` entries regardless of how
// large root i is; a root that finishes under its ceiling donates the remainder to
// later roots (the ceiling is cumulative over the shared entry counter). The final
// root's ceiling is the full `total`. discover passes floor <= total/n so the reserves
// never exceed total; the result is clamped to [0,total] defensively regardless.
func disRootLimit(total, floor, i, n int) int {
	remainingAfter := n - i - 1
	if remainingAfter < 0 {
		remainingAfter = 0
	}
	limit := total - floor*remainingAfter
	if limit < 0 {
		limit = 0
	}
	if limit > total {
		limit = total
	}
	return limit
}

// disWalker carries the mutable state of a discovery pass: the current root's
// cumulative visited-entry ceiling (rootLimit, reset per root by discover), the
// running entry count (shared across roots, so the ceiling enforces the global budget
// too), the set of already-collected paths (dedupe overlapping roots) and the
// accumulated result.
type disWalker struct {
	rootLimit int
	entries   int
	seen      map[string]bool
	out       []privFile
	complete  bool
}

// walk enumerates one root with WalkDir, appending privilege-bearing regular files
// to w.out. Unreadable entries are skipped; the depth and entry bounds cut the walk
// short rather than error.
func (w *disWalker) walk(root string) {
	sep := string(filepath.Separator)
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if path == root && errors.Is(walkErr, fs.ErrNotExist) {
				return filepath.SkipAll
			}
			w.complete = false
			return nil
		}
		w.entries++
		if w.entries > w.rootLimit {
			// Per-root cumulative ceiling. Because rootLimit is monotonic across roots
			// and the last root's ceiling is the full budget, this also enforces the
			// global visited-entry cap.
			w.complete = false
			return filepath.SkipAll
		}
		if d.IsDir() {
			// Depth bound: do not descend beyond peMaxWalkDepth levels below root.
			if rel, rerr := filepath.Rel(root, path); rerr == nil && rel != "." {
				if strings.Count(rel, sep)+1 > peMaxWalkDepth {
					return filepath.SkipDir
				}
			}
			return nil
		}
		// Only regular files can carry setuid/setgid or capabilities. Type() masks to
		// the type bits, so a regular file yields 0; symlinks (never followed by
		// WalkDir), devices, sockets and pipes are non-zero and skipped.
		if d.Type()&fs.ModeType != 0 {
			return nil
		}
		mode, ok := disRootedMode(root, path)
		if !ok {
			w.complete = false
			return nil
		}
		setuid := mode&fs.ModeSetuid != 0
		setgid := mode&fs.ModeSetgid != 0

		// Capabilities live only on executables; read the xattr only when an exec bit
		// is set, bounding the number of getxattr syscalls on a large tree.
		var caps []string
		if mode&0o111 != 0 {
			if blob, ok := capReader(root, path); ok {
				caps = decodeCaps(blob)
			} else {
				// The capability xattr could not be read — e.g. the binary is not
				// readable by an unprivileged agent (readCaps opens O_RDONLY, unlike
				// the O_PATH mode probe that already resolved the setuid/setgid bits),
				// or a TOCTOU unlink raced the walk. Do NOT drop the file: losing a
				// setuid-root binary from the privilege surface is exactly the false
				// negative this collector exists to prevent. Mark the pass incomplete
				// and fall through with capabilities unknown (nil); the
				// privilege-bearing gate below still discards a genuinely unprivileged
				// file whose cap read merely failed.
				w.complete = false
			}
		}
		if !setuid && !setgid && len(caps) == 0 {
			return nil // not privilege-bearing
		}

		clean := filepath.Clean(path)
		if w.seen[clean] {
			return nil // overlapping roots -> collect a given file once
		}
		w.seen[clean] = true
		w.out = append(w.out, privFile{Path: clean, Mode: mode, Caps: caps})
		return nil
	})
}

// disSortFiles orders discovered files by path for deterministic, replayable output.
func disSortFiles(files []privFile) {
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
}
