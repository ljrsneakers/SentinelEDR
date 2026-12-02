// Package webshell statically inspects script file contents (primarily PHP) for
// webshell indicators and returns a 0-100 malice score with the rules that
// fired. It is a pure, dependency-free analyzer: callers read a file's bytes
// (the FIM collector already knows when a sensitive file changed) and pass them
// to Scan, which runs a signature catalog over the raw content, peels back
// common obfuscation layers (base64 / gzip / rot13 chains) and re-scans each
// decoded layer, then folds obfuscation heuristics into the final verdict.
//
// The package keeps its analysis seams explicit:
//   - webshell.go     public types, the Scan orchestration and score aggregation
//   - rules.go        the compatibility signature catalog
//   - ast.go          bounded PHP lexer, expression AST and local taint analysis
//   - deobfuscate.go  decodeLayers + obfuscationHeuristics
//
// Scan is safe for concurrent use: a Scanner holds only immutable configuration
// and the helpers operate purely on their arguments.
package webshell

import "sort"

// Score thresholds partitioning a verdict into severity bands. They are the
// single source of truth for both Verdict.Malicious and Verdict.SeverityLabel
// so callers never hard-code cutoffs.
const (
	// ScoreSuspicious is the floor at which a file is worth surfacing/AI review.
	ScoreSuspicious = 40
	// ScoreLikely marks a probable webshell.
	ScoreLikely = 70
	// ScoreConfirmed marks a near-certain webshell.
	ScoreConfirmed = 90
)

// AttackTypeWebshell is the attack_type stamped on emitted verdicts; it aligns
// with the center-side ATT&CK mapping (php_webshell -> persistence).
const AttackTypeWebshell = "php_webshell"

const (
	// hiddenBonus is added for a signal that only surfaced after decoding an
	// obfuscation layer: code hidden behind base64/gzip is more damning than the
	// same call written in the clear.
	hiddenBonus = 15
)

// Scanner configuration defaults.
const (
	defaultMaxBytes  = 2 << 20 // scan at most 2 MiB of any one file
	defaultMaxLayers = 3       // peel at most 3 nested obfuscation layers
)

// Match is a single triggered signature.
type Match struct {
	ID       string // stable rule id, e.g. "eval_user_input"
	Desc     string // short human description
	Weight   int    // 0-100 contribution to the aggregate score
	Layer    int    // 0 = raw file; N = after N decode layers
	Evidence string // synthetic classifier metadata; never source-file bytes
}

// Verdict is the result of scanning one file's contents.
type Verdict struct {
	Score      int     // 0-100 aggregate malice score
	Matches    []Match // triggered rules, deduplicated by id, highest weight first
	Obfuscated bool    // obfuscation heuristics tripped
	Layers     int     // number of obfuscation layers successfully decoded
	Bytes      int     // number of content bytes actually scanned
}

// Malicious reports whether the verdict clears the suspicious floor.
func (v Verdict) Malicious() bool { return v.Score >= ScoreSuspicious }

// AttackType returns the attack classification for a malicious verdict.
func (v Verdict) AttackType() string { return AttackTypeWebshell }

// SeverityLabel maps the score onto the shared severity vocabulary
// (low/medium/high/critical) used by model.Severity center-side.
func (v Verdict) SeverityLabel() string {
	switch {
	case v.Score >= ScoreConfirmed:
		return "critical"
	case v.Score >= ScoreLikely:
		return "high"
	case v.Score >= ScoreSuspicious:
		return "medium"
	default:
		return "low"
	}
}

// RuleIDs returns the ids of every match in the verdict, order preserved. It is
// a convenience for building event payloads.
func (v Verdict) RuleIDs() []string {
	ids := make([]string, len(v.Matches))
	for i, m := range v.Matches {
		ids[i] = m.ID
	}
	return ids
}

// Scanner runs the webshell signature catalog over file contents. Construct one
// with New and reuse it; it carries no per-scan state.
type Scanner struct {
	maxBytes  int
	maxLayers int
}

// Option customises a Scanner.
type Option func(*Scanner)

// WithMaxBytes caps how many leading bytes of a file are scanned (<= 0 keeps the
// default). Webshells are small; the cap bounds work on pathological inputs.
func WithMaxBytes(n int) Option { return func(s *Scanner) { s.maxBytes = n } }

// WithMaxLayers caps how many nested obfuscation layers are peeled (< 0 clamps
// to 0, disabling decoding).
func WithMaxLayers(n int) Option { return func(s *Scanner) { s.maxLayers = n } }

// New builds a Scanner with production defaults, applying any options.
func New(opts ...Option) *Scanner {
	s := &Scanner{maxBytes: defaultMaxBytes, maxLayers: defaultMaxLayers}
	for _, o := range opts {
		o(s)
	}
	if s.maxBytes <= 0 {
		s.maxBytes = defaultMaxBytes
	}
	if s.maxLayers < 0 {
		s.maxLayers = 0
	}
	return s
}

// Scan inspects content (already read from path) and returns a Verdict. path is
// advisory (used only for evidence context); the decision is content-driven.
// Empty content yields a zero verdict.
func (s *Scanner) Scan(path string, content []byte) Verdict {
	if len(content) == 0 {
		return Verdict{}
	}
	if s.maxBytes > 0 && len(content) > s.maxBytes {
		content = content[:s.maxBytes]
	}

	// Layer 0: the raw file.
	matches := scanContent(content, 0)

	// Peel obfuscation layers and re-scan each decoded payload. Hidden calls are
	// scored higher (see combine) because clear-text code has innocent uses that
	// base64-wrapped eval does not.
	layers := decodeLayers(content, s.maxLayers)
	for i, dec := range layers {
		matches = append(matches, scanContent(dec, i+1)...)
	}

	obfScore, obfuscated := obfuscationHeuristics(content)

	matches = dedupByID(matches)
	sort.SliceStable(matches, func(i, j int) bool { return matches[i].Weight > matches[j].Weight })

	return Verdict{
		Score:      combine(matches, obfScore),
		Matches:    matches,
		Obfuscated: obfuscated,
		Layers:     len(layers),
		Bytes:      len(content),
	}
}

// combine folds the (deduped, weight-sorted) matches and the obfuscation score
// into a 0-100 result. The strongest signal sets the floor; each additional
// distinct rule contributes with diminishing returns, and signals recovered
// from decoded layers earn a hidden-code bonus. Obfuscation alone (no rule hit)
// is only weakly suspicious.
func combine(matches []Match, obfScore int) int {
	if len(matches) == 0 {
		return clamp(obfScore)
	}
	score := matches[0].Weight
	if matches[0].Layer > 0 {
		score += hiddenBonus
	}
	for _, m := range matches[1:] {
		add := m.Weight / 2
		if m.Layer > 0 {
			add += hiddenBonus
		}
		score += add
	}
	score += obfScore
	return clamp(score)
}

// dedupByID keeps one Match per rule id — the highest-weight occurrence, and on
// a tie the deepest layer (so the hidden-code bonus is preserved). First-seen
// order is retained for determinism before the caller sorts.
func dedupByID(in []Match) []Match {
	best := make(map[string]int, len(in)) // id -> index into out
	out := make([]Match, 0, len(in))
	for _, m := range in {
		if m.ID == "" {
			continue
		}
		if idx, ok := best[m.ID]; ok {
			cur := out[idx]
			if m.Weight > cur.Weight || (m.Weight == cur.Weight && m.Layer > cur.Layer) {
				out[idx] = m
			}
			continue
		}
		best[m.ID] = len(out)
		out = append(out, m)
	}
	return out
}

// clamp bounds a raw score into [0, 100].
func clamp(n int) int {
	if n < 0 {
		return 0
	}
	if n > 100 {
		return 100
	}
	return n
}
