package webshell

import (
	"encoding/base64"
	"strings"
	"testing"
)

// This file locks the public scoring/aggregation surface of the scanner:
// combine (the diminishing-returns fold + hidden-layer bonus), dedupByID (the
// per-id winner selection), clamp, the Verdict severity bands, the Scanner
// option clamping, excerpt sanitisation, and the end-to-end Scan orchestration
// (raw scan + obfuscation-layer peel + re-scan + layer stamping). rules_test.go
// and deobfuscate_test.go cover the lower layers; this file guards the seam that
// turns matched signatures into the 0-100 verdict that drives severity and
// auto-response.

// hasRuleV reports whether a verdict carries a match for the given rule id.
func hasRuleV(v Verdict, id string) bool {
	for _, m := range v.Matches {
		if m.ID == id {
			return true
		}
	}
	return false
}

// matchByID returns the (first) match for id and whether it was present.
func matchByID(v Verdict, id string) (Match, bool) {
	for _, m := range v.Matches {
		if m.ID == id {
			return m, true
		}
	}
	return Match{}, false
}

// --- combine: the diminishing-returns fold ---------------------------------

func TestCombineArithmetic(t *testing.T) {
	cases := []struct {
		name    string
		matches []Match
		obf     int
		want    int
	}{
		// No matches: the verdict is only the (weak) obfuscation score.
		{"no matches no obf", nil, 0, 0},
		{"no matches with obf", nil, 25, 25},
		// Single match sets the floor; a clear-text (layer 0) hit gets no bonus.
		{"single layer0", []Match{{Weight: 30, Layer: 0}}, 0, 30},
		// The same single match recovered from a decoded layer earns hiddenBonus.
		{"single layer1 bonus", []Match{{Weight: 30, Layer: 1}}, 0, 30 + hiddenBonus},
		// Subsequent matches contribute at half weight (diminishing returns).
		{"two layer0", []Match{{Weight: 30, Layer: 0}, {Weight: 20, Layer: 0}}, 0, 30 + 10},
		// A hidden subsequent match adds half-weight PLUS the bonus.
		{"second is hidden", []Match{{Weight: 30, Layer: 0}, {Weight: 20, Layer: 1}}, 0, 30 + 10 + hiddenBonus},
		// The obfuscation score is added on top of the folded matches.
		{"folded plus obf", []Match{{Weight: 30, Layer: 0}, {Weight: 20, Layer: 0}}, 5, 30 + 10 + 5},
		// Strong overlapping signals saturate to the 100 ceiling.
		{"saturates to 100", []Match{{Weight: 60, Layer: 0}, {Weight: 60, Layer: 0}, {Weight: 60, Layer: 0}}, 0, 100},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := combine(tc.matches, tc.obf); got != tc.want {
				t.Errorf("combine(%v, %d) = %d, want %d", tc.matches, tc.obf, got, tc.want)
			}
		})
	}
}

// TestCombineFloorIsFirstMatch verifies the floor is taken from matches[0] (the
// caller's contract is that the slice is weight-sorted, strongest first) and is
// not diluted by the half-weighting applied to the rest.
func TestCombineFloorIsFirstMatch(t *testing.T) {
	// A lone strong hit floors the score at its full weight, never half.
	if got := combine([]Match{{Weight: 92, Layer: 0}}, 0); got != 92 {
		t.Fatalf("combine floor = %d, want 92", got)
	}
}

func TestClampBounds(t *testing.T) {
	cases := []struct {
		in, want int
	}{
		{-5, 0}, {-1, 0}, {0, 0}, {50, 50}, {100, 100}, {101, 100}, {1000, 100},
	}
	for _, tc := range cases {
		if got := clamp(tc.in); got != tc.want {
			t.Errorf("clamp(%d) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

// --- dedupByID: one winner per rule id -------------------------------------

func TestDedupByID(t *testing.T) {
	t.Run("tie breaks to deepest layer", func(t *testing.T) {
		// Same id, same weight, different layers: the deeper (hidden) one wins so
		// the hidden-code bonus survives into combine.
		out := dedupByID([]Match{
			{ID: "a", Weight: 50, Layer: 0},
			{ID: "a", Weight: 50, Layer: 1},
		})
		if len(out) != 1 {
			t.Fatalf("len = %d, want 1", len(out))
		}
		if out[0].Layer != 1 {
			t.Errorf("kept layer %d, want 1 (deepest on tie)", out[0].Layer)
		}
	})

	t.Run("higher weight beats deeper layer", func(t *testing.T) {
		// Weight dominates layer: a heavier clear-text hit outranks a lighter
		// hidden one for the same id.
		out := dedupByID([]Match{
			{ID: "a", Weight: 50, Layer: 1},
			{ID: "a", Weight: 70, Layer: 0},
		})
		if len(out) != 1 || out[0].Weight != 70 || out[0].Layer != 0 {
			t.Fatalf("got %+v, want single {W:70,L:0}", out)
		}
	})

	t.Run("first-seen order preserved", func(t *testing.T) {
		out := dedupByID([]Match{
			{ID: "a", Weight: 50, Layer: 0},
			{ID: "b", Weight: 40, Layer: 0},
			{ID: "a", Weight: 30, Layer: 0}, // dropped: weaker than the kept "a"
		})
		if len(out) != 2 || out[0].ID != "a" || out[1].ID != "b" {
			t.Fatalf("got %+v, want [a,b] in first-seen order", out)
		}
		if out[0].Weight != 50 {
			t.Errorf("kept a.Weight = %d, want 50", out[0].Weight)
		}
	})

	t.Run("empty id dropped", func(t *testing.T) {
		out := dedupByID([]Match{
			{ID: "", Weight: 99, Layer: 0},
			{ID: "a", Weight: 10, Layer: 0},
		})
		if len(out) != 1 || out[0].ID != "a" {
			t.Fatalf("got %+v, want only [a]", out)
		}
	})
}

// --- Verdict: severity bands and helpers -----------------------------------

func TestVerdictSeverityBands(t *testing.T) {
	// Boundaries are inclusive at each floor; test just below and at each cutoff.
	cases := []struct {
		score int
		label string
		mal   bool
	}{
		{0, "low", false},
		{39, "low", false},
		{40, "medium", true}, // ScoreSuspicious floor
		{69, "medium", true},
		{70, "high", true}, // ScoreLikely floor
		{89, "high", true},
		{90, "critical", true}, // ScoreConfirmed floor
		{100, "critical", true},
	}
	for _, tc := range cases {
		v := Verdict{Score: tc.score}
		if got := v.SeverityLabel(); got != tc.label {
			t.Errorf("score %d: SeverityLabel = %q, want %q", tc.score, got, tc.label)
		}
		if got := v.Malicious(); got != tc.mal {
			t.Errorf("score %d: Malicious = %v, want %v", tc.score, got, tc.mal)
		}
	}
}

func TestVerdictRuleIDsAndAttackType(t *testing.T) {
	v := Verdict{Matches: []Match{
		{ID: "eval_user_input"}, {ID: "eval_call"},
	}}
	ids := v.RuleIDs()
	if len(ids) != 2 || ids[0] != "eval_user_input" || ids[1] != "eval_call" {
		t.Errorf("RuleIDs = %v, want [eval_user_input eval_call] in order", ids)
	}
	if v.AttackType() != AttackTypeWebshell || v.AttackType() != "php_webshell" {
		t.Errorf("AttackType = %q, want php_webshell", v.AttackType())
	}
}

// --- Scanner: option clamping ----------------------------------------------

func TestScannerOptionClamping(t *testing.T) {
	if s := New(); s.maxBytes != defaultMaxBytes || s.maxLayers != defaultMaxLayers {
		t.Errorf("New() defaults = {%d,%d}, want {%d,%d}", s.maxBytes, s.maxLayers, defaultMaxBytes, defaultMaxLayers)
	}
	// Non-positive maxBytes falls back to the default; a positive value sticks.
	if s := New(WithMaxBytes(0)); s.maxBytes != defaultMaxBytes {
		t.Errorf("WithMaxBytes(0) = %d, want default %d", s.maxBytes, defaultMaxBytes)
	}
	if s := New(WithMaxBytes(-1)); s.maxBytes != defaultMaxBytes {
		t.Errorf("WithMaxBytes(-1) = %d, want default %d", s.maxBytes, defaultMaxBytes)
	}
	if s := New(WithMaxBytes(4096)); s.maxBytes != 4096 {
		t.Errorf("WithMaxBytes(4096) = %d, want 4096", s.maxBytes)
	}
	// Negative maxLayers clamps to 0 (decoding disabled); 0 is allowed as-is.
	if s := New(WithMaxLayers(-5)); s.maxLayers != 0 {
		t.Errorf("WithMaxLayers(-5) = %d, want 0", s.maxLayers)
	}
	if s := New(WithMaxLayers(0)); s.maxLayers != 0 {
		t.Errorf("WithMaxLayers(0) = %d, want 0", s.maxLayers)
	}
	if s := New(WithMaxLayers(2)); s.maxLayers != 2 {
		t.Errorf("WithMaxLayers(2) = %d, want 2", s.maxLayers)
	}
}

// --- Scan: end-to-end orchestration ----------------------------------------

func TestScanEmptyContent(t *testing.T) {
	v := New().Scan("x.php", nil)
	if v.Score != 0 || v.Matches != nil || v.Bytes != 0 || v.Layers != 0 {
		t.Errorf("empty scan = %+v, want zero verdict", v)
	}
	if v.Malicious() {
		t.Error("empty content must not be malicious")
	}
}

func TestScanChinaChopperCritical(t *testing.T) {
	src := []byte(`<?php @eval($_POST['x']);`)
	v := New().Scan("shell.php", src)

	// Three strong overlapping signals saturate to the ceiling.
	if v.Score != 100 {
		t.Errorf("score = %d, want 100", v.Score)
	}
	if v.SeverityLabel() != "critical" || !v.Malicious() {
		t.Errorf("severity = %q malicious = %v, want critical/true", v.SeverityLabel(), v.Malicious())
	}
	// No obfuscation, nothing to decode: layer count is zero, all matches clear-text.
	if v.Layers != 0 {
		t.Errorf("layers = %d, want 0", v.Layers)
	}
	if v.Bytes != len(src) {
		t.Errorf("bytes = %d, want %d", v.Bytes, len(src))
	}
	// Matches are weight-sorted: the syntax-aware data-flow proof (96) leads
	// the broader compatibility signatures that identify the same payload.
	if len(v.Matches) == 0 || v.Matches[0].ID != "ast_tainted_eval" {
		t.Fatalf("first match = %v, want ast_tainted_eval to lead", v.RuleIDs())
	}
	for _, id := range []string{"ast_tainted_eval", "eval_user_input", "china_chopper", "eval_call"} {
		if !hasRuleV(v, id) {
			t.Errorf("expected rule %q; got %v", id, v.RuleIDs())
		}
	}
}

// TestScanPeelsLayerAndStampsBonus is the crown-jewel path: a base64-wrapped
// payload must be decoded, re-scanned, and the recovered signal stamped with its
// layer so combine can award the hidden-code bonus.
func TestScanPeelsLayerAndStampsBonus(t *testing.T) {
	inner := []byte(`<?php eval($_POST['x']); echo 'shell'; ?>`)
	enc := base64.StdEncoding.EncodeToString(inner)
	src := []byte(`<?php eval(base64_decode('` + enc + `')); ?>`)

	v := New().Scan("packed.php", src)

	// Exactly one obfuscation layer was peeled.
	if v.Layers != 1 {
		t.Fatalf("layers = %d, want 1", v.Layers)
	}
	// The user-input eval only exists AFTER decoding, so it must be stamped layer 1.
	m, ok := matchByID(v, "eval_user_input")
	if !ok {
		t.Fatalf("eval_user_input not recovered from decoded layer; got %v", v.RuleIDs())
	}
	if m.Layer != 1 {
		t.Errorf("eval_user_input.Layer = %d, want 1 (recovered from decode)", m.Layer)
	}
	// The clear-text wrapper signal is present too, at layer 0.
	if wrap, ok := matchByID(v, "encoded_payload_exec"); !ok || wrap.Layer != 0 {
		t.Errorf("encoded_payload_exec = %+v, want present at layer 0", wrap)
	}
	if v.Score != 100 || v.SeverityLabel() != "critical" {
		t.Errorf("score = %d severity = %q, want 100/critical", v.Score, v.SeverityLabel())
	}
}

// TestScanMaxLayersZeroDisablesDecoding proves decoding is gated by maxLayers:
// with peeling off, the layer-1-only signal ($_POST hidden in base64) vanishes,
// yet the clear-text wrapper rules still flag the file — defense in depth.
func TestScanMaxLayersZeroDisablesDecoding(t *testing.T) {
	inner := []byte(`<?php eval($_POST['x']); echo 'shell'; ?>`)
	enc := base64.StdEncoding.EncodeToString(inner)
	src := []byte(`<?php eval(base64_decode('` + enc + `')); ?>`)

	v := New(WithMaxLayers(0)).Scan("packed.php", src)

	if v.Layers != 0 {
		t.Errorf("layers = %d, want 0 (decoding disabled)", v.Layers)
	}
	// The hidden user-input signal cannot be seen without decoding.
	if hasRuleV(v, "eval_user_input") {
		t.Error("eval_user_input must NOT fire when the payload stays base64-encoded")
	}
	// But the clear-text wrapper still trips, so the file is not a blind spot.
	if !hasRuleV(v, "encoded_payload_exec") {
		t.Errorf("encoded_payload_exec should still fire on the raw wrapper; got %v", v.RuleIDs())
	}
	if !v.Malicious() {
		t.Error("base64-wrapped eval must still be flagged malicious from layer 0")
	}
}

// TestScanMaxBytesTruncates verifies the byte cap is enforced BEFORE scanning:
// a shell whose payload sits past the cap is truncated out and goes unseen.
func TestScanMaxBytesTruncates(t *testing.T) {
	// 20 bytes of harmless padding, then the shell — a 10-byte cap sees only pad.
	src := []byte(strings.Repeat(" ", 20) + `<?php @eval($_POST['x']);`)
	v := New(WithMaxBytes(10)).Scan("shell.php", src)

	if v.Bytes != 10 {
		t.Errorf("bytes = %d, want 10 (truncated)", v.Bytes)
	}
	if v.Score != 0 || v.Malicious() {
		t.Errorf("truncated-away payload scored %d (malicious=%v), want 0/false", v.Score, v.Malicious())
	}
}

// TestScanTwoWeakTellsReachReviewFloor is a characterization test for a
// deliberate sharp edge: two lowest-tier structural tells (php://input read +
// permissive chmod, weight 30 each) stack via combine to 30 + 30/2 = 45, which
// clears ScoreSuspicious (40). That is by design — 40 is the "surface for AI
// review" floor, not an auto-block threshold — and this test pins the behavior
// so a scoring change cannot silently move that line.
func TestScanTwoWeakTellsReachReviewFloor(t *testing.T) {
	src := []byte(`<?php $x = file_get_contents('php://input'); chmod($f, 0755);`)
	v := New().Scan("cb.php", src)

	if !hasRuleV(v, "raw_input_read") || !hasRuleV(v, "permissive_chmod") {
		t.Fatalf("expected both weak tells to fire; got %v", v.RuleIDs())
	}
	if v.Score != 45 {
		t.Errorf("score = %d, want 45 (30 + 30/2)", v.Score)
	}
	if v.SeverityLabel() != "medium" || !v.Malicious() {
		t.Errorf("severity = %q malicious = %v, want medium/true (review floor)", v.SeverityLabel(), v.Malicious())
	}
}
