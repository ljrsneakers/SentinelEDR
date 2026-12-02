// Package triage decides which raw events are worth escalating to the (paid) AI
// analyzer, and extracts the artifact to analyze. Concentrating that policy in
// one tested place is what makes the DeepSeek strategy tunable: because the
// backend is cheap, we can widen the candidate type set and lower the score
// threshold to scan more finely — all by changing a Gate's construction inputs,
// not by touching the worker loop.
package triage

import (
	"strings"

	"github.com/sentineledr/center/internal/analysis/ai"
	"github.com/sentineledr/center/internal/model"
)

// DefaultTypes are the event families whose hits carry an analyzable code/log
// artifact. SSH/process/network events are correlated elsewhere, not sent to a
// code-judging LLM.
var DefaultTypes = []string{"webshell", "fim", "weblog"}

// DefaultMinScore is intentionally low: DeepSeek is cheap, so we escalate almost
// any candidate of a scannable type that carries an artifact, rather than only
// the already-high-confidence ones. Score 0 (pure noise) is still skipped.
const DefaultMinScore = 1

// snippetKeys are the Data fields a collector may use to carry the excerpt,
// tried in order.
var snippetKeys = []string{"snippet", "content", "code", "sample"}

// Gate is a stateless escalation policy: a set of eligible event types and a
// minimum score. It is safe for concurrent use.
type Gate struct {
	types    map[string]struct{}
	minScore int
}

// NewGate builds a gate. Empty types falls back to DefaultTypes; a non-positive
// minScore falls back to DefaultMinScore. Type matching is case-insensitive.
func NewGate(types []string, minScore int) *Gate {
	if len(types) == 0 {
		types = DefaultTypes
	}
	set := make(map[string]struct{}, len(types))
	for _, t := range types {
		if t = strings.ToLower(strings.TrimSpace(t)); t != "" {
			set[t] = struct{}{}
		}
	}
	if minScore <= 0 {
		minScore = DefaultMinScore
	}
	return &Gate{types: set, minScore: minScore}
}

// Candidate reports whether e should go to the AI analyzer and, if so, builds the
// Finding to analyze. It returns (finding, true) only when the event type is
// eligible, the score clears the threshold, and an analyzable snippet is present
// — there is nothing to judge without the artifact.
func (g *Gate) Candidate(e model.Event) (ai.Finding, bool) {
	if _, ok := g.types[strings.ToLower(e.Type)]; !ok {
		return ai.Finding{}, false
	}
	if e.Score < g.minScore {
		return ai.Finding{}, false
	}
	snippet := firstStringField(e.Data, snippetKeys...)
	if strings.TrimSpace(snippet) == "" {
		return ai.Finding{}, false
	}
	file := e.Entities["file"]
	return ai.Finding{
		FilePath: file,
		Language: guessLanguage(file, e.Type, e.Data),
		Snippet:  snippet,
		RuleHits: stringSlice(e.Data["rule_hits"]),
		Context:  strings.TrimSpace(e.Title + " " + e.Message),
	}, true
}

// firstStringField returns the first key in data whose value is a non-empty
// string.
func firstStringField(data map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := data[k].(string); ok && v != "" {
			return v
		}
	}
	return ""
}

// stringSlice coerces a Data value (either []string or the []any that survives a
// JSON round-trip) into []string, dropping non-strings.
func stringSlice(v any) []string {
	switch s := v.(type) {
	case []string:
		return s
	case []any:
		out := make([]string, 0, len(s))
		for _, item := range s {
			if str, ok := item.(string); ok {
				out = append(out, str)
			}
		}
		return out
	default:
		return nil
	}
}

// guessLanguage infers the snippet language for the model prompt from the file
// extension first, then the event type, then an explicit Data["language"].
func guessLanguage(file, eventType string, data map[string]any) string {
	switch ext := strings.ToLower(fileExt(file)); ext {
	case "php", "php5", "php7", "phtml", "pht":
		return "php"
	case "js", "mjs", "cjs":
		return "javascript"
	case "sh", "bash":
		return "bash"
	case "py":
		return "python"
	case "sql":
		return "sql"
	case "log":
		return "log"
	case "asp", "aspx":
		return "asp"
	case "jsp", "jspx":
		return "jsp"
	}
	if lang := firstStringField(data, "language", "lang"); lang != "" {
		return lang
	}
	switch strings.ToLower(eventType) {
	case "webshell":
		return "php" // dominant webshell language on this stack
	case "weblog":
		return "log"
	}
	return ""
}

// fileExt returns the lowercase extension without the dot ("" if none).
func fileExt(path string) string {
	if i := strings.LastIndexByte(path, '.'); i >= 0 && i < len(path)-1 {
		// Guard against a dot in a directory segment (e.g. /a.b/c).
		if strings.ContainsAny(path[i:], "/\\") {
			return ""
		}
		return path[i+1:]
	}
	return ""
}
