package webshell

import (
	"bytes"
	"regexp"
)

// This file is the webshell signature catalog. scanContent runs a fixed,
// ordered list of rules over one file's content (the raw bytes, or a payload
// recovered from a decoded obfuscation layer) and returns a Match for every
// rule that fires.
//
// Design notes:
//   - Every regexp is compiled once as a package-level var and is
//     case-insensitive ((?i)) because PHP function names are case-insensitive.
//   - Go's regexp is RE2: it runs in guaranteed linear time with no
//     backreferences, so the scan is panic-free and bounded even on binary or
//     garbage input.
//   - The rule list is iterated in a fixed order, so the output slice is
//     deterministic (same input -> same slice, same order). Nothing here ranges
//     over a map to build results.
//   - Source->sink combinations require BOTH a user-input superglobal AND a
//     dangerous sink to be present before the high-confidence Match is emitted;
//     the weaker standalone Match may still fire from its own rule.

// --- user-input sources (request superglobals / raw request body) -----------

var reSuperglobal = regexp.MustCompile(`(?i)(\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES|ENV)\b|\$HTTP_(GET|POST|COOKIE|SERVER)_VARS\b|php://input)`)

// --- code / command sinks and obfuscation markers --------------------------

var (
	// reEvalSink is the set of code-execution sinks used by the eval combo.
	reEvalSink = regexp.MustCompile(`(?i)\b(eval|assert|create_function|call_user_func|call_user_func_array)\s*\(`)
	// reEvalCall is the standalone eval/assert presence rule.
	reEvalCall = regexp.MustCompile(`(?i)@?\s*\b(eval|assert)\s*\(`)
	// reCmdSink is the set of OS-command execution sinks.
	reCmdSink = regexp.MustCompile(`(?i)\b(system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\(`)
	// reBacktick matches PHP backtick command execution on a single line.
	reBacktick = regexp.MustCompile("(?i)`[^`\r\n]*[a-z0-9$/][^`\r\n]*`")
	// rePregReplaceE matches preg_replace whose first (pattern) argument carries
	// the deprecated /e (eval) modifier, e.g. preg_replace('/.*/e', ...).
	rePregReplaceE = regexp.MustCompile(`(?i)\bpreg_replace\s*\(\s*(?:'[^']*e[a-z]*'|"[^"]*e[a-z]*")`)
	// reCreateFunction matches the create_function sink.
	reCreateFunction = regexp.MustCompile(`(?i)\bcreate_function\s*\(`)
	// reIncludeUser matches include/require fed directly by a superglobal (LFI/RFI).
	reIncludeUser = regexp.MustCompile(`(?i)\b(include|include_once|require|require_once)\b\s*\(?\s*@?\s*\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES)\b`)

	// reEncodedExec matches an exec/unpack function wrapping a decode function,
	// e.g. eval(base64_decode(...)) or gzinflate(base64_decode(...)).
	reEncodedExec = regexp.MustCompile(`(?i)\b(eval|assert|gzinflate|gzuncompress|gzdecode|str_rot13|create_function|preg_replace)\s*\(\s*@?\s*(base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|convert_uudecode)\s*\(`)
	// rePackedPayload matches an unpacker wrapping base64_decode.
	rePackedPayload = regexp.MustCompile(`(?i)\b(gzinflate|gzuncompress|gzdecode|str_rot13)\s*\(\s*@?\s*base64_decode\s*\(`)

	// reKnownMarker matches names/strings from well-known webshell kits.
	reKnownMarker = regexp.MustCompile(`(?i)(c99shell|\bc99\b|r57shell|\br57\b|\bb374k\b|filesman|phpspy|angelshell|mini[\s_-]?shell|\bwso\b|weevely|china[\s_-]?chopper)`)
	// reChinaChopper matches the classic one-liner eval/assert on a superglobal.
	reChinaChopper = regexp.MustCompile(`(?i)@?\s*(eval|assert)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)\s*\[`)

	// reDropPhp matches dropping an executable PHP file via upload or write.
	reDropPhp = regexp.MustCompile(`(?i)(move_uploaded_file\s*\([^;]*\.(php|phtml|php[0-9]|phar)\b|file_put_contents\s*\([^,]*\.(php|phtml|php[0-9]|phar)\b)`)
	// rePermissiveChmod matches chmod to a world-writable/executable mode.
	rePermissiveChmod = regexp.MustCompile(`(?i)\bchmod\s*\([^)]*\b0?7(77|55)\b`)
	// reCharObf matches function names built from \xNN or chr() concatenation.
	reCharObf = regexp.MustCompile(`(?i)((\\x[0-9a-f]{2}){4,}|(chr\s*\(\s*\d+\s*\)\s*\.\s*){2,})`)
	// reVarVar matches variable-variable / $GLOBALS dispatch driven by user input.
	reVarVar = regexp.MustCompile(`(?i)(\$\{\s*\$_(GET|POST|REQUEST|COOKIE|SERVER)|\$GLOBALS\s*\[\s*\$_(GET|POST|REQUEST|COOKIE|SERVER)|\$\$[a-z_]\w*\s*\()`)
	// reVariableInjection matches extract() on a superglobal or single-arg parse_str.
	reVariableInjection = regexp.MustCompile(`(?i)(extract\s*\(\s*\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES)|parse_str\s*\(\s*[^,)]+\))`)
	// reRawInput matches reads of the raw request body.
	reRawInput = regexp.MustCompile(`(?i)php://input`)
	// reErrorReporting matches error_reporting(0), the "hide my mess" tell.
	reErrorReporting = regexp.MustCompile(`(?i)error_reporting\s*\(\s*0\s*\)`)
	// reAtSilence matches an @-silenced dangerous call.
	reAtSilence = regexp.MustCompile(`(?i)@\s*(eval|assert|include|require|file_get_contents|fopen|system|exec|shell_exec|passthru|preg_replace|create_function|call_user_func|base64_decode)`)

	// reSuperCall matches a superglobal invoked directly as a callable,
	// e.g. $_GET['x']('id').
	reSuperCall = regexp.MustCompile(`(?i)\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES)\s*(\[[^\]]*\]\s*)+\(`)
	// reSuperToVar matches assigning a superglobal into a plain variable; group 1
	// is the tainted variable name (without the leading $).
	reSuperToVar = regexp.MustCompile(`(?i)\$([a-z_]\w*)\s*=\s*@?\s*\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)\b`)
)

// maxTaintedVars bounds how many superglobal->variable assignments the dynamic
// call matcher will follow, keeping work bounded on pathological input.
const maxTaintedVars = 32

// rule is one entry in the signature catalog. match reports whether the rule
// fired and, if so, a [start,end] byte range used to build the evidence
// snippet.
type rule struct {
	id     string
	desc   string
	weight int
	match  func(content []byte) (loc []int, ok bool)
}

// single adapts a compiled regexp into a rule matcher: it fires on the first
// match and returns that match's location for evidence.
func single(re *regexp.Regexp) func([]byte) ([]int, bool) {
	return func(content []byte) ([]int, bool) {
		if loc := re.FindIndex(content); loc != nil {
			return loc, true
		}
		return nil, false
	}
}

// matchEvalUserInput fires when a user-input superglobal and a code-eval sink
// (eval/assert/create_function/call_user_func* or preg_replace/e) both appear.
func matchEvalUserInput(content []byte) ([]int, bool) {
	if !reSuperglobal.Match(content) {
		return nil, false
	}
	if loc := reEvalSink.FindIndex(content); loc != nil {
		return loc, true
	}
	if loc := rePregReplaceE.FindIndex(content); loc != nil {
		return loc, true
	}
	return nil, false
}

// matchCmdUserInput fires when a superglobal and an OS-command sink (including
// backtick execution) both appear.
func matchCmdUserInput(content []byte) ([]int, bool) {
	if !reSuperglobal.Match(content) {
		return nil, false
	}
	if loc := reCmdSink.FindIndex(content); loc != nil {
		return loc, true
	}
	if loc := reBacktick.FindIndex(content); loc != nil {
		return loc, true
	}
	return nil, false
}

// matchDynamicCall fires when the callable of a variable function call is
// user-controlled: either a superglobal invoked directly ($_GET['x'](...)) or a
// superglobal first stored in a variable which is then called ($f=$_POST['a'];
// $f(...)). The taint is tied to the same variable name to limit false hits.
func matchDynamicCall(content []byte) ([]int, bool) {
	if loc := reSuperCall.FindIndex(content); loc != nil {
		return loc, true
	}
	for _, sm := range reSuperToVar.FindAllSubmatchIndex(content, maxTaintedVars) {
		if len(sm) < 4 || sm[2] < 0 || sm[3] > len(content) {
			continue
		}
		name := content[sm[2]:sm[3]]
		if loc, ok := calledAsFunction(content, name); ok {
			return loc, true
		}
	}
	return nil, false
}

// matchSilencedErrors fires when error_reporting(0) is paired with an
// @-silenced dangerous call — a weak "hide the shell" tell.
func matchSilencedErrors(content []byte) ([]int, bool) {
	loc := reErrorReporting.FindIndex(content)
	if loc == nil || !reAtSilence.Match(content) {
		return nil, false
	}
	return loc, true
}

// calledAsFunction reports whether the PHP variable $name is invoked as a
// function ($name( ... ) with optional intervening spaces). PHP variable names
// are case-sensitive, so the match is exact. It returns the [start,end] range of
// the "$name(" occurrence for evidence.
func calledAsFunction(content, name []byte) ([]int, bool) {
	if len(name) == 0 {
		return nil, false
	}
	needle := make([]byte, 0, len(name)+1)
	needle = append(needle, '$')
	needle = append(needle, name...)
	from := 0
	for from < len(content) {
		i := bytes.Index(content[from:], needle)
		if i < 0 {
			return nil, false
		}
		start := from + i
		pos := start + len(needle)
		// Reject a longer identifier (e.g. $foobar when looking for $foo).
		if pos < len(content) && isIdentByte(content[pos]) {
			from = start + 1
			continue
		}
		j := pos
		for j < len(content) && (content[j] == ' ' || content[j] == '\t') {
			j++
		}
		if j < len(content) && content[j] == '(' {
			return []int{start, j + 1}, true
		}
		from = start + 1
	}
	return nil, false
}

// isIdentByte reports whether c can appear inside a PHP identifier.
func isIdentByte(c byte) bool {
	return c == '_' ||
		(c >= '0' && c <= '9') ||
		(c >= 'a' && c <= 'z') ||
		(c >= 'A' && c <= 'Z')
}

// rules is the ordered signature catalog. Order is fixed for deterministic
// output; roughly high-confidence source->sink combos first, then standalone
// dangerous-function presence, kit markers, and weak structural tells.
var rules = []rule{
	{"eval_user_input", "user input flows into a code-eval sink", 92, matchEvalUserInput},
	{"cmd_exec_user_input", "user input flows into an OS-command sink", 90, matchCmdUserInput},
	{"china_chopper", "classic eval/assert on a superglobal (China Chopper)", 90, single(reChinaChopper)},
	{"dynamic_call_user_input", "variable function call whose callable is user-controlled", 88, matchDynamicCall},
	{"include_user_input", "include/require fed by user input (LFI/RFI)", 80, single(reIncludeUser)},
	{"encoded_payload_exec", "exec/unpack function wrapping base64_decode", 78, single(reEncodedExec)},
	{"preg_replace_eval", "preg_replace with the deprecated /e (eval) modifier", 70, single(rePregReplaceE)},
	{"known_shell_marker", "string/name from a known webshell kit", 70, single(reKnownMarker)},
	{"packed_payload", "unpacker (gzinflate/rot13) wrapping base64_decode", 65, single(rePackedPayload)},
	{"eval_call", "eval/assert call present", 60, single(reEvalCall)},
	{"cmd_exec_call", "OS-command execution function present", 55, single(reCmdSink)},
	{"backtick_exec", "backtick command execution present", 55, single(reBacktick)},
	{"create_function", "create_function present (dynamic code)", 55, single(reCreateFunction)},
	{"drop_php_file", "writes/uploads an executable PHP file", 55, single(reDropPhp)},
	{"char_obfuscated_call", "identifier built from \\xNN or chr() concatenation", 55, single(reCharObf)},
	{"varvar_call", "variable-variable / $GLOBALS dispatch from user input", 55, single(reVarVar)},
	{"variable_injection", "extract()/parse_str() injecting variables from input", 50, single(reVariableInjection)},
	{"raw_input_read", "reads the raw request body (php://input)", 30, single(reRawInput)},
	{"permissive_chmod", "chmod to a world-writable/executable mode", 30, single(rePermissiveChmod)},
	{"silenced_errors", "error_reporting(0) with @-silenced dangerous calls", 20, matchSilencedErrors},
}

// scanContent runs the webshell signature catalog over content and returns a
// Match for every rule that fires. layer is 0 for the raw file and >0 for a
// payload recovered from a decoded obfuscation layer; it is stamped onto every
// Match so the aggregator can reward hidden-code hits. The result is
// deterministic (rules are iterated in a fixed order) and returns nil when
// nothing matches.
func scanContent(content []byte, layer int) []Match {
	if len(content) == 0 {
		return nil
	}
	var matches []Match
	for _, r := range rules {
		_, ok := r.match(content)
		if !ok {
			continue
		}
		// Evidence is classifier metadata, never a slice of PHP source. Script
		// literals can contain database credentials, API keys or request values
		// and must not be copied into events or logs.
		m := Match{
			ID:       r.id,
			Desc:     r.desc,
			Weight:   r.weight,
			Layer:    layer,
			Evidence: "signature rule=" + r.id + " layer=" + astSmallInt(layer),
		}
		matches = append(matches, m)
	}
	// The lexical/AST pass complements the broad compatibility signatures
	// above. It only emits synthetic flow metadata and therefore never copies a
	// request value, literal, or other potentially sensitive source bytes into
	// evidence.
	matches = append(matches, scanPHPDataflow(content, layer)...)
	return matches
}
