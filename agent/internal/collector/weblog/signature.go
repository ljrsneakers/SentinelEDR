package weblog

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/sentineledr/agent/internal/model"
)

// attack types, ordered from most to least severe. The primary attack_type of
// a request is the highest-priority category that matched.
const (
	atkRCE    = "rce"
	atkLFI    = "lfi"
	atkSQLi   = "sqli"
	atkUpload = "upload"
	atkXSS    = "xss"
	atkScan   = "scan"
)

// priority is the tie-break order when a request trips several categories at
// once (e.g. an <script> payload that also shells out): the more dangerous
// classification wins.
var priority = []string{atkRCE, atkLFI, atkSQLi, atkUpload, atkXSS, atkScan}

// execExtAlt is the shared executable-script extension alternation used by the
// upload signatures below. It spans the PHP family (php, php3-php7, pht, phtm,
// phtml, phar), JSP (jsp, jspx), the ASP.NET handlers (asp, aspx, ashx, asmx),
// plus shtml and cgi. Bare .php alone missed real webshell vectors such as .phar
// and .pht.
const execExtAlt = `(?:php[0-9]?|pht|phtml?|phar|jspx?|aspx?|ashx|asmx|shtml|cgi)`

// shCmd is the shared set of shell commands treated as RCE evidence when they
// appear in a shell-execution context — chained after a ';' separator, or
// wrapped in a $(...) or backtick command substitution. Keeping one list means
// those three contexts stay in lock-step (the ';cmd' form has always used
// exactly these); a command substitution that wraps something else (an
// accounting "$(10)", a "$(document)", a markdown "`code`" span) is not RCE.
const shCmd = `(?:cat|ls|id|whoami|wget|curl|bash|sh)`

// sqlGap matches the tokens SQL permits between the UNION and SELECT keywords
// other than the ALL/DISTINCT set quantifier: run-of-the-mill whitespace and/or
// block comments. MySQL (and most engines) treat an inline /* ... */ comment as
// a single space, so "union/**/select" is a valid, semantically identical query
// used specifically to slip past adjacency-based filters. Requiring at least one
// gap token keeps "unionselect" (a single identifier, not a query) from matching.
const sqlGap = `(?:\s|/\*[\s\S]*?\*/)`

// Compiled, case-insensitive signatures. Matching runs against the URL-decoded
// request-target (see decode) plus the raw target, so both plaintext and
// percent-encoded payloads are caught.
var (
	// reScanPath flags probes for well-known sensitive files and admin panels.
	reScanPath = regexp.MustCompile(`(?i)(` +
		`/\.env|/\.git/(?:config|head)|/wp-login\.php|/wp-admin|/phpmyadmin|` +
		`/\.aws/credentials|/config\.php~|/\.ssh/|/actuator|/server-status)`)

	// reScannerUA flags recognizable security-scanner user agents.
	reScannerUA = regexp.MustCompile(`(?i)(sqlmap|nikto|nmap|masscan|acunetix|nessus|dirbuster|wpscan)`)

	// The UNION...SELECT alternative folds in the ALL/DISTINCT set quantifier and
	// tolerates comment/whitespace gaps (sqlGap), so classic evasions of a plain
	// "union\s+select" adjacency check — "UNION ALL SELECT", "union distinct
	// select", "union/**/select" — are all caught. At least one gap token is
	// required, so a benign path like "/union-station/select-seat" (where '-', not
	// whitespace, separates the words) does not match.
	reSQLi = regexp.MustCompile(`(?i)(` +
		`union` + sqlGap + `+(?:(?:all|distinct)` + sqlGap + `+)?select|` +
		`\bor\s+1=1|information_schema|sleep\(|benchmark\(|` +
		`xp_cmdshell|'\s*or\s*'|concat\()`)

	reXSS = regexp.MustCompile(`(?i)(<script|onerror\s*=|onload\s*=|javascript:|<img[^>]+src|alert\()`)

	reLFI = regexp.MustCompile(`(?i)(\.\./|/etc/passwd|/proc/self/environ|php://filter|php://input|data://|\.\.%2f)`)

	// reRCE flags command-injection / RCE payloads. The command-substitution and
	// /bin/sh alternatives require an injection context so benign traffic no longer
	// trips a Critical/95 auto-block:
	//   - $(...) and `...` fire only when they wrap a real shell command (shCmd),
	//     so an accounting "$(10)", a "$(document)", a markdown "`code`" span, or a
	//     stray backtick are not RCE;
	//   - /bin/sh|/bin/bash fires only when reached via the target start or a shell
	//     metacharacter/substitution/whitespace, not when it is a path component of
	//     a benign URL (e.g. /usr/bin/bash, /downloads/bin/bash.tar.gz).
	// Backtick alternatives are concatenated so the pattern can stay a mostly-raw
	// string literal.
	reRCE = regexp.MustCompile(`(?i)(` +
		// The command-separator alternative fires on a shell command chained after
		// a ';' OR a CR/LF. A newline is a first-class shell command separator, and
		// in a request target it only appears via %0a/%0d injection (or a malformed
		// request line), so "127.0.0.1%0aid" is command injection exactly as
		// "127.0.0.1;id" is — anchoring on a literal ';' let the %0a form evade.
		// The trailing (?:$|[^\w=]) replaces a bare \b so the command must not be
		// immediately followed by '=': ";id=42" is a parameter assignment (and even
		// in a shell "id=42" is a variable assignment, NOT running the id binary),
		// so a matrix parameter or ';'-separated query no longer trips a Critical/95
		// auto-block. A real injection (";id", ";id ", ";id;") has no '=' after it.
		`[;\r\n]\s*` + shCmd + `(?:$|[^\w=])` +
		`|\|\s*(?:sh|bash)\b` +
		`|\$\(\s*` + shCmd + `\b` +
		"|\x60\\s*" + shCmd + "\\b" +
		"|(?:^|[\\s;|&$(\x60'\"])/bin/(?:ba)?sh\\b" +
		// wget/curl count as RCE only when carrying a real command argument (a URL
		// scheme or an option flag), and chmod only with an actual mode, so bare
		// tool words in benign free text (e.g. a "curl tutorial" search query) no
		// longer trip a Critical false positive that could auto-block a real user.
		`|\b(?:wget|curl)\s+(?:-|(?:https?|ftp|tftp)://)` +
		`|\bchmod\s+(?:\+[rwxXst]|[0-7]{3,4})\b)`)

	// reExecExt matches an executable script extension anywhere in a path,
	// covering filename tricks such as "/upload/x.php/.jpg" and the classic upload
	// bypasses "/upload/x.php%00.jpg" (a NUL after the extension) and
	// "/upload/x.php .jpg" (a trailing space). The boundary class treats a NUL,
	// any whitespace, or any of / . ? ; : # \ as the end of the extension, so an
	// executable extension can no longer be smuggled past the check by appending a
	// separator plus a benign extension.
	reExecExt = regexp.MustCompile(`(?i)\.` + execExtAlt + `(?:[/.?;:#\x00\s\\]|$)`)

	// reExecEnd matches a path that ends directly in an executable extension.
	reExecEnd = regexp.MustCompile(`(?i)\.` + execExtAlt + `$`)
)

// maxDecodePasses bounds how many percent-decoding layers decode peels off. Two
// passes defeat double-encoding, but attackers layer a third (and fourth) level
// specifically to slip past a decoder that stops at two: "%25252e%25252e%25252f"
// needs three passes to reach "../", and after only two it is still "%2e%2e%2f",
// which no plaintext signature matches. Four passes cover double/triple/quadruple
// encoding — well past any legitimate use and past typical attacker layering — and
// the break-on-stable below keeps benign single-encoded traffic to a single pass,
// so the extra headroom costs nothing on normal input. The bound also caps work on
// a pathological input that keeps changing.
const maxDecodePasses = 4

// decode percent-decodes s repeatedly (up to maxDecodePasses) to defeat multi-layer
// encoding (e.g. %25252e%25252e -> %252e%252e -> %2e%2e -> ..). It is best-effort:
// on a strict-decode failure it falls back to a tolerant pass (see decodeTolerant)
// rather than abandoning the whole string, and a pass that changes nothing stops
// the loop. The last good value is returned.
//
// The tolerant fallback matters for evasion: url.QueryUnescape/PathUnescape are
// all-or-nothing, so a single stray '%' anywhere in the target (e.g. a trailing
// "%" appended to an otherwise valid "%2e%2e%2f" traversal) makes strict decode
// error out and, previously, decode returned the still-encoded string — which
// no plaintext signature matches, silently neutralising decoded-form detection.
func decode(s string) string {
	for i := 0; i < maxDecodePasses; i++ {
		d, err := url.QueryUnescape(s)
		if err != nil {
			d, err = url.PathUnescape(s)
			if err != nil {
				// Strict decode failed on a malformed escape. Decode every valid
				// %XX we can and leave the offending bytes literal, so a lone '%'
				// can no longer shield an embedded payload from matching.
				d = decodeTolerant(s)
			}
		}
		if d == s {
			break
		}
		s = d
	}
	return s
}

// decodeTolerant percent-decodes every well-formed %XX escape in s and leaves
// any malformed '%' (not followed by two hex digits) as a literal byte. Unlike
// url.QueryUnescape it never fails and does not treat '+' as a space, so it is a
// safe fallback on the strict-decode error path only.
func decodeTolerant(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
			b.WriteByte(unhex(s[i+1])<<4 | unhex(s[i+2]))
			i += 2
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func unhex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}

// sensitivePath reports whether the request targets a well-known sensitive path
// (both decoded and raw forms are checked). Used by the 401/403 emit rule.
func sensitivePath(r Record) bool {
	return reScanPath.MatchString(r.Path) || reScanPath.MatchString(decode(r.Path))
}

// isUpload reports an attempt to upload/write an executable script: a POST or
// PUT whose (decoded) path ends in an executable extension, or targets an
// "/upload" endpoint carrying such an extension anywhere in the path.
func isUpload(r Record) bool {
	switch strings.ToUpper(r.Method) {
	case "POST", "PUT":
	default:
		return false
	}
	p := decode(r.Path)
	if reExecEnd.MatchString(p) {
		return true
	}
	return strings.Contains(strings.ToLower(p), "/upload") && reExecExt.MatchString(p)
}

// Classify inspects a request and returns its primary attack_type, the matching
// severity/score, and the list of every category that matched (priority order).
// It returns ("", "", 0, nil) for traffic that trips no signature.
func Classify(r Record) (attackType string, sev model.Severity, score int, matched []string) {
	target := r.Path
	if r.Query != "" {
		target += "?" + r.Query
	}
	// Match against decoded and raw forms together.
	hay := decode(target) + " " + target

	// Fold the User-Agent and Referer into the signature haystack. Both are
	// captured by the parser and echoed into event telemetry, but were previously
	// only matched against the scanner-UA list — so a payload confined to a header
	// bypassed every RCE/SQLi/XSS/LFI signature. Attack payloads ride these headers
	// routinely: the canonical example is Shellshock ("() { :;}; /bin/bash -c ..."
	// delivered in User-Agent), but header-borne SQLi, XSS and LFI probes are common
	// too. A leading space keeps a header payload from splicing onto the target, and
	// each header contributes its decoded+raw forms just like the target does. ("-"
	// is the combined-log placeholder for an absent header — skip it.)
	if ua := r.UserAgent; ua != "" && ua != "-" {
		hay += " " + decode(ua) + " " + ua
	}
	if ref := r.Referer; ref != "" && ref != "-" {
		hay += " " + decode(ref) + " " + ref
	}

	hit := map[string]bool{}
	if reRCE.MatchString(hay) {
		hit[atkRCE] = true
	}
	if reLFI.MatchString(hay) {
		hit[atkLFI] = true
	}
	if reSQLi.MatchString(hay) {
		hit[atkSQLi] = true
	}
	if isUpload(r) {
		hit[atkUpload] = true
	}
	if reXSS.MatchString(hay) {
		hit[atkXSS] = true
	}
	if sensitivePath(r) || reScannerUA.MatchString(r.UserAgent) {
		hit[atkScan] = true
	}

	for _, k := range priority {
		if hit[k] {
			matched = append(matched, k)
		}
	}
	if len(matched) == 0 {
		return "", "", 0, nil
	}
	sev, score = severityFor(matched[0])
	return matched[0], sev, score, matched
}

// severityFor maps an attack_type to its local severity and pre-score (0-100).
func severityFor(attackType string) (model.Severity, int) {
	switch attackType {
	case atkRCE:
		return model.SevCritical, 95
	case atkLFI:
		return model.SevHigh, 85
	case atkSQLi:
		return model.SevHigh, 88
	case atkUpload:
		return model.SevHigh, 80
	case atkXSS:
		return model.SevMedium, 60
	case atkScan:
		return model.SevLow, 35
	default:
		return "", 0
	}
}
