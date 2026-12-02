package siteguard

// vhostparse.go implements the two frozen vhost parser entry points declared by
// the package contract: parseNginxVhost and parseApacheVhost. Both are PURE —
// input is the full text of a single vhost config file, output is one vhSite per
// server block. They never touch the filesystem, never panic, and depend only on
// the standard library (strings + strconv). Every other package-level identifier
// in this file is prefixed "vhp" so it cannot collide with the sibling parser /
// discovery / audit files that share the package scope.

import (
	"strconv"
	"strings"
)

// parseNginxVhost parses an nginx vhost file into one vhSite per `server { }`
// block. It works on a flat token stream (words plus the significant single
// characters `{`, `}`, `;`) produced after comments are stripped, tracking brace
// depth so that server-level directives can be told apart from directives nested
// inside a location (or any other) inner block.
func parseNginxVhost(content string) []vhSite {
	tokens := vhpTokenize(content)

	var sites []vhSite
	var cur *vhSite    // the server block currently being accumulated; nil when outside one
	depth := 0         // current brace nesting depth
	serverInner := 0   // depth at which the current server's own directives sit
	var words []string // tokens of the statement being accumulated, until { } or ;

	for _, tok := range tokens {
		switch tok {
		case "{":
			// A block opens. Its directive name is the first accumulated word.
			// `server {` (only when we are not already inside a server) starts a
			// new server block; every other block just deepens the nesting.
			newDepth := depth + 1
			if cur == nil && len(words) > 0 && words[0] == "server" {
				cur = &vhSite{}
				serverInner = newDepth
			}
			depth = newDepth
			words = words[:0]
		case "}":
			if depth > 0 {
				depth--
			}
			// The server block closes when depth falls back to the level it
			// opened at (serverInner-1). Emit exactly one vhSite then.
			if cur != nil && depth == serverInner-1 {
				sites = append(sites, *cur)
				cur = nil
			}
			words = words[:0]
		case ";":
			// A simple directive terminates. Only meaningful inside a server block.
			if cur != nil && len(words) > 0 {
				vhpApplyNginxDirective(cur, words, depth, serverInner)
			}
			words = words[:0]
		default:
			words = append(words, tok)
		}
	}
	return sites
}

// vhpApplyNginxDirective folds one terminated nginx directive into the current
// vhSite. depth is the brace depth the directive lives at; serverInner is the
// depth of the enclosing server block's own directives (used to keep a location
// {} root from being mistaken for the server-level root).
func vhpApplyNginxDirective(s *vhSite, words []string, depth, serverInner int) {
	switch words[0] {
	case "server_name":
		// Append every name verbatim (including the "_" catch-all), in order.
		for _, nm := range words[1:] {
			if nm != "" {
				s.ServerNames = append(s.ServerNames, nm)
			}
		}
	case "listen":
		// Parse the port out of the FIRST argument only; flags like `ssl` are
		// separate tokens and are ignored. De-duplicate within this vhSite.
		if len(words) >= 2 {
			if p, ok := vhpParsePort(words[1]); ok {
				s.Listen = vhpAppendPort(s.Listen, p)
			}
		}
	case "root":
		// Capture only a server-level root (immediate inner depth). The first
		// server-level root wins; roots inside a location {} are ignored.
		if depth == serverInner && s.Root == "" && len(words) >= 2 {
			s.Root = vhpUnquote(words[1])
		}
	case "fastcgi_pass":
		// The first fastcgi_pass anywhere in the server block wins (it may be
		// nested inside a location, which is the common case).
		if s.PHPSocket == "" && len(words) >= 2 {
			s.PHPSocket = vhpUnquote(words[1])
		}
	}
}

// parseApacheVhost parses an apache vhost file into one vhSite per
// <VirtualHost ...> block. Apache is line-oriented, so this is a simple line
// scanner over the file's LOGICAL lines: the opening tag yields the listen
// port(s), and the case-insensitive directives inside contribute the server
// names, document root and (best-effort) PHP socket. </VirtualHost> flushes the
// block.
//
// Two Apache facts drive the pre-processing, and getting either wrong lets an
// attacker hide a live vhost (or its real DocumentRoot) from every isolation
// audit while Apache still serves it:
//   - Line continuation: a physical line ending in an unescaped '\' continues
//     onto the next, and Apache folds these BEFORE it looks for comments. So a
//     directive split across physical lines (Document\<nl>Root, or
//     DocumentRoot \<nl>/path) is one logical directive, not two ignored
//     fragments. vhpApacheLogicalLines folds first.
//   - Comments: '#' starts a comment ONLY when it is the first non-blank
//     character of a (folded) logical line. Apache has no inline
//     "directive # comment" form, so a '#' anywhere else — including inside an
//     unquoted DocumentRoot path or after the directive value — is literal
//     data, not a comment boundary.
func parseApacheVhost(content string) []vhSite {
	var sites []vhSite
	var cur *vhSite // the VirtualHost currently being accumulated; nil when outside

	for _, logical := range vhpApacheLogicalLines(content) {
		line := strings.TrimSpace(logical)
		if line == "" || strings.HasPrefix(line, "#") {
			continue // blank line, or a comment (a '#' leads the logical line)
		}
		lower := strings.ToLower(line)

		switch {
		case strings.HasPrefix(lower, "<virtualhost"):
			// Open a new block and pull the port(s) out of the tag.
			cur = &vhSite{}
			for _, p := range vhpApachePorts(line) {
				cur.Listen = vhpAppendPort(cur.Listen, p)
			}
			continue
		case strings.HasPrefix(lower, "</virtualhost"):
			if cur != nil {
				sites = append(sites, *cur)
				cur = nil
			}
			continue
		}

		if cur == nil {
			continue
		}

		fields := vhpFields(line)
		if len(fields) == 0 {
			continue
		}
		switch strings.ToLower(fields[0]) {
		case "servername", "serveralias":
			for _, nm := range fields[1:] {
				if nm != "" {
					cur.ServerNames = append(cur.ServerNames, nm)
				}
			}
		case "documentroot":
			// First DocumentRoot wins; quotes already stripped by vhpFields but
			// unquote again defensively.
			if cur.Root == "" && len(fields) >= 2 {
				cur.Root = vhpUnquote(fields[1])
			}
		case "sethandler", "proxypassmatch", "proxypass":
			// Best-effort PHP socket from a proxy handler line. First one wins.
			if cur.PHPSocket == "" && len(fields) >= 2 {
				if sock := vhpApacheSocket(strings.Join(fields[1:], " ")); sock != "" {
					cur.PHPSocket = sock
				}
			}
		}
	}
	return sites
}

// --- shared string helpers (all vhp-prefixed) --------------------------------

// vhpApacheLogicalLines splits Apache config text into logical lines, folding
// backslash line-continuations exactly as Apache's config reader does — and,
// like Apache, BEFORE any comment processing. A physical line whose last
// character (after stripping a trailing CR) is an unescaped '\' (an odd-length
// run of trailing backslashes, so an escaped "\\" is a literal backslash, not a
// continuation) is joined to the next physical line with the '\' removed and no
// separator inserted. Continuation applies to comment lines too: a '#'-led
// logical line whose physical lines end in '\' stays one comment, matching
// Apache, so a "# note \"-style line cannot smuggle the following directive into
// a comment (or, conversely, expose a directive Apache treats as commented).
//
// The CR strip is load-bearing on CRLF files: without it a physical line ending
// "\<CR>" would present CR as its last byte and the continuation would be
// missed. A dangling continuation on the final physical line is emitted as-is
// (there is nothing to fold into), which is also how Apache degrades.
func vhpApacheLogicalLines(content string) []string {
	physical := strings.Split(content, "\n")
	out := make([]string, 0, len(physical))
	for i := 0; i < len(physical); i++ {
		line := strings.TrimRight(physical[i], "\r")
		for vhpApacheHasContinuation(line) && i+1 < len(physical) {
			line = line[:len(line)-1] + strings.TrimRight(physical[i+1], "\r")
			i++
		}
		out = append(out, line)
	}
	return out
}

// vhpApacheHasContinuation reports whether line ends with an unescaped trailing
// backslash, i.e. an ODD-length run of '\' at the end. An even run is a set of
// escaped backslashes and does not continue the line.
func vhpApacheHasContinuation(line string) bool {
	n := 0
	for j := len(line) - 1; j >= 0 && line[j] == '\\'; j-- {
		n++
	}
	return n%2 == 1
}

// vhpTokenize splits nginx config text into a flat token stream where `{`, `}`
// and `;` are standalone tokens and every other run of non-whitespace is one
// word. Single- and double-quoted spans are kept as a single word with the
// surrounding quotes removed, so a quoted path with spaces survives intact.
func vhpTokenize(s string) []string {
	var toks []string
	var b strings.Builder
	var quote byte // 0 when not inside a quoted span

	flush := func() {
		if b.Len() > 0 {
			toks = append(toks, b.String())
			b.Reset()
		}
	}

	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			} else {
				b.WriteByte(c)
			}
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
		case '#':
			// A '#' outside any quoted span begins a comment that runs to end of
			// line. Handling comments HERE, after the quote check above, is what
			// makes them quote-aware: a '#' inside a quoted value is data, so the
			// value's closing quote and terminating ';' are preserved. Comments
			// were previously stripped line-by-line BEFORE tokenizing, so a quoted
			// '#' deleted the rest of its line (closing quote included); the now
			// unterminated quote then swallowed the block's '}', silently dropping
			// the whole server from every isolation audit.
			flush()
			if nl := strings.IndexByte(s[i:], '\n'); nl >= 0 {
				i += nl // the loop's i++ then steps past the '\n'
			} else {
				i = len(s) // no trailing newline: consume to end of input
			}
		case '{', '}', ';':
			flush()
			toks = append(toks, string(c))
		case ' ', '\t', '\r', '\n', '\f', '\v':
			flush()
		default:
			b.WriteByte(c)
		}
	}
	flush()
	return toks
}

// vhpFields splits an apache directive line into whitespace-separated fields,
// keeping quoted spans together and stripping their surrounding quotes.
func vhpFields(s string) []string {
	var toks []string
	var b strings.Builder
	var quote byte

	flush := func() {
		if b.Len() > 0 {
			toks = append(toks, b.String())
			b.Reset()
		}
	}

	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			} else {
				b.WriteByte(c)
			}
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
		case ' ', '\t', '\r', '\n', '\f', '\v':
			flush()
		default:
			b.WriteByte(c)
		}
	}
	flush()
	return toks
}

// vhpUnquote removes a single matching pair of surrounding quotes from s. It is
// a no-op when s is not quoted (or too short), so it is safe to call defensively.
func vhpUnquote(s string) string {
	if len(s) >= 2 {
		c := s[0]
		if (c == '"' || c == '\'') && s[len(s)-1] == c {
			return s[1 : len(s)-1]
		}
	}
	return s
}

// vhpParsePort extracts an integer port from an nginx listen argument. It keeps
// only the substring after the LAST ':' (so `127.0.0.1:8080` and `[::]:80` both
// reduce to their port), then parses it. ok is false on any parse failure.
func vhpParsePort(tok string) (int, bool) {
	if idx := strings.LastIndexByte(tok, ':'); idx >= 0 {
		tok = tok[idx+1:]
	}
	if tok == "" {
		return 0, false
	}
	p, err := strconv.Atoi(tok)
	if err != nil {
		return 0, false
	}
	return p, true
}

// vhpAppendPort appends p to list only if it is not already present, preserving
// first-seen order (the de-dup rule for vhSite.Listen).
func vhpAppendPort(list []int, p int) []int {
	for _, existing := range list {
		if existing == p {
			return list
		}
	}
	return append(list, p)
}

// vhpApachePorts extracts the listen port(s) from a <VirtualHost ...> opening
// tag. It reads the addresses between the directive word and the first '>', and
// for each address takes the substring after its last ':' as the port.
func vhpApachePorts(tag string) []int {
	// Limit to the tag body, before the closing '>'.
	inner := tag
	if end := strings.IndexByte(inner, '>'); end >= 0 {
		inner = inner[:end]
	}
	// Drop the leading '<VirtualHost' directive word, leaving only the addresses.
	inner = strings.TrimPrefix(inner, "<")
	if sp := strings.IndexAny(inner, " \t"); sp >= 0 {
		inner = inner[sp:]
	} else {
		inner = ""
	}

	var ports []int
	for _, addr := range strings.Fields(inner) {
		if p, ok := vhpPortFromAddr(addr); ok {
			ports = vhpAppendPort(ports, p)
		}
	}
	return ports
}

// vhpPortFromAddr parses the port out of a single VirtualHost address token
// (e.g. `*:80`, `1.2.3.4:443`, `[2001:db8::1]:80`) by taking the text after its
// last ':'. ok is false when there is no port or it does not parse.
func vhpPortFromAddr(addr string) (int, bool) {
	idx := strings.LastIndexByte(addr, ':')
	if idx < 0 {
		return 0, false
	}
	portStr := strings.TrimSuffix(addr[idx+1:], ">")
	if portStr == "" {
		return 0, false
	}
	p, err := strconv.Atoi(portStr)
	if err != nil {
		return 0, false
	}
	return p, true
}

// vhpApacheSocket best-effort extracts a PHP-FPM socket/endpoint from an apache
// proxy handler value such as "proxy:unix:/run/php.sock|fcgi://localhost". It
// prefers an explicit unix: socket path, then falls back to an fcgi:// endpoint;
// it returns "" when neither is present. Intentionally simple.
func vhpApacheSocket(v string) string {
	lower := strings.ToLower(v)
	if idx := strings.Index(lower, "unix:"); idx >= 0 {
		return vhpCutAtAny(v[idx+len("unix:"):], "|\"' \t")
	}
	if idx := strings.Index(lower, "fcgi://"); idx >= 0 {
		return vhpCutAtAny(v[idx:], "|\"' \t")
	}
	return ""
}

// vhpCutAtAny returns the prefix of s up to (but not including) the first byte
// that appears in cutset; the whole string when none does.
func vhpCutAtAny(s, cutset string) string {
	if idx := strings.IndexAny(s, cutset); idx >= 0 {
		return s[:idx]
	}
	return s
}
