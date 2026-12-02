package webshell

import (
	"bytes"
	"strings"
)

// This file implements a bounded, tolerant PHP expression AST and a local
// taint pass. It intentionally parses only the syntax needed for security data
// flow (variables, literals, indexing, concatenation, calls and assignments),
// rather than attempting to execute PHP or accept every grammar production.
// Unknown syntax is skipped and scanning continues at the next token.

const (
	astMaxTokens = 65536
	astMaxDepth  = 64
	astMaxVars   = 512
)

type phpTokenKind uint8

const (
	phpTokUnknown phpTokenKind = iota
	phpTokIdent
	phpTokVariable
	phpTokString
	phpTokNumber
	phpTokSymbol
	phpTokBacktick
)

type phpToken struct {
	kind        phpTokenKind
	text        string
	pos         int
	interpolate bool
	source      string
}

// lexPHP tokenises PHP regions only. A raw layer-0 file follows normal PHP
// semantics: it starts in HTML mode and enters PHP at the first "<?". A decoded
// layer (layer > 0) is a headerless PHP fragment with no surrounding HTML, so it
// is lexed as PHP from the first byte. Deciding the initial mode from the layer
// — not from a whole-buffer bytes.Contains("<?") scan — stops a stray "<?" inside
// a string literal in a decoded payload from flipping the lexer into HTML mode
// and skipping the real source->sink code before it (a full-evasion false
// negative). Comments and non-PHP HTML are never presented to the AST parser.
func lexPHP(content []byte, layer int) []phpToken {
	if len(content) == 0 {
		return nil
	}
	inPHP := layer > 0 || !bytes.Contains(content, []byte("<?"))
	tokens := make([]phpToken, 0, min(len(content)/4, astMaxTokens))
	appendToken := func(t phpToken) bool {
		if len(tokens) >= astMaxTokens {
			return false
		}
		tokens = append(tokens, t)
		return true
	}

	for i := 0; i < len(content); {
		if !inPHP {
			n := bytes.Index(content[i:], []byte("<?"))
			if n < 0 {
				break
			}
			i += n + 2
			inPHP = true
			if i < len(content) && content[i] == '=' {
				i++
			} else if i+3 <= len(content) && strings.EqualFold(string(content[i:i+3]), "php") {
				i += 3
			}
			continue
		}
		if i+1 < len(content) && content[i] == '?' && content[i+1] == '>' {
			inPHP = false
			i += 2
			continue
		}
		if astSpace(content[i]) {
			i++
			continue
		}
		if i+1 < len(content) && content[i] == '/' && content[i+1] == '/' {
			i = astSkipLine(content, i+2)
			continue
		}
		if content[i] == '#' && (i+1 >= len(content) || content[i+1] != '[') {
			i = astSkipLine(content, i+1)
			continue
		}
		if i+1 < len(content) && content[i] == '/' && content[i+1] == '*' {
			if end := bytes.Index(content[i+2:], []byte("*/")); end >= 0 {
				i += end + 4
			} else {
				break
			}
			continue
		}
		if i+2 < len(content) && content[i] == '<' && content[i+1] == '<' && content[i+2] == '<' {
			if tok, next, ok := astLexHeredoc(content, i); ok {
				if !appendToken(tok) {
					break
				}
				i = next
				continue
			}
		}
		switch content[i] {
		case '\'', '"':
			tok, next := astLexQuoted(content, i, content[i])
			if !appendToken(tok) {
				return tokens
			}
			i = next
			continue
		case '`':
			tok, next := astLexBacktick(content, i)
			if !appendToken(tok) {
				return tokens
			}
			i = next
			continue
		case '$':
			if i+1 < len(content) && astIdentStart(content[i+1]) {
				j := i + 2
				for j < len(content) && astIdentPart(content[j]) {
					j++
				}
				if !appendToken(phpToken{kind: phpTokVariable, text: string(content[i+1 : j]), pos: i}) {
					return tokens
				}
				i = j
				continue
			}
		}
		if astIdentStart(content[i]) {
			j := i + 1
			for j < len(content) && astIdentPart(content[j]) {
				j++
			}
			if !appendToken(phpToken{kind: phpTokIdent, text: string(content[i:j]), pos: i}) {
				break
			}
			i = j
			continue
		}
		if content[i] >= '0' && content[i] <= '9' {
			j := i + 1
			for j < len(content) && ((content[j] >= '0' && content[j] <= '9') || content[j] == '.') {
				j++
			}
			if !appendToken(phpToken{kind: phpTokNumber, text: string(content[i:j]), pos: i}) {
				break
			}
			i = j
			continue
		}

		j := i + 1
		if i+1 < len(content) && astTwoByteSymbol(content[i:i+2]) {
			j++
		}
		if !appendToken(phpToken{kind: phpTokSymbol, text: string(content[i:j]), pos: i}) {
			break
		}
		i = j
	}
	return tokens
}

func astSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' }

func astSkipLine(content []byte, i int) int {
	for i < len(content) && content[i] != '\n' {
		i++
	}
	return i
}

func astIdentStart(c byte) bool {
	return c == '_' || c >= 0x80 || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func astIdentPart(c byte) bool { return astIdentStart(c) || (c >= '0' && c <= '9') }

func astTwoByteSymbol(b []byte) bool {
	if len(b) < 2 {
		return false
	}
	switch string(b[:2]) {
	case ".=", "??", "=>", "->", "::", "==", "!=", "<=", ">=", "&&", "||", "++", "--", "+=", "-=", "*=", "/=":
		return true
	default:
		return false
	}
}

func astLexQuoted(content []byte, start int, quote byte) (phpToken, int) {
	j := start + 1
	buf := make([]byte, 0, 32)
	for j < len(content) {
		if content[j] == '\\' && j+1 < len(content) {
			buf = append(buf, content[j+1])
			j += 2
			continue
		}
		if content[j] == quote {
			j++
			break
		}
		buf = append(buf, content[j])
		j++
	}
	interpolate := quote == '"'
	t := phpToken{kind: phpTokString, text: string(buf), pos: start, interpolate: interpolate}
	if interpolate {
		t.source = astSourceInText(t.text)
	}
	return t, j
}

func astLexBacktick(content []byte, start int) (phpToken, int) {
	j := start + 1
	buf := make([]byte, 0, 32)
	for j < len(content) {
		if content[j] == '\\' && j+1 < len(content) {
			buf = append(buf, content[j], content[j+1])
			j += 2
			continue
		}
		if content[j] == '`' {
			j++
			break
		}
		buf = append(buf, content[j])
		j++
	}
	text := string(buf)
	return phpToken{kind: phpTokBacktick, text: text, pos: start, interpolate: true, source: astSourceInText(text)}, j
}

// astLexHeredoc treats heredoc/nowdoc as one string token. Flexible indentation
// is accepted by trimming spaces around the terminator line; a quoted label
// with single quotes is a nowdoc and therefore does not interpolate variables.
func astLexHeredoc(content []byte, start int) (phpToken, int, bool) {
	i := start + 3
	for i < len(content) && (content[i] == ' ' || content[i] == '\t') {
		i++
	}
	quote := byte(0)
	if i < len(content) && (content[i] == '\'' || content[i] == '"') {
		quote = content[i]
		i++
	}
	labelStart := i
	for i < len(content) && astIdentPart(content[i]) {
		i++
	}
	if i == labelStart {
		return phpToken{}, start, false
	}
	label := string(content[labelStart:i])
	if quote != 0 {
		if i >= len(content) || content[i] != quote {
			return phpToken{}, start, false
		}
		i++
	}
	i = astSkipLine(content, i)
	if i < len(content) {
		i++
	}
	bodyStart := i
	for i <= len(content) {
		lineStart := i
		lineEnd := i
		for lineEnd < len(content) && content[lineEnd] != '\n' {
			lineEnd++
		}
		trimmed := strings.TrimSpace(string(content[lineStart:lineEnd]))
		if trimmed == label || trimmed == label+";" {
			body := string(content[bodyStart:lineStart])
			interpolate := quote != '\''
			t := phpToken{kind: phpTokString, text: body, pos: start, interpolate: interpolate}
			if interpolate {
				t.source = astSourceInText(body)
			}
			if trimmed == label+";" {
				// Resume at the terminator semicolon so the outer lexer preserves
				// the statement boundary without tokenising the label itself.
				if semi := bytes.LastIndexByte(content[lineStart:lineEnd], ';'); semi >= 0 {
					return t, lineStart + semi, true
				}
			}
			if lineEnd < len(content) {
				lineEnd++
			}
			return t, lineEnd, true
		}
		if lineEnd >= len(content) {
			break
		}
		i = lineEnd + 1
	}
	return phpToken{}, start, false
}

type phpExprKind uint8

const (
	phpExprUnknown phpExprKind = iota
	phpExprName
	phpExprVariable
	phpExprString
	phpExprNumber
	phpExprCall
	phpExprIndex
	phpExprArray
	phpExprMember
	phpExprBinary
	phpExprUnary
	phpExprBacktick
)

type phpExpr struct {
	kind        phpExprKind
	text        string
	pos         int
	interpolate bool
	source      string
	left        *phpExpr
	right       *phpExpr
	args        []*phpExpr
}

type phpExprParser struct {
	tokens []phpToken
	pos    int
	depth  int
}

func (p *phpExprParser) parse(minPrec int) *phpExpr {
	if p.pos >= len(p.tokens) || p.depth >= astMaxDepth {
		return nil
	}
	p.depth++
	defer func() { p.depth-- }()

	t := p.tokens[p.pos]
	p.pos++
	var left *phpExpr
	switch t.kind {
	case phpTokIdent:
		left = &phpExpr{kind: phpExprName, text: t.text, pos: t.pos}
	case phpTokVariable:
		left = &phpExpr{kind: phpExprVariable, text: t.text, pos: t.pos}
	case phpTokString:
		left = &phpExpr{kind: phpExprString, text: t.text, pos: t.pos, interpolate: t.interpolate, source: t.source}
	case phpTokNumber:
		left = &phpExpr{kind: phpExprNumber, text: t.text, pos: t.pos}
	case phpTokBacktick:
		left = &phpExpr{kind: phpExprBacktick, text: t.text, pos: t.pos, interpolate: true, source: t.source}
	case phpTokSymbol:
		switch t.text {
		case "(":
			left = p.parse(0)
			p.consume(")")
		case "[":
			left = &phpExpr{kind: phpExprArray, pos: t.pos, args: p.parseList("]")}
		case "@", "!", "+", "-":
			left = &phpExpr{kind: phpExprUnary, text: t.text, pos: t.pos, left: p.parse(4)}
		default:
			left = &phpExpr{kind: phpExprUnknown, text: t.text, pos: t.pos}
		}
	default:
		left = &phpExpr{kind: phpExprUnknown, pos: t.pos}
	}

	for p.pos < len(p.tokens) {
		next := p.tokens[p.pos]
		if next.kind == phpTokSymbol && next.text == "[" {
			p.pos++
			idx := p.parse(0)
			p.consume("]")
			left = &phpExpr{kind: phpExprIndex, pos: next.pos, left: left, right: idx}
			continue
		}
		if next.kind == phpTokSymbol && next.text == "(" {
			p.pos++
			left = &phpExpr{kind: phpExprCall, pos: next.pos, left: left, args: p.parseList(")")}
			continue
		}
		if next.kind == phpTokSymbol && (next.text == "->" || next.text == "::") {
			p.pos++
			if p.pos >= len(p.tokens) {
				break
			}
			member := p.tokens[p.pos]
			if member.kind != phpTokIdent && member.kind != phpTokVariable {
				break
			}
			p.pos++
			rightKind := phpExprName
			if member.kind == phpTokVariable {
				rightKind = phpExprVariable
			}
			left = &phpExpr{kind: phpExprMember, text: next.text, pos: next.pos, left: left, right: &phpExpr{kind: rightKind, text: member.text, pos: member.pos}}
			continue
		}
		prec := astBinaryPrecedence(next)
		if prec < minPrec || prec == 0 {
			break
		}
		p.pos++
		right := p.parse(prec + 1)
		left = &phpExpr{kind: phpExprBinary, text: next.text, pos: next.pos, left: left, right: right}
	}
	return left
}

func (p *phpExprParser) parseList(end string) []*phpExpr {
	args := make([]*phpExpr, 0, 4)
	for p.pos < len(p.tokens) && !p.at(end) {
		before := p.pos
		if arg := p.parse(0); arg != nil {
			args = append(args, arg)
		}
		if p.at(",") {
			p.pos++
			continue
		}
		if p.pos <= before {
			p.pos++
		}
		if !p.at(end) && !p.at(",") {
			// Recover from unsupported list syntax without consuming unbounded
			// input in one malformed call or array literal.
			p.pos++
		}
	}
	p.consume(end)
	return args
}

func (p *phpExprParser) at(symbol string) bool {
	return p.pos < len(p.tokens) && p.tokens[p.pos].kind == phpTokSymbol && p.tokens[p.pos].text == symbol
}

func (p *phpExprParser) consume(symbol string) {
	if p.at(symbol) {
		p.pos++
	}
}

func astBinaryPrecedence(t phpToken) int {
	if t.kind != phpTokSymbol {
		return 0
	}
	switch t.text {
	case "??":
		return 1
	case ".", "+", "-":
		return 2
	case "*", "/", "%":
		return 3
	default:
		return 0
	}
}

type astValue struct {
	tainted  bool
	source   string
	hops     int
	callable string
	literal  string
}

type astAnalyzer struct {
	layer   int
	matches []Match
	seen    map[string]struct{}
}

func scanPHPDataflow(content []byte, layer int) []Match {
	tokens := lexPHP(content, layer)
	if len(tokens) == 0 {
		return nil
	}
	a := &astAnalyzer{layer: layer, seen: make(map[string]struct{}, 4)}
	a.analyzeScope(tokens, 0, len(tokens), make(map[string]astValue))
	return a.matches
}

// analyzeScope keeps assignments within one PHP function scope. Function
// bodies receive a fresh environment, preventing a request read in one
// function from being incorrectly paired with a constant sink in another.
func (a *astAnalyzer) analyzeScope(tokens []phpToken, start, end int, env map[string]astValue) {
	stmtStart := start
	for i := start; i < end; i++ {
		if tokens[i].kind == phpTokIdent && strings.EqualFold(tokens[i].text, "function") {
			a.processStatement(tokens[stmtStart:i], env)
			open := astFindSymbol(tokens, i+1, end, "{")
			if open < 0 {
				stmtStart = i + 1
				continue
			}
			close := astMatchingBrace(tokens, open, end)
			if close < 0 {
				return
			}
			a.analyzeScope(tokens, open+1, close, make(map[string]astValue))
			i = close
			stmtStart = close + 1
			continue
		}
		if tokens[i].kind == phpTokSymbol && tokens[i].text == ";" {
			a.processStatement(tokens[stmtStart:i], env)
			stmtStart = i + 1
		}
	}
	a.processStatement(tokens[stmtStart:end], env)
}

func astFindSymbol(tokens []phpToken, start, end int, symbol string) int {
	for i := start; i < end; i++ {
		if tokens[i].kind == phpTokSymbol && tokens[i].text == symbol {
			return i
		}
	}
	return -1
}

func astMatchingBrace(tokens []phpToken, open, end int) int {
	depth := 0
	for i := open; i < end; i++ {
		if tokens[i].kind != phpTokSymbol {
			continue
		}
		switch tokens[i].text {
		case "{":
			depth++
		case "}":
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func (a *astAnalyzer) processStatement(tokens []phpToken, env map[string]astValue) {
	if len(tokens) == 0 {
		return
	}
	// include/require are language constructs and commonly omit parentheses.
	for i, t := range tokens {
		if t.kind != phpTokIdent || !astIncludeSink(t.text) {
			continue
		}
		p := phpExprParser{tokens: tokens[i+1:]}
		expr := p.parse(0)
		if v := astEval(expr, env); v.tainted {
			a.add("ast_tainted_include", "PHP AST: request data flows into include/require", 90, v, strings.ToLower(t.text))
		}
	}

	assignments := astAssignments(tokens)
	if len(assignments) > 0 {
		last := assignments[len(assignments)-1]
		p := phpExprParser{tokens: tokens[last.op+1:]}
		expr := p.parse(0)
		a.inspect(expr, env)
		v := astEval(expr, env)
		for i := len(assignments) - 1; i >= 0; i-- {
			as := assignments[i]
			if tokens[as.op].text == ".=" {
				v = astConcatValues(env[as.name], v)
			}
			if v.tainted {
				v.hops = astIncHop(v.hops)
			}
			if len(env) < astMaxVars {
				env[as.name] = v
			} else if _, ok := env[as.name]; ok {
				env[as.name] = v
			}
		}
		return
	}

	p := phpExprParser{tokens: tokens}
	for p.pos < len(tokens) {
		before := p.pos
		expr := p.parse(0)
		a.inspect(expr, env)
		if p.pos <= before {
			p.pos++
		}
	}
}

type astAssignment struct {
	name string
	op   int
}

// astAssignments returns a simple assignment chain. Indexed/property targets
// conservatively taint their root variable. Multiple independent assignments
// separated by a comma are not treated as a chain.
func astAssignments(tokens []phpToken) []astAssignment {
	var out []astAssignment
	for i, t := range tokens {
		if t.kind != phpTokSymbol || (t.text != "=" && t.text != ".=") {
			continue
		}
		name := ""
		for j := i - 1; j >= 0; j-- {
			if tokens[j].kind == phpTokSymbol {
				switch tokens[j].text {
				case ",", ";", "{", "}":
					j = -1
					continue
				}
			}
			if tokens[j].kind == phpTokVariable {
				name = tokens[j].text
				break
			}
		}
		if name == "" {
			continue
		}
		if len(out) > 0 {
			between := tokens[out[len(out)-1].op+1 : i]
			if !astChainTarget(between, name) {
				break
			}
		}
		out = append(out, astAssignment{name: name, op: i})
	}
	return out
}

func astChainTarget(tokens []phpToken, name string) bool {
	vars := 0
	for _, t := range tokens {
		switch t.kind {
		case phpTokVariable:
			if t.text != name {
				return false
			}
			vars++
		case phpTokSymbol:
			if t.text != "(" && t.text != ")" {
				return false
			}
		default:
			return false
		}
	}
	return vars == 1
}

func (a *astAnalyzer) inspect(expr *phpExpr, env map[string]astValue) {
	if expr == nil {
		return
	}
	switch expr.kind {
	case phpExprCall:
		a.inspectCall(expr, env)
		for _, arg := range expr.args {
			a.inspect(arg, env)
		}
	case phpExprBacktick:
		if v := astEval(expr, env); v.tainted {
			a.add("ast_tainted_command", "PHP AST: request data flows into command execution", 95, v, "backtick")
		}
	case phpExprIndex, phpExprMember, phpExprBinary:
		a.inspect(expr.left, env)
		a.inspect(expr.right, env)
	case phpExprArray:
		for _, item := range expr.args {
			a.inspect(item, env)
		}
	case phpExprUnary:
		a.inspect(expr.left, env)
	}
}

func (a *astAnalyzer) inspectCall(call *phpExpr, env map[string]astValue) {
	name, callee := astResolveCallee(call.left, env)
	if callee.tainted {
		a.add("ast_user_callable", "PHP AST: request data controls a dynamic callable", 94, callee, "dynamic_call")
		return
	}
	if name == "call_user_func" || name == "call_user_func_array" {
		if len(call.args) == 0 {
			return
		}
		callback := astEval(call.args[0], env)
		if callback.tainted {
			a.add("ast_user_callable", "PHP AST: request data controls a dynamic callback", 94, callback, name)
			return
		}
		if callback.callable != "" {
			name = callback.callable
			call = &phpExpr{kind: phpExprCall, left: &phpExpr{kind: phpExprName, text: name}, args: call.args[1:]}
		} else {
			return
		}
	}
	if name == "" {
		return
	}
	v := astFirstTainted(call.args, env)
	switch {
	case astEvalSink(name) && v.tainted:
		a.add("ast_tainted_eval", "PHP AST: request data flows into code evaluation", 96, v, name)
	case astCommandSink(name) && v.tainted:
		a.add("ast_tainted_command", "PHP AST: request data flows into command execution", 95, v, name)
	case astIncludeSink(name) && v.tainted:
		a.add("ast_tainted_include", "PHP AST: request data flows into include/require", 90, v, name)
	}
}

func astResolveCallee(expr *phpExpr, env map[string]astValue) (string, astValue) {
	if expr == nil {
		return "", astValue{}
	}
	switch expr.kind {
	case phpExprName:
		return strings.ToLower(expr.text), astValue{}
	case phpExprVariable:
		v := astEval(expr, env)
		return v.callable, v
	case phpExprMember:
		// A method named exec/system is not necessarily the PHP built-in. Its
		// value may still carry taint when passed to a real sink, but the method
		// itself is deliberately not classified here.
		return "", astValue{}
	default:
		v := astEval(expr, env)
		return v.callable, v
	}
}

func astEval(expr *phpExpr, env map[string]astValue) astValue {
	if expr == nil {
		return astValue{}
	}
	switch expr.kind {
	case phpExprVariable:
		if source, ok := astSuperSource(expr.text); ok {
			return astValue{tainted: true, source: source}
		}
		return env[expr.text]
	case phpExprString:
		if expr.source != "" {
			return astValue{tainted: true, source: expr.source}
		}
		if expr.interpolate {
			if v := astInterpolatedValue(expr.text, env); v.tainted {
				return v
			}
		}
		return astValue{callable: astCallableLiteral(expr.text), literal: expr.text}
	case phpExprIndex:
		return astMerge(astEval(expr.left, env), astEval(expr.right, env))
	case phpExprBinary:
		left := astEval(expr.left, env)
		right := astEval(expr.right, env)
		if expr.text == "." {
			return astConcatValues(left, right)
		}
		return astMerge(left, right)
	case phpExprArray:
		return astFirstTainted(expr.args, env)
	case phpExprMember:
		return astMerge(astEval(expr.left, env), astEval(expr.right, env))
	case phpExprUnary:
		return astEval(expr.left, env)
	case phpExprCall:
		name, _ := astResolveCallee(expr.left, env)
		if name == "file_get_contents" && len(expr.args) > 0 && astStringEquals(expr.args[0], "php://input") {
			return astValue{tainted: true, source: "raw_body", hops: 1}
		}
		if name == "filter_input" && len(expr.args) > 0 {
			if source := astFilterInputSource(expr.args[0]); source != "" {
				return astValue{tainted: true, source: source, hops: 1}
			}
		}
		v := astFirstTainted(expr.args, env)
		if v.tainted {
			v.hops = astIncHop(v.hops)
		}
		return v
	case phpExprBacktick:
		if expr.source != "" {
			return astValue{tainted: true, source: expr.source}
		}
		return astInterpolatedValue(expr.text, env)
	default:
		return astValue{}
	}
}

func astFirstTainted(args []*phpExpr, env map[string]astValue) astValue {
	for _, arg := range args {
		if v := astEval(arg, env); v.tainted {
			return v
		}
	}
	return astValue{}
}

func astMerge(a, b astValue) astValue {
	if a.tainted {
		return a
	}
	if b.tainted {
		return b
	}
	if a.callable != "" {
		return a
	}
	return b
}

func astConcatValues(a, b astValue) astValue {
	if a.tainted || b.tainted {
		return astMerge(a, b)
	}
	if len(a.literal)+len(b.literal) > 128 {
		return astValue{}
	}
	literal := a.literal + b.literal
	return astValue{literal: literal, callable: astCallableLiteral(literal)}
}

func astIncHop(n int) int {
	if n >= 99 {
		return 99
	}
	return n + 1
}

func astSuperSource(name string) (string, bool) {
	switch name {
	case "_GET", "HTTP_GET_VARS":
		return "request_get", true
	case "_POST", "HTTP_POST_VARS":
		return "request_post", true
	case "_REQUEST":
		return "request_combined", true
	case "_COOKIE", "HTTP_COOKIE_VARS":
		return "request_cookie", true
	case "_FILES":
		return "request_file", true
	case "_SERVER", "HTTP_SERVER_VARS":
		return "request_server", true
	case "_ENV":
		return "request_env", true
	default:
		return "", false
	}
}

func astSourceInText(text string) string {
	for _, candidate := range []struct {
		needle string
		source string
	}{
		{"$_GET", "request_get"},
		{"$_POST", "request_post"},
		{"$_REQUEST", "request_combined"},
		{"$_COOKIE", "request_cookie"},
		{"$_FILES", "request_file"},
		{"$_SERVER", "request_server"},
		{"$_ENV", "request_env"},
	} {
		if strings.Contains(text, candidate.needle) {
			return candidate.source
		}
	}
	return ""
}

func astInterpolatedValue(text string, env map[string]astValue) astValue {
	if source := astSourceInText(text); source != "" {
		return astValue{tainted: true, source: source}
	}
	for i := 0; i < len(text); i++ {
		if text[i] != '$' {
			continue
		}
		j := i + 1
		if j < len(text) && text[j] == '{' {
			j++
		}
		start := j
		for j < len(text) && astIdentPart(text[j]) {
			j++
		}
		if j > start {
			if v := env[text[start:j]]; v.tainted {
				return v
			}
		}
	}
	return astValue{}
}

func astCallableLiteral(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || !astIdentStart(s[0]) {
		return ""
	}
	for i := 1; i < len(s); i++ {
		if !astIdentPart(s[i]) {
			return ""
		}
	}
	return strings.ToLower(s)
}

func astStringEquals(expr *phpExpr, want string) bool {
	return expr != nil && expr.kind == phpExprString && strings.EqualFold(strings.TrimSpace(expr.text), want)
}

func astFilterInputSource(expr *phpExpr) string {
	if expr == nil || expr.kind != phpExprName {
		return ""
	}
	switch strings.ToUpper(expr.text) {
	case "INPUT_GET":
		return "request_get"
	case "INPUT_POST":
		return "request_post"
	case "INPUT_COOKIE":
		return "request_cookie"
	case "INPUT_SERVER":
		return "request_server"
	case "INPUT_ENV":
		return "request_env"
	default:
		return ""
	}
}

func astEvalSink(name string) bool {
	switch strings.ToLower(name) {
	case "eval", "assert", "create_function":
		return true
	default:
		return false
	}
}

func astCommandSink(name string) bool {
	switch strings.ToLower(name) {
	case "system", "exec", "shell_exec", "passthru", "popen", "proc_open", "pcntl_exec":
		return true
	default:
		return false
	}
}

func astIncludeSink(name string) bool {
	switch strings.ToLower(name) {
	case "include", "include_once", "require", "require_once":
		return true
	default:
		return false
	}
}

func (a *astAnalyzer) add(id, desc string, weight int, v astValue, sink string) {
	if _, ok := a.seen[id]; ok {
		return
	}
	a.seen[id] = struct{}{}
	if v.source == "" {
		v.source = "request_input"
	}
	// Evidence is deliberately synthesized from fixed classifier labels. Source
	// values, string literals and variable names never leave the analyzer.
	evidence := "php_ast source=" + v.source + " sink=" + sink + " hops=" + astSmallInt(v.hops)
	a.matches = append(a.matches, Match{ID: id, Desc: desc, Weight: weight, Layer: a.layer, Evidence: evidence})
}

func astSmallInt(n int) string {
	if n <= 0 {
		return "0"
	}
	if n > 99 {
		n = 99
	}
	if n < 10 {
		return string(rune('0' + n))
	}
	return string([]byte{byte('0' + n/10), byte('0' + n%10)})
}
