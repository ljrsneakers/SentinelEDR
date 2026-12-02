package privesc

// sudoers.go performs a conservative, read-only audit of sudo policy. It does
// not execute sudo/visudo and never copies a raw rule, command argument or user
// name into an event. Only unambiguous non-root NOPASSWD grants that run as root
// and allow ALL commands or an unrestricted command-execution primitive are
// reported. Complex syntax outside this high-confidence subset is skipped.

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/sentineledr/agent/internal/model"
)

const (
	sudoMainPath        = "/etc/sudoers"
	sudoMaxFileBytes    = 256 << 10
	sudoMaxTotalBytes   = 4 << 20
	sudoMaxFiles        = 128
	sudoMaxIncludeDepth = 8
	sudoMaxLogicalLine  = 64 << 10
)

type sudoSource struct {
	path string
	data []byte
}

type sudoLogicalLine struct {
	text string
	line int
}

type sudoGrant struct {
	source       string
	line         int
	subjectClass string
	commandClass string
}

type sudoAliasSet struct {
	commands           map[string][]string
	users              map[string][]string
	runas              map[string][]string
	customRunAsDefault bool
}

type sudoLoader struct {
	root       string
	seen       map[string]bool
	totalBytes int
	sources    []sudoSource
	complete   bool
}

func sudoAudit(root string) []Finding {
	findings, _ := sudoAuditComplete(root)
	return findings
}

func sudoAuditComplete(root string) ([]Finding, bool) {
	loader := &sudoLoader{root: root, seen: make(map[string]bool), complete: true}
	loader.loadFile(sudoMainPath, 0)
	if len(loader.sources) == 0 {
		return nil, loader.complete
	}
	aliases := sudoAliasSet{
		commands: make(map[string][]string), users: make(map[string][]string), runas: make(map[string][]string),
	}
	for _, source := range loader.sources {
		for _, line := range sudoLogicalLines(source.data) {
			if sudoHasRunAsDefaultSetting(line.text) {
				aliases.customRunAsDefault = true
			}
			name, commands, ok := sudoParseCommandAlias(line.text)
			if ok {
				aliases.commands[name] = commands
			}
			if name, members, ok := sudoParseListAlias(line.text, "User_Alias"); ok {
				aliases.users[name] = members
			}
			if name, members, ok := sudoParseListAlias(line.text, "Runas_Alias"); ok {
				aliases.runas[name] = members
			}
		}
	}
	var findings []Finding
	for _, source := range loader.sources {
		for _, line := range sudoLogicalLines(source.data) {
			grant, ok := sudoParseGrant(source.path, line, aliases)
			if ok {
				findings = append(findings, sudoGrantFinding(grant))
			}
		}
	}
	peSortFindings(findings)
	return findings, loader.complete
}

func (l *sudoLoader) loadFile(absolute string, depth int) {
	if l.seen[absolute] {
		return
	}
	if depth > sudoMaxIncludeDepth || len(l.sources) >= sudoMaxFiles {
		l.complete = false
		return
	}
	l.seen[absolute] = true
	file, state := sudoOpenFile(l.root, absolute)
	if state != sudoOpenOK {
		if absolute == sudoMainPath && state == sudoOpenMissing {
			return
		}
		l.complete = false
		return
	}
	data, err := io.ReadAll(io.LimitReader(file, sudoMaxFileBytes+1))
	_ = file.Close()
	if err != nil || len(data) > sudoMaxFileBytes || l.totalBytes+len(data) > sudoMaxTotalBytes {
		l.complete = false
		return
	}
	l.totalBytes += len(data)
	l.sources = append(l.sources, sudoSource{path: absolute, data: data})
	directives, complete := sudoIncludeDirectivesComplete(data, absolute)
	if !complete {
		l.complete = false
	}
	for _, directive := range directives {
		if directive.directory {
			l.loadDirectory(directive.path, depth+1)
		} else {
			l.loadFile(directive.path, depth+1)
		}
	}
}

func (l *sudoLoader) loadDirectory(absolute string, depth int) {
	if depth > sudoMaxIncludeDepth || len(l.sources) >= sudoMaxFiles {
		l.complete = false
		return
	}
	dir, state := sudoOpenDirectory(l.root, absolute)
	if state != sudoOpenOK {
		l.complete = false
		return
	}
	entries, err := dir.ReadDir(sudoMaxFiles + 1)
	_ = dir.Close()
	if err != nil && !errors.Is(err, io.EOF) {
		l.complete = false
		return
	}
	if len(entries) > sudoMaxFiles {
		l.complete = false
		return
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		name := entry.Name()
		if len(l.sources) >= sudoMaxFiles || strings.Contains(name, ".") || strings.HasSuffix(name, "~") ||
			entry.Type()&os.ModeType != 0 {
			continue
		}
		l.loadFile(path.Join(absolute, name), depth)
	}
}

type sudoIncludeDirective struct {
	path      string
	directory bool
}

func sudoIncludeDirectivesComplete(data []byte, source string) ([]sudoIncludeDirective, bool) {
	var directives []sudoIncludeDirective
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	scanner.Buffer(make([]byte, 1024), sudoMaxLogicalLine)
	for scanner.Scan() {
		trimmed := strings.TrimSpace(scanner.Text())
		var prefix string
		directory := false
		for _, candidate := range []struct {
			prefix    string
			directory bool
		}{{"@includedir", true}, {"#includedir", true}, {"@include", false}, {"#include", false}} {
			if strings.HasPrefix(trimmed, candidate.prefix) &&
				(len(trimmed) == len(candidate.prefix) || trimmed[len(candidate.prefix)] == ' ' || trimmed[len(candidate.prefix)] == '\t') {
				prefix = candidate.prefix
				directory = candidate.directory
				break
			}
		}
		if prefix == "" {
			continue
		}
		arg, ok := sudoDirectiveArgument(strings.TrimSpace(trimmed[len(prefix):]))
		if !ok {
			continue
		}
		if !path.IsAbs(arg) {
			arg = path.Join(path.Dir(source), arg)
		}
		arg = path.Clean(arg)
		if _, ok := sudoPathParts(arg); ok {
			directives = append(directives, sudoIncludeDirective{path: arg, directory: directory})
		}
	}
	return directives, scanner.Err() == nil
}

func sudoDirectiveArgument(value string) (string, bool) {
	if value == "" {
		return "", false
	}
	if value[0] == '"' || value[0] == '\'' {
		quote := value[0]
		for i := 1; i < len(value); i++ {
			if value[i] == quote && value[i-1] != '\\' {
				return value[1:i], i > 1
			}
		}
		return "", false
	}
	fields := strings.Fields(value)
	if len(fields) == 0 {
		return "", false
	}
	return fields[0], true
}

func sudoLogicalLines(data []byte) []sudoLogicalLine {
	physical := strings.Split(string(data), "\n")
	lines := make([]sudoLogicalLine, 0, len(physical))
	var current strings.Builder
	start := 0
	for i, raw := range physical {
		lineNumber := i + 1
		raw = strings.TrimSuffix(raw, "\r")
		continued := sudoContinues(raw)
		if continued {
			raw = strings.TrimSpace(raw[:len(raw)-1])
		}
		if current.Len() == 0 {
			start = lineNumber
		} else {
			current.WriteByte(' ')
		}
		if current.Len()+len(raw) > sudoMaxLogicalLine {
			current.Reset()
			start = 0
			continue
		}
		current.WriteString(raw)
		if continued {
			continue
		}
		text := strings.TrimSpace(sudoStripComment(current.String()))
		if text != "" && !sudoIsIncludeLine(text) {
			lines = append(lines, sudoLogicalLine{text: text, line: start})
		}
		current.Reset()
		start = 0
	}
	return lines
}

func sudoContinues(line string) bool {
	count := 0
	for i := len(line) - 1; i >= 0 && line[i] == '\\'; i-- {
		count++
	}
	return count%2 == 1
}

func sudoStripComment(line string) string {
	var quote byte
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' {
			escaped = true
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if c == '#' {
			// A '#' immediately followed by a digit is a uid/gid literal, not a
			// comment: sudoers uses "#0" for root, "#1000" for a user, and "(#0)"
			// or "(#0:#0)" as a runas target. sudo's own lexer tokenizes "#"+digit
			// as a word before falling back to the comment rule, so only a '#' not
			// followed by a digit begins a comment here. (A "#<digit>" outside a
			// uid context is a syntax error sudo itself rejects, so no loadable
			// policy relies on such a token being treated as a comment.)
			if i+1 < len(line) && line[i+1] >= '0' && line[i+1] <= '9' {
				continue
			}
			return line[:i]
		}
	}
	return line
}

func sudoIsIncludeLine(line string) bool {
	trimmed := strings.TrimSpace(line)
	return strings.HasPrefix(trimmed, "@include") || strings.HasPrefix(trimmed, "#include")
}

func sudoParseCommandAlias(line string) (string, []string, bool) {
	return sudoParseListAlias(line, "Cmnd_Alias")
}

func sudoParseListAlias(line, prefix string) (string, []string, bool) {
	if !strings.HasPrefix(line, prefix) || (len(line) > len(prefix) && line[len(prefix)] != ' ' && line[len(prefix)] != '\t') {
		return "", nil, false
	}
	rest := strings.TrimSpace(line[len(prefix):])
	eq := sudoTopLevelIndex(rest, '=')
	if eq <= 0 {
		return "", nil, false
	}
	name := strings.TrimSpace(rest[:eq])
	if !sudoAliasName(name) {
		return "", nil, false
	}
	commands := sudoSplitTopLevel(rest[eq+1:], ',')
	if len(commands) == 0 {
		return "", nil, false
	}
	return name, commands, true
}

func sudoParseGrant(source string, line sudoLogicalLine, aliases sudoAliasSet) (sudoGrant, bool) {
	text := strings.TrimSpace(line.text)
	for _, prefix := range []string{"Defaults", "User_Alias", "Runas_Alias", "Host_Alias", "Cmnd_Alias"} {
		if strings.HasPrefix(text, prefix) {
			return sudoGrant{}, false
		}
	}
	eq := sudoTopLevelIndex(text, '=')
	if eq <= 0 {
		return sudoGrant{}, false
	}
	left := strings.TrimSpace(text[:eq])
	fields := strings.Fields(left)
	if len(fields) < 2 || fields[len(fields)-1] != "ALL" {
		return sudoGrant{}, false
	}
	subject := strings.TrimSpace(strings.TrimSuffix(left, fields[len(fields)-1]))
	if subject == "" || strings.Contains(subject, "!") {
		return sudoGrant{}, false
	}
	nonRoot, known := sudoSubjectHasNonRoot(subject, aliases.users, make(map[string]bool), 0)
	if !known || !nonRoot {
		return sudoGrant{}, false
	}
	rest := strings.TrimSpace(text[eq+1:])
	if strings.HasPrefix(rest, "(") {
		end := sudoMatchingParen(rest)
		if end < 0 || !sudoRunAsRoot(rest[1:end], aliases.runas, make(map[string]bool), 0) {
			return sudoGrant{}, false
		}
		rest = strings.TrimSpace(rest[end+1:])
	} else if aliases.customRunAsDefault {
		// A Defaults runas_default setting changes the implicit target user.
		// Scoped and last-match semantics are deliberately not approximated;
		// require an explicit root RunAs whenever the policy customizes it.
		return sudoGrant{}, false
	}
	// Mixed PASSWD/NOPASSWD lists are order-sensitive. Skip them rather than
	// claim an effective passwordless grant without reproducing sudo's full
	// last-match evaluator.
	if sudoContainsTag(rest, "NOPASSWD") && sudoContainsTag(rest, "PASSWD") {
		return sudoGrant{}, false
	}
	negationState := false
	for _, command := range sudoSplitTopLevel(rest, ',') {
		command, negationState = sudoConsumeTags(command, negationState)
		if strings.HasPrefix(strings.TrimSpace(command), "!") {
			// Command negation is order-sensitive and can override an earlier
			// broad match. Skip the complete grant instead of over-reporting.
			return sudoGrant{}, false
		}
	}
	nopasswd := false
	bestClass := ""
	for _, command := range sudoSplitTopLevel(rest, ',') {
		command, nopasswd = sudoConsumeTags(command, nopasswd)
		if !nopasswd || command == "" {
			continue
		}
		class, ok := sudoCommandClass(command, aliases.commands, make(map[string]bool), 0)
		if ok {
			if class == "all" {
				bestClass = class
				break
			}
			if bestClass == "" {
				bestClass = class
			}
		}
	}
	if bestClass == "" {
		return sudoGrant{}, false
	}
	return sudoGrant{source: source, line: line.line, subjectClass: sudoSubjectClass(subject), commandClass: bestClass}, true
}

func sudoSubjectHasNonRoot(subject string, aliases map[string][]string, visiting map[string]bool, depth int) (bool, bool) {
	if depth > 8 {
		return false, false
	}
	parts := sudoSplitTopLevel(subject, ',')
	if len(parts) == 0 {
		return false, false
	}
	nonRoot := false
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(part, "!") {
			return false, false
		}
		switch {
		case part == "root" || part == "#0" || part == `\#0`:
			// "#0" is the uid-0 (root) subject literal; "\#0" is its backslash-
			// escaped spelling. Root granting itself root is not an escalation.
			continue
		case part == "ALL", strings.HasPrefix(part, "%"), strings.HasPrefix(part, "+"), !sudoAliasName(part):
			nonRoot = true
		case visiting[part]:
			return false, false
		default:
			members, ok := aliases[part]
			if !ok {
				return false, false
			}
			visiting[part] = true
			memberNonRoot, known := sudoSubjectHasNonRoot(strings.Join(members, ","), aliases, visiting, depth+1)
			delete(visiting, part)
			if !known {
				return false, false
			}
			nonRoot = nonRoot || memberNonRoot
		}
	}
	return nonRoot, true
}

func sudoRunAsRoot(runas string, aliases map[string][]string, visiting map[string]bool, depth int) bool {
	if depth > 8 || strings.Contains(runas, "!") {
		return false
	}
	users := strings.TrimSpace(strings.SplitN(runas, ":", 2)[0])
	if users == "" {
		// An explicit but empty runas user list — "()" or "(:group)" — runs the
		// command as the INVOKING user (optionally with the group changed), never
		// as root. The parens are present here (the caller only invokes this for a
		// "(...)" spec), so this is an explicit runas spec, not the no-runas
		// default (which does target root and is handled on the caller's no-paren
		// path). A "(:root)" group-only spec is likewise invoking-user with gid 0,
		// which this root-user model deliberately does not treat as root.
		return false
	}
	for _, user := range sudoSplitTopLevel(users, ',') {
		user = strings.TrimSpace(user)
		if user == "root" || user == "#0" || user == `\#0` || user == "ALL" {
			// "#0" is the uid-0 (root) runas literal; "\#0" its escaped spelling.
			return true
		}
		if sudoAliasName(user) && !visiting[user] {
			members, ok := aliases[user]
			if !ok {
				continue
			}
			visiting[user] = true
			matched := sudoRunAsRoot(strings.Join(members, ","), aliases, visiting, depth+1)
			delete(visiting, user)
			if matched {
				return true
			}
		}
	}
	return false
}

func sudoMatchingParen(value string) int {
	depth := 0
	escaped := false
	for i := 0; i < len(value); i++ {
		if escaped {
			escaped = false
			continue
		}
		if value[i] == '\\' {
			escaped = true
			continue
		}
		switch value[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func sudoConsumeTags(command string, nopasswd bool) (string, bool) {
	command = strings.TrimSpace(command)
	for {
		colon := strings.IndexByte(command, ':')
		if colon <= 0 {
			return command, nopasswd
		}
		tag := strings.TrimSpace(command[:colon])
		known := false
		switch tag {
		case "NOPASSWD":
			nopasswd = true
			known = true
		case "PASSWD":
			nopasswd = false
			known = true
		case "EXEC", "NOEXEC", "SETENV", "NOSETENV", "LOG_INPUT", "NOLOG_INPUT", "LOG_OUTPUT", "NOLOG_OUTPUT", "MAIL", "NOMAIL", "INTERCEPT", "NOINTERCEPT", "FOLLOW", "NOFOLLOW":
			known = true
		}
		if !known {
			return command, nopasswd
		}
		command = strings.TrimSpace(command[colon+1:])
	}
}

func sudoContainsTag(value, tag string) bool {
	needle := tag + ":"
	for offset := 0; offset < len(value); {
		index := strings.Index(value[offset:], needle)
		if index < 0 {
			return false
		}
		index += offset
		if index == 0 || !sudoTagByte(value[index-1]) {
			return true
		}
		offset = index + len(needle)
	}
	return false
}

func sudoTagByte(value byte) bool {
	return (value >= 'A' && value <= 'Z') || (value >= '0' && value <= '9') || value == '_'
}

func sudoCommandClass(command string, aliases map[string][]string, visiting map[string]bool, depth int) (string, bool) {
	if depth > 8 {
		return "", false
	}
	command = strings.TrimSpace(command)
	if command == "" || strings.HasPrefix(command, "!") {
		return "", false
	}
	if command == "ALL" {
		return "all", true
	}
	if sudoAliasName(command) {
		if visiting[command] {
			return "", false
		}
		items, ok := aliases[command]
		if !ok {
			return "", false
		}
		for _, item := range items {
			if strings.HasPrefix(strings.TrimSpace(item), "!") {
				return "", false
			}
		}
		visiting[command] = true
		defer delete(visiting, command)
		bestClass := ""
		for _, item := range items {
			if class, matched := sudoCommandClass(item, aliases, visiting, depth+1); matched {
				if class == "all" {
					return class, true
				}
				if bestClass == "" {
					bestClass = class
				}
			}
		}
		return bestClass, bestClass != ""
	}
	fields := strings.Fields(command)
	if len(fields) == 0 {
		return "", false
	}
	if strings.HasPrefix(fields[0], "sha224:") || strings.HasPrefix(fields[0], "sha256:") || strings.HasPrefix(fields[0], "sha384:") || strings.HasPrefix(fields[0], "sha512:") {
		if len(fields) < 2 {
			return "", false
		}
		fields = fields[1:]
	}
	command = strings.Join(fields, " ")
	executable := fields[0]
	if !path.IsAbs(executable) {
		return "", false
	}
	arguments := strings.TrimSpace(strings.TrimPrefix(command, executable))
	if strings.HasSuffix(executable, "/") && arguments == "" {
		return "directory", true
	}
	if sudoHasUnescapedGlob(executable) {
		return "command_glob", true
	}
	if arguments != "" && arguments != `""` && !sudoHasUnescapedGlob(arguments) {
		return "", false
	}
	name := strings.ToLower(path.Base(executable))
	class, ok := sudoDangerousCommandClass(name)
	if !ok || arguments != `""` {
		return class, ok
	}
	return class, class == "shell" || class == "interpreter" || class == "editor"
}

func sudoDangerousCommandClass(name string) (string, bool) {
	for _, shell := range []string{"sh", "bash", "dash", "zsh", "ksh", "fish", "csh", "tcsh"} {
		if name == shell {
			return "shell", true
		}
	}
	for _, prefix := range []string{"python", "perl", "ruby", "php", "lua", "nodejs", "node"} {
		if sudoVersionedCommandName(name, prefix) {
			return "interpreter", true
		}
	}
	classes := map[string]string{
		"env": "command", "find": "command", "awk": "command", "gawk": "command", "make": "command",
		"vi": "editor", "vim": "editor", "nvim": "editor", "view": "editor", "less": "editor", "more": "editor", "man": "editor",
		"systemctl": "service", "service": "service",
		"docker": "container", "podman": "container", "ctr": "container", "nerdctl": "container", "lxc": "container", "lxd": "container",
		"apt": "package", "apt-get": "package", "dnf": "package", "yum": "package", "rpm": "package", "dpkg": "package",
		"tar": "archive", "mount": "mount",
		"cp": "file_write", "mv": "file_write", "install": "file_write", "tee": "file_write", "dd": "file_write",
		"chmod": "file_write", "chown": "file_write", "ln": "file_write", "rsync": "file_write",
		"curl": "file_write", "wget": "file_write", "crontab": "file_write",
	}
	class, ok := classes[name]
	return class, ok
}

func sudoHasRunAsDefaultSetting(line string) bool {
	line = strings.TrimSpace(line)
	return strings.HasPrefix(line, "Defaults") && strings.Contains(line, "runas_default")
}

func sudoHasUnescapedGlob(value string) bool {
	escaped := false
	for i := 0; i < len(value); i++ {
		if escaped {
			escaped = false
			continue
		}
		if value[i] == '\\' {
			escaped = true
			continue
		}
		if value[i] == '*' || value[i] == '?' {
			return true
		}
	}
	return false
}

func sudoVersionedCommandName(name, prefix string) bool {
	if name == prefix {
		return true
	}
	if !strings.HasPrefix(name, prefix) {
		return false
	}
	suffix := strings.TrimPrefix(name, prefix)
	if suffix == "" || suffix[0] < '0' || suffix[0] > '9' {
		return false
	}
	for i := 0; i < len(suffix); i++ {
		if (suffix[i] < '0' || suffix[i] > '9') && suffix[i] != '.' {
			return false
		}
	}
	return true
}

func sudoSubjectClass(subject string) string {
	switch {
	case strings.Contains(subject, ","):
		return "list"
	case strings.HasPrefix(strings.TrimSpace(subject), "%"):
		return "group"
	case strings.HasPrefix(strings.TrimSpace(subject), "+"):
		return "netgroup"
	case strings.TrimSpace(subject) == "ALL":
		return "all"
	case sudoAliasName(strings.TrimSpace(subject)):
		return "alias"
	default:
		return "user"
	}
}

func sudoGrantFinding(grant sudoGrant) Finding {
	id := "sudo_nopasswd_" + grant.commandClass + "_l" + strconv.Itoa(grant.line)
	severity := model.SevHigh
	score := 86
	title := "Passwordless sudo command-execution primitive"
	detail := "Sudo policy contains an explicit non-root NOPASSWD root grant for an unrestricted command-execution primitive"
	if grant.commandClass == "all" {
		severity = model.SevCritical
		score = 96
		title = "Passwordless unrestricted root sudo"
		detail = "Sudo policy contains an explicit non-root NOPASSWD grant for all root commands"
	}
	return Finding{
		ID: id, Category: catSudo, Title: title, Detail: detail,
		Evidence: fmt.Sprintf("sudo policy source line %d; subject=%s; command=%s", grant.line, grant.subjectClass, grant.commandClass),
		Severity: severity, Score: score, Target: grant.source, AttackType: attackSudoEscalation,
		Data: map[string]any{"source_line": grant.line, "subject_class": grant.subjectClass, "command_class": grant.commandClass},
	}
}

func sudoTopLevelIndex(value string, needle byte) int {
	depth := 0
	escaped := false
	for i := 0; i < len(value); i++ {
		if escaped {
			escaped = false
			continue
		}
		if value[i] == '\\' {
			escaped = true
			continue
		}
		switch value[i] {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		default:
			if value[i] == needle && depth == 0 {
				return i
			}
		}
	}
	return -1
}

func sudoSplitTopLevel(value string, separator byte) []string {
	var parts []string
	start := 0
	depth := 0
	escaped := false
	for i := 0; i < len(value); i++ {
		if escaped {
			escaped = false
			continue
		}
		if value[i] == '\\' {
			escaped = true
			continue
		}
		switch value[i] {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		default:
			if value[i] == separator && depth == 0 {
				if part := strings.TrimSpace(value[start:i]); part != "" {
					parts = append(parts, part)
				}
				start = i + 1
			}
		}
	}
	if part := strings.TrimSpace(value[start:]); part != "" {
		parts = append(parts, part)
	}
	return parts
}

func sudoAliasName(value string) bool {
	if value == "" {
		return false
	}
	for _, r := range value {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' {
			continue
		}
		return false
	}
	return true
}

func sudoPathParts(absolute string) ([]string, bool) {
	if !path.IsAbs(absolute) || path.Clean(absolute) != absolute || absolute == "/" || strings.ContainsAny(absolute, "\\\x00\r\n") {
		return nil, false
	}
	parts := strings.Split(strings.TrimPrefix(absolute, "/"), "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return nil, false
		}
	}
	return parts, true
}
