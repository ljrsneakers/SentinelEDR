package eyoucms

// weapp_inventory.go reads the official EyouCMS weapp/<Code>/config.php
// metadata contract without evaluating PHP. Only literal code/version pairs are
// accepted; comments, dynamic expressions, credentials and other fields are
// never copied into the inventory event.

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/sentineledr/agent/internal/collector/cmsinventory"
)

const (
	maxWeappEntriesPerSite = 1024
	maxWeappConfigBytes    = 64 << 10
	maxWeappCodeBytes      = 64
	maxWeappTokens         = 4096
)

type weappOpenState uint8

const (
	weappOpenOK weappOpenState = iota
	weappOpenMissing
	weappOpenUnsafe
)

type weappDirectoryEntry struct {
	name string
	mode os.FileMode
}

func inventoryEyouCMSWeapps(sites []Site, discoveryComplete bool) ([]cmsinventory.Component, bool) {
	components := make([]cmsinventory.Component, 0)
	complete := discoveryComplete
	seen := make(map[string]string)
	for _, site := range sites {
		entries, exists, dirComplete := readBoundedWeappDirectory(site.Root, "weapp", maxWeappEntriesPerSite)
		if !dirComplete {
			complete = false
		}
		if !exists {
			continue
		}
		for _, entry := range entries {
			if entry.mode&os.ModeSymlink != 0 {
				complete = false
				continue
			}
			if !entry.mode.IsDir() {
				continue
			}
			relative := filepath.ToSlash(filepath.Join("weapp", entry.name, "config.php"))
			data, state := readWeappConfig(site.Root, relative)
			if state == weappOpenMissing {
				// A directory without the official required config is not an
				// inventory-authoritative plugin, so preserve old facts.
				complete = false
				continue
			}
			if state != weappOpenOK {
				complete = false
				continue
			}
			code, version, ok := parseWeappConfig(data)
			if !ok || code != entry.name || !validWeappCode(code) {
				complete = false
				continue
			}
			name := strings.ToLower(code)
			component := cmsinventory.Component{
				Name: name, Version: version, Kind: "plugin", InstanceKey: site.Root, SiteRoot: site.Root,
			}
			if !cmsinventory.ValidComponent(component) {
				complete = false
				continue
			}
			key := site.Root + "\x00" + name
			if existing, duplicate := seen[key]; duplicate {
				if existing != version {
					complete = false
				}
				continue
			}
			if len(components) >= cmsinventory.MaxExtensionComponents {
				return components, false
			}
			seen[key] = version
			components = append(components, component)
		}
	}
	return components, complete
}

func readBoundedWeappDirectory(root, relative string, limit int) ([]weappDirectoryEntry, bool, bool) {
	f, state := openWeappDirectory(root, relative)
	if state == weappOpenMissing {
		return nil, false, true
	}
	if state != weappOpenOK {
		return nil, true, false
	}
	defer func() { _ = f.Close() }()
	rawEntries, readErr := f.ReadDir(limit + 1)
	complete := readErr == nil || errors.Is(readErr, io.EOF)
	if len(rawEntries) > limit {
		rawEntries = rawEntries[:limit]
		complete = false
	}
	entries := make([]weappDirectoryEntry, 0, len(rawEntries))
	for _, entry := range rawEntries {
		info, err := entry.Info()
		if err != nil {
			complete = false
			continue
		}
		entries = append(entries, weappDirectoryEntry{name: entry.Name(), mode: info.Mode()})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].name < entries[j].name })
	return entries, true, complete
}

func readWeappConfig(root, relative string) ([]byte, weappOpenState) {
	f, state := openWeappConfig(root, relative)
	if state != weappOpenOK {
		return nil, state
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxWeappConfigBytes+1))
	if err != nil || len(b) > maxWeappConfigBytes {
		return nil, weappOpenUnsafe
	}
	return b, weappOpenOK
}

func validWeappCode(value string) bool {
	if value == "" || len(value) > maxWeappCodeBytes || value[0] < 'A' || value[0] > 'Z' {
		return false
	}
	for _, r := range value {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			continue
		}
		return false
	}
	return true
}

func weappRelativeParts(relative string) ([]string, bool) {
	if relative == "" || filepath.IsAbs(relative) || strings.Contains(relative, "\\") {
		return nil, false
	}
	clean := filepath.ToSlash(filepath.Clean(relative))
	if clean != relative || clean == "." || strings.HasPrefix(clean, "../") {
		return nil, false
	}
	parts := strings.Split(clean, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." || strings.ContainsRune(part, '\x00') {
			return nil, false
		}
	}
	return parts, true
}

type weappTokenKind uint8

const (
	weappTokenOther weappTokenKind = iota
	weappTokenWord
	weappTokenString
	weappTokenArrow
)

type weappToken struct {
	kind    weappTokenKind
	value   string
	literal bool
}

// parseWeappConfig accepts only the official `return array(...)` shape and
// literal string code/version values. It is intentionally lexical, not regex-
// based, and never evaluates PHP expressions.
func parseWeappConfig(data []byte) (string, string, bool) {
	tokens, ok := lexWeappConfig(data)
	if !ok {
		return "", "", false
	}
	arrayStart := -1
	for i := 0; i+2 < len(tokens); i++ {
		if tokens[i].kind == weappTokenWord && tokens[i].value == "return" &&
			tokens[i+1].kind == weappTokenWord && tokens[i+1].value == "array" &&
			tokens[i+2].kind == weappTokenOther && tokens[i+2].value == "(" {
			arrayStart = i + 2
			break
		}
	}
	if arrayStart < 0 {
		return "", "", false
	}
	stack := []byte{'('}
	values := make(map[string]string, 2)
	closedAt := -1
	for i := arrayStart + 1; i < len(tokens); i++ {
		token := tokens[i]
		if token.kind == weappTokenOther && len(token.value) == 1 {
			switch token.value[0] {
			case '(', '[':
				stack = append(stack, token.value[0])
				continue
			case ')', ']':
				want := byte('(')
				if token.value[0] == ']' {
					want = '['
				}
				if len(stack) == 0 || stack[len(stack)-1] != want {
					return "", "", false
				}
				stack = stack[:len(stack)-1]
				if len(stack) == 0 {
					closedAt = i
					i = len(tokens)
				}
				continue
			}
		}
		if len(stack) != 1 || i+1 >= len(tokens) {
			continue
		}
		key := tokens[i]
		if key.kind != weappTokenString || !key.literal || (key.value != "code" && key.value != "version") ||
			tokens[i+1].kind != weappTokenArrow {
			continue
		}
		if i+3 >= len(tokens) || tokens[i+2].kind != weappTokenString || !tokens[i+2].literal ||
			tokens[i+3].kind != weappTokenOther || (tokens[i+3].value != "," && tokens[i+3].value != ")") {
			return "", "", false
		}
		value := strings.TrimSpace(tokens[i+2].value)
		if value == "" || len(value) > cmsinventory.MaxVersionBytes || strings.ContainsAny(value, "\x00\r\n") {
			return "", "", false
		}
		if existing, duplicate := values[key.value]; duplicate && existing != value {
			return "", "", false
		}
		values[key.value] = value
	}
	if closedAt < 0 || closedAt+1 >= len(tokens) || tokens[closedAt+1].kind != weappTokenOther ||
		tokens[closedAt+1].value != ";" {
		return "", "", false
	}
	code, codeOK := values["code"]
	version, versionOK := values["version"]
	return code, version, codeOK && versionOK
}

func lexWeappConfig(data []byte) ([]weappToken, bool) {
	tokens := make([]weappToken, 0, 64)
	appendToken := func(token weappToken) bool {
		if len(tokens) >= maxWeappTokens {
			return false
		}
		tokens = append(tokens, token)
		return true
	}
	for i := 0; i < len(data); {
		c := data[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			i++
			continue
		}
		if c == '#' || (c == '/' && i+1 < len(data) && data[i+1] == '/') {
			for i < len(data) && data[i] != '\n' {
				i++
			}
			continue
		}
		if c == '/' && i+1 < len(data) && data[i+1] == '*' {
			i += 2
			closed := false
			for i+1 < len(data) {
				if data[i] == '*' && data[i+1] == '/' {
					i += 2
					closed = true
					break
				}
				i++
			}
			if !closed {
				return nil, false
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote := c
			i++
			start := i
			literal := true
			var value strings.Builder
			for i < len(data) && data[i] != quote {
				if data[i] == '\\' {
					literal = false
					if i > start {
						value.Write(data[start:i])
					}
					i += 2
					start = i
					continue
				}
				if quote == '"' && data[i] == '$' {
					literal = false
				}
				i++
			}
			if i >= len(data) {
				return nil, false
			}
			value.Write(data[start:i])
			i++
			if !appendToken(weappToken{kind: weappTokenString, value: value.String(), literal: literal}) {
				return nil, false
			}
			continue
		}
		if c == '=' && i+1 < len(data) && data[i+1] == '>' {
			if !appendToken(weappToken{kind: weappTokenArrow}) {
				return nil, false
			}
			i += 2
			continue
		}
		if isWeappWordByte(c) {
			start := i
			for i < len(data) && isWeappWordByte(data[i]) {
				i++
			}
			if !appendToken(weappToken{kind: weappTokenWord, value: strings.ToLower(string(data[start:i]))}) {
				return nil, false
			}
			continue
		}
		if !appendToken(weappToken{kind: weappTokenOther, value: string(c)}) {
			return nil, false
		}
		i++
	}
	return tokens, true
}

func isWeappWordByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}
