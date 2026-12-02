package cmsdbaudit

import (
	"strconv"
	"strings"
)

// parseActivePlugins accepts the canonical PHP serialization WordPress writes
// for its active_plugins option: an integer-keyed array of relative plugin file
// paths. It is deliberately not a general PHP unserializer.
func parseActivePlugins(raw string) ([]string, error) {
	if len(raw) > maxPluginOption || !strings.HasPrefix(raw, "a:") {
		return nil, errInvalidSnapshot
	}
	parser := serializedParser{raw: raw}
	if !parser.take("a:") {
		return nil, errInvalidSnapshot
	}
	count, ok := parser.number()
	if !ok || count > maxActivePlugins || !parser.take(":{") {
		return nil, errInvalidSnapshot
	}
	plugins := make([]string, 0, count)
	seen := make(map[string]struct{}, count)
	for i := 0; i < count; i++ {
		if !parser.take("i:") {
			return nil, errInvalidSnapshot
		}
		key, ok := parser.number()
		if !ok || key != i || !parser.take(";s:") {
			return nil, errInvalidSnapshot
		}
		length, ok := parser.number()
		if !ok || length > 512 || !parser.take(":\"") || parser.pos+length > len(parser.raw) {
			return nil, errInvalidSnapshot
		}
		plugin := parser.raw[parser.pos : parser.pos+length]
		parser.pos += length
		if !parser.take("\";") || !validPluginPath(plugin) {
			return nil, errInvalidSnapshot
		}
		if _, duplicate := seen[plugin]; duplicate {
			return nil, errInvalidSnapshot
		}
		seen[plugin] = struct{}{}
		plugins = append(plugins, plugin)
	}
	if !parser.take("}") || parser.pos != len(parser.raw) {
		return nil, errInvalidSnapshot
	}
	return plugins, nil
}

type serializedParser struct {
	raw string
	pos int
}

func (p *serializedParser) take(value string) bool {
	if !strings.HasPrefix(p.raw[p.pos:], value) {
		return false
	}
	p.pos += len(value)
	return true
}

func (p *serializedParser) number() (int, bool) {
	start := p.pos
	for p.pos < len(p.raw) && p.raw[p.pos] >= '0' && p.raw[p.pos] <= '9' {
		p.pos++
	}
	if p.pos == start || (p.pos-start > 1 && p.raw[start] == '0') {
		return 0, false
	}
	value, err := strconv.ParseUint(p.raw[start:p.pos], 10, 31)
	return int(value), err == nil
}
