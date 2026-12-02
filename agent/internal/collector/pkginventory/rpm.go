package pkginventory

import (
	"bufio"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

const (
	rpmQueryFormat = "%{NAME}\\t%{EPOCH}\\t%{VERSION}\\t%{RELEASE}\\t%{SOURCERPM}\\n"
	maxRPMName     = 256
	maxRPMVersion  = 512
)

// parseRPMQuery parses only the fixed tabular query format used by the hardened
// runner. Malformed rows are omitted and make the census incomplete, preventing
// Center from closing existing findings on partial evidence.
func parseRPMQuery(r io.Reader, maxPackages int) ([]Package, bool, error) {
	if maxPackages <= 0 {
		maxPackages = defaultMaxPackages
	}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64<<10), 1<<20)
	unique := make(map[string]Package)
	complete := true
	for scanner.Scan() {
		columns := strings.Split(scanner.Text(), "\t")
		if len(columns) != 5 {
			complete = false
			continue
		}
		name, epoch, version, release, sourceRPM := columns[0], columns[1], columns[2], columns[3], columns[4]
		if !validRPMPackageName(name) || !validRPMEpoch(epoch) ||
			!validRPMField(version, 384) || !validRPMVersionPart(version) ||
			!validRPMField(release, 384) || !validRPMVersionPart(release) ||
			!validRPMField(sourceRPM, 1024) {
			complete = false
			continue
		}
		sourceName, sourceVersion, ok := sourceRPMIdentity(sourceRPM)
		if !ok {
			// A few synthetic RPM entries (for example imported signing keys)
			// have no source RPM. Their binary identity is still bounded and is
			// useful for Red Hat feeds, which permit binary package names.
			if sourceRPM != "(none)" {
				complete = false
				continue
			}
			sourceName = name
			sourceVersion = version + "-" + release
		}
		if epoch != "" && epoch != "0" && epoch != "(none)" {
			sourceVersion = epoch + ":" + sourceVersion
		}
		if !validRPMPackageName(sourceName) || !validRPMVersion(sourceVersion) {
			complete = false
			continue
		}
		key := sourceName + "\x00" + sourceVersion
		if _, exists := unique[key]; exists {
			continue
		}
		if len(unique) >= maxPackages {
			complete = false
			continue
		}
		unique[key] = Package{Name: sourceName, Version: sourceVersion}
	}
	if err := scanner.Err(); err != nil {
		return nil, false, fmt.Errorf("read rpm query output: %w", err)
	}
	packages := make([]Package, 0, len(unique))
	for _, pkg := range unique {
		packages = append(packages, pkg)
	}
	sort.Slice(packages, func(i, j int) bool {
		if packages[i].Name == packages[j].Name {
			return packages[i].Version < packages[j].Version
		}
		return packages[i].Name < packages[j].Name
	})
	return packages, complete, nil
}

func sourceRPMIdentity(value string) (string, string, bool) {
	if value == "" || value == "(none)" || !strings.HasSuffix(value, ".src.rpm") {
		return "", "", false
	}
	value = strings.TrimSuffix(value, ".src.rpm")
	releaseDash := strings.LastIndexByte(value, '-')
	if releaseDash <= 0 || releaseDash == len(value)-1 {
		return "", "", false
	}
	nameVersion := value[:releaseDash]
	versionDash := strings.LastIndexByte(nameVersion, '-')
	if versionDash <= 0 || versionDash == len(nameVersion)-1 {
		return "", "", false
	}
	return value[:versionDash], value[versionDash+1:], true
}

func validRPMField(value string, max int) bool {
	if value == "" || len(value) > max {
		return false
	}
	for i := range len(value) {
		if value[i] < 0x20 || value[i] == 0x7f {
			return false
		}
	}
	return true
}

// validRPMPackageName mirrors RPM's current package-name character policy.
// Macro-looking bytes remain literal here: inventory collection never expands
// them. Rejecting ".." also follows RPM's parser and avoids ambiguous names.
func validRPMPackageName(value string) bool {
	if value == "" || len(value) > maxRPMName || strings.Contains(value, "..") {
		return false
	}
	for i := range len(value) {
		c := value[i]
		if c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' {
			continue
		}
		if i == 0 {
			if c == '_' || c == '%' {
				continue
			}
			return false
		}
		switch c {
		case '.', '-', '_', '+', '%', '{', '}':
		default:
			return false
		}
	}
	return true
}

func validRPMEpoch(value string) bool {
	if value == "(none)" {
		return true
	}
	if value == "" || len(value) > 20 {
		return false
	}
	for i := range len(value) {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	_, err := strconv.ParseUint(value, 10, 64)
	return err == nil
}

// validRPMVersion accepts the bounded EVR subset produced by the fixed RPM
// query and interpreted by Center: [epoch:]version[-release]. RPM Version and
// Release use ASCII alphanumerics plus the documented separators/operators;
// neither component may contain the EVR ':'/'-' delimiters.
func validRPMVersion(value string) bool {
	if value == "" || len(value) > maxRPMVersion {
		return false
	}
	rest := value
	if colon := strings.IndexByte(value, ':'); colon >= 0 {
		epoch := value[:colon]
		if !validRPMEpoch(epoch) || epoch == "(none)" {
			return false
		}
		rest = value[colon+1:]
	}
	version := rest
	release := ""
	if hyphen := strings.LastIndexByte(rest, '-'); hyphen >= 0 {
		version = rest[:hyphen]
		release = rest[hyphen+1:]
		if release == "" {
			return false
		}
	}
	return validRPMVersionPart(version) && (release == "" || validRPMVersionPart(release))
}

func validRPMVersionPart(value string) bool {
	if value == "" {
		return false
	}
	hasAlphaNumeric := false
	for i := range len(value) {
		c := value[i]
		if c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' {
			hasAlphaNumeric = true
			continue
		}
		switch c {
		case '.', '_', '+', '~', '^':
		default:
			return false
		}
	}
	return hasAlphaNumeric
}
