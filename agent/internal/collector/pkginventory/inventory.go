// Package pkginventory collects a bounded inventory of installed distribution
// source packages. Debian-family hosts are parsed directly; RPM-family hosts use
// one fixed, unprivileged, query-only rpm invocation. The collector never
// contacts a vulnerability service: snapshots are shipped only to the
// operator-controlled Center, where a local OSV feed performs matching.
package pkginventory

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sentineledr/agent/internal/collector"
	"github.com/sentineledr/agent/internal/model"
)

const (
	defaultScanInterval = 6 * time.Hour
	defaultRoot         = "/"
	defaultMaxPackages  = 10_000
	maxStatusBytes      = 64 << 20
	maxOSReleaseBytes   = 64 << 10
	maxDPKGPackageName  = 256
	maxDPKGVersion      = 512
)

var errUnsupportedOS = errors.New("package inventory: unsupported operating system")

// Package is the minimum source-package identity required for an OSV lookup.
// Binary package names and descriptions are deliberately omitted to keep the
// inventory small and avoid collecting unrelated host metadata.
type Package struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Snapshot is one complete or explicitly truncated package census.
type Snapshot struct {
	Ecosystem string    `json:"ecosystem"`
	OSID      string    `json:"os_id"`
	OSVersion string    `json:"os_version"`
	Packages  []Package `json:"packages"`
	Complete  bool      `json:"complete"`
}

// Config controls the package inventory collector.
type Config struct {
	ScanInterval time.Duration
	Root         string
	MaxPackages  int

	// RPMQuery is an internal adapter seam used by tests and non-standard
	// packaging environments. Production callers should leave it nil so the
	// hardened platform implementation is selected.
	RPMQuery RPMQueryFunc
}

// RPMQueryFunc returns a bounded RPM source-package census. complete must be
// false whenever a record was skipped or the output was truncated.
type RPMQueryFunc func(context.Context, int) ([]Package, bool, error)

// Collector periodically emits a snapshot only when its content changes.
type Collector struct {
	cfg        Config
	log        *slog.Logger
	rpmQuery   RPMQueryFunc
	lastDigest string
}

// New builds a package inventory collector with bounded production defaults.
func New(cfg Config, log *slog.Logger) *Collector {
	if cfg.ScanInterval <= 0 {
		cfg.ScanInterval = defaultScanInterval
	}
	if cfg.Root == "" {
		cfg.Root = defaultRoot
	}
	if cfg.MaxPackages <= 0 {
		cfg.MaxPackages = defaultMaxPackages
	}
	if log == nil {
		log = slog.Default()
	}
	rpmQuery := cfg.RPMQuery
	if rpmQuery == nil {
		rpmQuery = defaultRPMQuery(cfg.Root)
	}
	return &Collector{cfg: cfg, log: log, rpmQuery: rpmQuery}
}

// Name implements collector.Collector.
func (c *Collector) Name() string { return "pkginventory" }

// Run takes an immediate census, then repeats on the configured coarse cadence.
func (c *Collector) Run(ctx context.Context, emit collector.Emit) error {
	c.scan(ctx, emit)
	ticker := time.NewTicker(c.cfg.ScanInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			c.scan(ctx, emit)
		}
	}
}

func (c *Collector) scan(ctx context.Context, emit collector.Emit) {
	snapshot, err := collect(ctx, c.cfg.Root, c.cfg.MaxPackages, c.rpmQuery)
	if err != nil {
		if !errors.Is(err, errUnsupportedOS) {
			c.log.Warn("package inventory skipped", "err", err)
		}
		return
	}
	digest, err := snapshotDigest(snapshot)
	if err != nil {
		c.log.Warn("package inventory digest failed", "err", err)
		return
	}
	if digest == c.lastDigest {
		return
	}
	// Record the digest only once the pipeline accepts the snapshot; a rejected
	// census is re-sent next scan instead of being suppressed until the package
	// set changes.
	if emit(snapshotEvent(snapshot, digest)) != nil {
		c.log.Warn("package inventory delivery deferred; will retry")
		return
	}
	c.lastDigest = digest
}

func collect(ctx context.Context, root string, maxPackages int, rpmQuery RPMQueryFunc) (Snapshot, error) {
	release, err := readBounded(filepath.Join(root, "etc", "os-release"), maxOSReleaseBytes)
	if err != nil {
		return Snapshot{}, fmt.Errorf("package inventory: read os-release: %w", err)
	}
	osFields := parseKeyValues(release)
	osID := strings.ToLower(strings.TrimSpace(osFields["ID"]))
	osVersion := strings.TrimSpace(osFields["VERSION_ID"])
	ecosystem := inventoryEcosystem(osFields)
	if ecosystem == "" {
		return Snapshot{}, errUnsupportedOS
	}

	var packages []Package
	var complete bool
	switch packageFamily(osID) {
	case "dpkg":
		status, readErr := readBounded(filepath.Join(root, "var", "lib", "dpkg", "status"), maxStatusBytes)
		if readErr != nil {
			return Snapshot{}, fmt.Errorf("package inventory: read dpkg status: %w", readErr)
		}
		packages, complete, err = parseDPKGStatus(bytes.NewReader(status), maxPackages)
		if err != nil {
			return Snapshot{}, fmt.Errorf("package inventory: parse dpkg status: %w", err)
		}
	case "rpm":
		if rpmQuery == nil {
			return Snapshot{}, errors.New("package inventory: hardened rpm query unavailable")
		}
		packages, complete, err = rpmQuery(ctx, maxPackages)
		if err != nil {
			return Snapshot{}, fmt.Errorf("package inventory: query rpm database: %w", err)
		}
	default:
		return Snapshot{}, errUnsupportedOS
	}
	return Snapshot{
		Ecosystem: ecosystem,
		OSID:      osID,
		OSVersion: osVersion,
		Packages:  packages,
		Complete:  complete,
	}, nil
}

func readBounded(path string, limit int64) ([]byte, error) {
	// openRegularFileForRead never blocks on a special file and rejects any
	// non-regular target (see open_linux.go); os.Open would wedge the collector
	// on a FIFO planted at an inventory path.
	f, err := openRegularFileForRead(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("file exceeds %d-byte safety limit", limit)
	}
	return b, nil
}

func parseKeyValues(b []byte) map[string]string {
	out := make(map[string]string)
	scanner := bufio.NewScanner(bytes.NewReader(b))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		if len(value) >= 2 && ((value[0] == '"' && value[len(value)-1] == '"') ||
			(value[0] == '\'' && value[len(value)-1] == '\'')) {
			value = value[1 : len(value)-1]
		}
		out[strings.TrimSpace(key)] = value
	}
	return out
}

func packageFamily(osID string) string {
	switch osID {
	case "debian", "ubuntu":
		return "dpkg"
	case "almalinux", "rocky", "rhel", "centos", "centos_stream":
		return "rpm"
	default:
		return ""
	}
}

func inventoryEcosystem(fields map[string]string) string {
	osID := strings.ToLower(strings.TrimSpace(fields["ID"]))
	version := strings.TrimSpace(fields["VERSION_ID"])
	switch osID {
	case "debian":
		if version != "" {
			return "Debian:" + version
		}
	case "ubuntu":
		if isUbuntuLTS(version) {
			return "Ubuntu:" + version + ":LTS"
		}
		if version != "" {
			return "Ubuntu:" + version
		}
	case "almalinux":
		if major := majorVersion(version); major != "" {
			return "AlmaLinux:" + major
		}
	case "rocky":
		if major := majorVersion(version); major != "" {
			return "Rocky Linux:" + major
		}
	case "rhel":
		if ecosystem := redHatEcosystem(fields["CPE_NAME"]); ecosystem != "" {
			return ecosystem
		}
	case "centos", "centos_stream":
		// OSV intentionally has no CentOS ecosystem. Preserve the inventory
		// under a collision-resistant local namespace so Center can retain it
		// without pretending that RHEL advisories are authoritative for it.
		if major := majorVersion(version); major != "" {
			return "SentinelEDR RPM:" + osID + ":" + major
		}
	}
	return ""
}

func majorVersion(version string) string {
	major, _, _ := strings.Cut(strings.TrimSpace(version), ".")
	for i := range len(major) {
		if major[i] < '0' || major[i] > '9' {
			return ""
		}
	}
	return major
}

func redHatEcosystem(cpe string) string {
	cpe = strings.TrimSpace(cpe)
	for _, prefix := range []string{"cpe:/o:redhat:", "cpe:/a:redhat:"} {
		if strings.HasPrefix(cpe, prefix) {
			suffix := strings.TrimPrefix(cpe, prefix)
			if suffix != "" && !strings.ContainsAny(suffix, "\r\n\t ") {
				return "Red Hat:" + suffix
			}
		}
	}
	return ""
}

func isUbuntuLTS(version string) bool {
	switch version {
	case "14.04", "16.04", "18.04", "20.04", "22.04", "24.04", "26.04":
		return true
	default:
		return false
	}
}

func parseDPKGStatus(r io.Reader, maxPackages int) ([]Package, bool, error) {
	if maxPackages <= 0 {
		maxPackages = defaultMaxPackages
	}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64<<10), 1<<20)
	fields := make(map[string]string, 5)
	unique := make(map[string]Package)
	complete := true
	duplicateStatus := false
	duplicateIdentity := false
	malformedPhysicalLine := false
	sawPhysicalField := false
	previousTrackedSimple := false
	resetParagraph := func() {
		clear(fields)
		duplicateStatus = false
		duplicateIdentity = false
		malformedPhysicalLine = false
		sawPhysicalField = false
		previousTrackedSimple = false
	}
	flush := func() {
		if len(fields) == 0 && !duplicateStatus && !duplicateIdentity && !malformedPhysicalLine {
			if sawPhysicalField {
				// Every non-empty dpkg status stanza represents package state.
				// A stanza containing only unknown fields cannot prove which
				// package fact was omitted and must revoke census completeness.
				complete = false
			}
			resetParagraph()
			return
		}
		if malformedPhysicalLine {
			complete = false
			resetParagraph()
			return
		}
		installed, validStatus := dpkgStatusInstalled(fields["Status"])
		if duplicateStatus || !validStatus {
			complete = false
			resetParagraph()
			return
		}
		if !installed {
			resetParagraph()
			return
		}
		if duplicateIdentity {
			// Repeated package identity fields are ambiguous even when values
			// are byte-for-byte equal. Never authorize Center to close facts
			// using first-wins, last-wins, or silently deduplicated input.
			complete = false
			resetParagraph()
			return
		}
		name := strings.TrimSpace(fields["Package"])
		version := strings.TrimSpace(fields["Version"])
		if rawSource, present := fields["Source"]; present {
			sourceName, sourceVersion, ok := sourcePackageIdentity(rawSource)
			if !ok {
				complete = false
				resetParagraph()
				return
			}
			name = sourceName
			if sourceVersion != "" {
				version = sourceVersion
			}
		}
		if !validDebianPackageName(name) || !validDebianVersion(version) {
			// An installed paragraph that cannot produce its normalized source
			// identity and policy-valid version is an incomplete census. Keep
			// healthy positive facts, but never authorize Center to close the
			// omitted package's old facts.
			complete = false
			resetParagraph()
			return
		}
		key := name + "\x00" + version
		if _, exists := unique[key]; !exists {
			if len(unique) >= maxPackages {
				complete = false
			} else {
				unique[key] = Package{Name: name, Version: version}
			}
		}
		resetParagraph()
	}
	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		// Debian control continuation lines may contain arbitrary colons. Keep
		// them compatible after unknown/multiline fields, but never let a
		// continuation hide data after one of the simple fields we consume.
		if line[0] == ' ' || line[0] == '\t' {
			if !sawPhysicalField || previousTrackedSimple {
				malformedPhysicalLine = true
			}
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			malformedPhysicalLine = true
			previousTrackedSimple = false
			continue
		}
		sawPhysicalField = true
		if !validDPKGFieldName(key) {
			malformedPhysicalLine = true
			previousTrackedSimple = false
			continue
		}
		canonicalKey, tracked := canonicalDPKGFieldName(key)
		if !tracked {
			previousTrackedSimple = false
			continue
		}
		key = canonicalKey
		previousTrackedSimple = true
		switch key {
		case "Status":
			if _, exists := fields[key]; exists {
				duplicateStatus = true
				continue
			}
			fields[key] = strings.TrimSpace(value)
		case "Package", "Version", "Source":
			if _, exists := fields[key]; exists {
				duplicateIdentity = true
				continue
			}
			fields[key] = strings.TrimSpace(value)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, false, err
	}
	flush()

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

// validDPKGFieldName implements the Debian control field-name grammar. Names
// are non-empty printable US-ASCII excluding colon, and must not begin with '#'
// or '-'. Values and unknown-but-valid field names remain opaque to this parser.
func validDPKGFieldName(value string) bool {
	if value == "" || value[0] == '#' || value[0] == '-' {
		return false
	}
	for i := range value {
		if value[i] < '!' || value[i] > '~' || value[i] == ':' {
			return false
		}
	}
	return true
}

// canonicalDPKGFieldName recognizes only the four fields consumed by this
// collector. Debian control field names are ASCII case-insensitive; an ASCII
// fold avoids expanding the accepted grammar through Unicode case aliases.
func canonicalDPKGFieldName(value string) (string, bool) {
	for _, canonical := range [...]string{"Package", "Status", "Version", "Source"} {
		if equalFoldASCII(value, canonical) {
			return canonical, true
		}
	}
	return "", false
}

func equalFoldASCII(value, canonical string) bool {
	if len(value) != len(canonical) {
		return false
	}
	for i := range value {
		left, right := value[i], canonical[i]
		if left >= 'A' && left <= 'Z' {
			left += 'a' - 'A'
		}
		if right >= 'A' && right <= 'Z' {
			right += 'a' - 'A'
		}
		if left != right {
			return false
		}
	}
	return true
}

// validDebianPackageName implements the Debian source/binary package-name
// grammar and the Center wire budget. Names are canonical lowercase ASCII,
// at least two bytes, begin with an alphanumeric byte, and otherwise contain
// only a-z, 0-9, '+', '-' or '.'. Invalid identities are rejected rather than
// normalized because changing one byte can select a different package.
func validDebianPackageName(value string) bool {
	if len(value) < 2 || len(value) > maxDPKGPackageName || !isLowerASCIIAlphaNumeric(value[0]) {
		return false
	}
	for i := range value {
		if isLowerASCIIAlphaNumeric(value[i]) {
			continue
		}
		switch value[i] {
		case '+', '-', '.':
		default:
			return false
		}
	}
	return true
}

func isLowerASCIIAlphaNumeric(value byte) bool {
	return value >= 'a' && value <= 'z' || value >= '0' && value <= '9'
}

// validDebianVersion implements the Debian package Version field grammar used
// by this collector and the Center. The last hyphen separates a non-native
// package revision; a colon is only allowed after a numeric, uint64-sized epoch.
// Invalid installed facts are omitted and revoke snapshot completeness instead
// of being normalized into a potentially different vulnerability identity.
func validDebianVersion(value string) bool {
	if len(value) == 0 || len(value) > maxDPKGVersion {
		return false
	}
	rest := value
	hasEpoch := false
	if colon := strings.IndexByte(value, ':'); colon >= 0 {
		epoch := value[:colon]
		if epoch == "" {
			return false
		}
		for i := range epoch {
			if epoch[i] < '0' || epoch[i] > '9' {
				return false
			}
		}
		if _, err := strconv.ParseUint(epoch, 10, 64); err != nil {
			return false
		}
		rest = value[colon+1:]
		hasEpoch = true
	}
	if rest == "" {
		return false
	}
	upstream := rest
	revision := ""
	if hyphen := strings.LastIndexByte(rest, '-'); hyphen >= 0 {
		upstream = rest[:hyphen]
		revision = rest[hyphen+1:]
		if revision == "" {
			return false
		}
	}
	if upstream == "" || upstream[0] < '0' || upstream[0] > '9' {
		return false
	}
	for i := range upstream {
		c := upstream[i]
		if isASCIIAlphaNumeric(c) {
			continue
		}
		switch c {
		case '.', '+', '-', '~':
		case ':':
			if !hasEpoch {
				return false
			}
		default:
			return false
		}
	}
	for i := range revision {
		c := revision[i]
		if isASCIIAlphaNumeric(c) {
			continue
		}
		switch c {
		case '.', '+', '~':
		default:
			return false
		}
	}
	return true
}

func isASCIIAlphaNumeric(value byte) bool {
	return value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z' ||
		value >= '0' && value <= '9'
}

// dpkgStatusInstalled parses the three words from dpkg's Status field:
// desired action, error flag, and current package state. Only the third word
// (the current state) decides whether the package's files are on disk; the
// desired action is ignored, so a held or pending-removal package whose state is
// still "installed" remains vulnerable until that state actually changes.
//
// A package's payload (its binaries and libraries) is present on disk in EVERY
// current state except two: "not-installed" (never unpacked) and "config-files"
// (payload removed, only conffiles remain). The in-between states — "unpacked",
// "half-configured", "half-installed", "triggers-awaited", "triggers-pending" —
// all leave the vulnerable files in place: "triggers-*" mean the package is fully
// installed and merely awaiting trigger processing, and the half-/unpacked states
// leave an interrupted install with the payload extracted. Treating those as
// "not installed" would silently drop a still-vulnerable package from the census
// while completeness stayed asserted (flush() takes the !installed path without
// revoking complete) — a false negative in the unsafe direction. So installed is
// the complement of the two payload-absent states.
func dpkgStatusInstalled(value string) (installed, valid bool) {
	parts := strings.Fields(value)
	if len(parts) != 3 || !oneOf(parts[0], "unknown", "install", "hold", "deinstall", "purge") ||
		!oneOf(parts[1], "ok", "reinstreq") ||
		!oneOf(parts[2], "not-installed", "config-files", "half-installed", "unpacked", "half-configured",
			"triggers-awaited", "triggers-pending", "installed") {
		return false, false
	}
	return parts[2] != "not-installed" && parts[2] != "config-files", true
}

func oneOf(value string, allowed ...string) bool {
	for _, candidate := range allowed {
		if value == candidate {
			return true
		}
	}
	return false
}

func sourcePackageIdentity(source string) (name, version string, ok bool) {
	source = strings.TrimSpace(source)
	if source == "" {
		return "", "", false
	}
	open := strings.IndexByte(source, '(')
	if open < 0 {
		if !validDebianPackageName(source) {
			return "", "", false
		}
		return source, "", true
	}
	if open == 0 || source[len(source)-1] != ')' || strings.Count(source, "(") != 1 || strings.Count(source, ")") != 1 {
		return "", "", false
	}
	name = strings.TrimSpace(source[:open])
	version = strings.TrimSpace(source[open+1 : len(source)-1])
	if !validDebianPackageName(name) || !validDebianVersion(version) {
		return "", "", false
	}
	return name, version, true
}

func snapshotDigest(snapshot Snapshot) (string, error) {
	b, err := json.Marshal(snapshot)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

func snapshotEvent(snapshot Snapshot, digest string) model.Event {
	return model.Event{
		Type:     model.EventVuln,
		Severity: model.SevInfo,
		Score:    0,
		Title:    "Software package inventory updated",
		Message:  fmt.Sprintf("Collected %d installed source packages for local vulnerability matching", len(snapshot.Packages)),
		TraceKey: "inventory:" + snapshot.Ecosystem,
		Data: map[string]any{
			"attack_type":    "package_inventory",
			"schema_version": 1,
			"ecosystem":      snapshot.Ecosystem,
			"os_id":          snapshot.OSID,
			"os_version":     snapshot.OSVersion,
			"packages":       snapshot.Packages,
			"package_count":  len(snapshot.Packages),
			"complete":       snapshot.Complete,
			"digest":         digest,
		},
	}
}
