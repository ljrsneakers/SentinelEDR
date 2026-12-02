// Package corecheck verifies CMS core files against a local, versioned SHA-256
// manifest. It never contacts a network service and never emits file content or
// digest bytes. Callers define a fixed product scope, so a manifest cannot make
// the agent read credential files outside the CMS core surface.
package corecheck

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

const (
	SchemaV1                = "sentineledr-core-checksum-v1"
	defaultMaxManifestBytes = 8 << 20
	defaultMaxFileBytes     = 32 << 20
	defaultMaxFiles         = 20_000
	defaultMaxIssues        = 64
)

// FileDigest is one canonical release file. Path always uses slash separators
// and is relative to the CMS installation root.
type FileDigest struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// Manifest is the operator-supplied, per-product/per-version release fact set.
// Arrays are used instead of a JSON object so duplicate paths can be rejected.
type Manifest struct {
	Schema  string       `json:"schema"`
	Product string       `json:"product"`
	Version string       `json:"version"`
	Files   []FileDigest `json:"files"`
}

// Scope is compiled into a collector. ExactRoots are release-owned directories
// where unlisted files are also findings. RootFiles is the only set of files a
// manifest may request outside those directories.
type Scope struct {
	Product    string
	ExactRoots []string
	RootFiles  []string
}

type IssueKind string

const (
	IssueMissing    IssueKind = "missing"
	IssueModified   IssueKind = "modified"
	IssueUnexpected IssueKind = "unexpected"
	IssueNonRegular IssueKind = "non_regular"
)

// Issue contains metadata only. It deliberately excludes expected and observed
// hashes so events cannot become a content fingerprint side channel.
type Issue struct {
	Kind IssueKind
	Path string
}

type Result struct {
	Issues    []Issue
	Checked   int
	Truncated bool
}

type expectedFileState uint8

const (
	expectedUnknown expectedFileState = iota
	expectedOpen
	expectedMissing
	expectedNonRegular
	expectedOversized
)

// Verifier is immutable after construction and safe for concurrent use.
type Verifier struct {
	dir              string
	maxManifestBytes int64
	maxFileBytes     int64
	maxFiles         int
	maxIssues        int
}

func New(dir string) *Verifier {
	return &Verifier{
		dir:              filepath.Clean(strings.TrimSpace(dir)),
		maxManifestBytes: defaultMaxManifestBytes,
		maxFileBytes:     defaultMaxFileBytes,
		maxFiles:         defaultMaxFiles,
		maxIssues:        defaultMaxIssues,
	}
}

// Verify loads <dir>/<product>/<version>.json and checks one installation. found
// is false when no manifest exists; that is a coverage gap, not a compromise.
func (v *Verifier) Verify(scope Scope, version, installRoot string) (result Result, found bool, err error) {
	if v == nil || strings.TrimSpace(v.dir) == "" || v.dir == "." {
		return Result{}, false, nil
	}
	if !filepath.IsAbs(v.dir) || strings.TrimSpace(installRoot) == "" || !filepath.IsAbs(installRoot) {
		return Result{}, false, errors.New("corecheck: manifest and installation paths must be absolute")
	}
	if err := validateToken(scope.Product); err != nil {
		return Result{}, false, errors.New("corecheck: invalid product")
	}
	if err := validateToken(version); err != nil {
		return Result{}, false, nil
	}
	cleanScope, err := normalizeScope(scope)
	if err != nil {
		return Result{}, false, err
	}
	manifestPath := filepath.Join(v.dir, scope.Product, version+".json")
	manifest, found, err := v.loadManifest(manifestPath)
	if err != nil || !found {
		return Result{}, found, err
	}
	files, err := validateManifest(manifest, cleanScope, version, v.maxFiles)
	if err != nil {
		return Result{}, true, err
	}
	return v.verifyFiles(filepath.Clean(installRoot), cleanScope, files), true, nil
}

func (v *Verifier) loadManifest(filename string) (Manifest, bool, error) {
	f, err := openReadOnly(filename)
	if err != nil {
		if os.IsNotExist(err) {
			return Manifest{}, false, nil
		}
		return Manifest{}, false, errors.New("corecheck: manifest open failed")
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !trustedManifest(info) {
		return Manifest{}, true, errors.New("corecheck: manifest is not a trusted regular file")
	}
	if info.Size() <= 0 || info.Size() > v.maxManifestBytes {
		return Manifest{}, true, errors.New("corecheck: manifest size is outside bounds")
	}

	limited := &io.LimitedReader{R: bufio.NewReader(f), N: v.maxManifestBytes + 1}
	dec := json.NewDecoder(limited)
	dec.DisallowUnknownFields()
	var manifest Manifest
	if err := dec.Decode(&manifest); err != nil {
		return Manifest{}, true, errors.New("corecheck: invalid manifest JSON")
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return Manifest{}, true, errors.New("corecheck: trailing manifest data")
	}
	if limited.N <= 0 {
		return Manifest{}, true, errors.New("corecheck: manifest exceeds size bound")
	}
	return manifest, true, nil
}

func (v *Verifier) verifyFiles(root string, scope Scope, files []FileDigest) Result {
	result := Result{Issues: make([]Issue, 0)}
	expected := make(map[string]string, len(files))
	unsafeRoots := make(map[string]bool, len(scope.ExactRoots))
	for _, exactRoot := range scope.ExactRoots {
		info, err := os.Lstat(filepath.Join(root, filepath.FromSlash(exactRoot)))
		switch {
		case err == nil && !info.IsDir():
			unsafeRoots[exactRoot] = true
			result.add(v.maxIssues, Issue{Kind: IssueNonRegular, Path: exactRoot})
		case err != nil && !os.IsNotExist(err):
			// An unreadable root is unknown. Do not descend or turn it into a
			// deletion storm, and do not follow a potentially hostile indirection.
			unsafeRoots[exactRoot] = true
		}
	}
	for _, file := range files {
		expected[file.Path] = file.SHA256
		if insideUnsafeRoot(file.Path, unsafeRoots) {
			continue
		}
		actual, state := inspectExpectedFile(root, file.Path, v.maxFileBytes)
		switch state {
		case expectedNonRegular:
			result.add(v.maxIssues, Issue{Kind: IssueNonRegular, Path: file.Path})
		case expectedOversized:
			result.add(v.maxIssues, Issue{Kind: IssueModified, Path: file.Path})
		case expectedOpen:
			result.Checked++
			if actual != file.SHA256 {
				result.add(v.maxIssues, Issue{Kind: IssueModified, Path: file.Path})
			}
		case expectedMissing:
			result.add(v.maxIssues, Issue{Kind: IssueMissing, Path: file.Path})
		case expectedUnknown:
			// Permission and transient I/O errors are unknown, not evidence of tamper.
			continue
		}
	}

	remaining := v.maxFiles
	for _, exactRoot := range scope.ExactRoots {
		if unsafeRoots[exactRoot] {
			continue
		}
		used, truncated := walkExactFiles(root, exactRoot, remaining, func(rel string) {
			if _, ok := expected[rel]; !ok {
				result.add(v.maxIssues, Issue{Kind: IssueUnexpected, Path: rel})
			}
		})
		remaining -= used
		if truncated {
			result.Truncated = true
			break
		}
	}
	sort.Slice(result.Issues, func(i, j int) bool {
		if result.Issues[i].Path == result.Issues[j].Path {
			return result.Issues[i].Kind < result.Issues[j].Kind
		}
		return result.Issues[i].Path < result.Issues[j].Path
	})
	return result
}

func inspectExpectedFile(root, relative string, maxBytes int64) (string, expectedFileState) {
	f, state := openExpectedFile(root, relative)
	if state != expectedOpen {
		return "", state
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return "", expectedUnknown
	}
	if !info.Mode().IsRegular() {
		return "", expectedNonRegular
	}
	if info.Size() > maxBytes {
		return "", expectedOversized
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxBytes+1))
	if err != nil || n > maxBytes {
		return "", expectedUnknown
	}
	return hex.EncodeToString(h.Sum(nil)), expectedOpen
}

func insideUnsafeRoot(filename string, unsafe map[string]bool) bool {
	for root := range unsafe {
		if filename == root || strings.HasPrefix(filename, root+"/") {
			return true
		}
	}
	return false
}

func (r *Result) add(limit int, issue Issue) {
	if len(r.Issues) >= limit {
		r.Truncated = true
		return
	}
	r.Issues = append(r.Issues, issue)
}

func normalizeScope(scope Scope) (Scope, error) {
	clean := Scope{Product: scope.Product}
	seenRoots := make(map[string]struct{}, len(scope.ExactRoots))
	for _, root := range scope.ExactRoots {
		normalized, ok := normalizeRelative(root)
		if !ok || strings.Contains(normalized, "/") {
			return Scope{}, errors.New("corecheck: invalid exact root")
		}
		if _, exists := seenRoots[normalized]; exists {
			return Scope{}, errors.New("corecheck: duplicate exact root")
		}
		seenRoots[normalized] = struct{}{}
		clean.ExactRoots = append(clean.ExactRoots, normalized)
	}
	seenFiles := make(map[string]struct{}, len(scope.RootFiles))
	for _, file := range scope.RootFiles {
		normalized, ok := normalizeRelative(file)
		if !ok || strings.Contains(normalized, "/") {
			return Scope{}, errors.New("corecheck: invalid allowed root file")
		}
		if _, exists := seenFiles[normalized]; exists {
			return Scope{}, errors.New("corecheck: duplicate allowed root file")
		}
		seenFiles[normalized] = struct{}{}
		clean.RootFiles = append(clean.RootFiles, normalized)
	}
	sort.Strings(clean.ExactRoots)
	sort.Strings(clean.RootFiles)
	if len(clean.ExactRoots) == 0 && len(clean.RootFiles) == 0 {
		return Scope{}, errors.New("corecheck: empty scope")
	}
	return clean, nil
}

func validateManifest(manifest Manifest, scope Scope, version string, maxFiles int) ([]FileDigest, error) {
	if manifest.Schema != SchemaV1 || manifest.Product != scope.Product || manifest.Version != version {
		return nil, errors.New("corecheck: manifest identity mismatch")
	}
	if len(manifest.Files) == 0 || len(manifest.Files) > maxFiles {
		return nil, errors.New("corecheck: manifest file count is outside bounds")
	}
	rootFiles := make(map[string]struct{}, len(scope.RootFiles))
	for _, file := range scope.RootFiles {
		rootFiles[file] = struct{}{}
	}
	rootCoverage := make(map[string]bool, len(scope.ExactRoots))
	seen := make(map[string]struct{}, len(manifest.Files))
	files := make([]FileDigest, 0, len(manifest.Files))
	for i, file := range manifest.Files {
		normalized, ok := normalizeRelative(file.Path)
		if !ok {
			return nil, fmt.Errorf("corecheck: invalid file path at index %d", i)
		}
		allowed := false
		for _, root := range scope.ExactRoots {
			if normalized == root || strings.HasPrefix(normalized, root+"/") {
				allowed = normalized != root
				rootCoverage[root] = rootCoverage[root] || allowed
				break
			}
		}
		if !allowed {
			_, allowed = rootFiles[normalized]
		}
		if !allowed {
			return nil, fmt.Errorf("corecheck: file outside scope at index %d", i)
		}
		if _, exists := seen[normalized]; exists {
			return nil, fmt.Errorf("corecheck: duplicate file at index %d", i)
		}
		digest := strings.ToLower(strings.TrimSpace(file.SHA256))
		if len(digest) != sha256.Size*2 {
			return nil, fmt.Errorf("corecheck: invalid digest at index %d", i)
		}
		if _, err := hex.DecodeString(digest); err != nil {
			return nil, fmt.Errorf("corecheck: invalid digest at index %d", i)
		}
		seen[normalized] = struct{}{}
		files = append(files, FileDigest{Path: normalized, SHA256: digest})
	}
	for _, root := range scope.ExactRoots {
		if !rootCoverage[root] {
			return nil, errors.New("corecheck: manifest does not cover every exact root")
		}
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	return files, nil
}

func normalizeRelative(value string) (string, bool) {
	value = strings.TrimSpace(value)
	if value == "" || strings.Contains(value, "\\") || strings.ContainsRune(value, 0) {
		return "", false
	}
	clean := path.Clean(value)
	if clean == "." || clean != value || path.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", false
	}
	return clean, true
}

func validateToken(value string) error {
	if value == "" || value == "." || value == ".." || len(value) > 64 {
		return errors.New("invalid token")
	}
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || strings.ContainsRune("._+-", r) {
			continue
		}
		return errors.New("invalid token")
	}
	return nil
}
