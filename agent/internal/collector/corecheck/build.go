package corecheck

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
)

const defaultMaxReleaseEntries = defaultMaxFiles * 4

// BuildManifest hashes a trusted, already-extracted release tree. It applies the
// same compiled scope and bounds as runtime verification, rejects symlinks and
// never includes mutable CMS data or credentials.
func BuildManifest(scope Scope, version, sourceRoot string) (Manifest, error) {
	if err := validateToken(scope.Product); err != nil {
		return Manifest{}, errors.New("corecheck: invalid product")
	}
	if err := validateToken(version); err != nil {
		return Manifest{}, errors.New("corecheck: invalid version")
	}
	cleanScope, err := normalizeScope(scope)
	if err != nil {
		return Manifest{}, err
	}
	if sourceRoot == "" || !filepath.IsAbs(sourceRoot) {
		return Manifest{}, errors.New("corecheck: release root must be absolute")
	}
	root := filepath.Clean(sourceRoot)
	rootInfo, err := os.Lstat(root)
	if err != nil || !rootInfo.IsDir() {
		return Manifest{}, errors.New("corecheck: release root missing or unsafe")
	}
	files := make([]FileDigest, 0)
	visited := 0
	for _, exactRoot := range cleanScope.ExactRoots {
		fullRoot := filepath.Join(root, filepath.FromSlash(exactRoot))
		info, err := os.Lstat(fullRoot)
		if err != nil || !info.IsDir() {
			return Manifest{}, errors.New("corecheck: exact release root missing or unsafe")
		}
		err = filepath.WalkDir(fullRoot, func(filename string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return errors.New("corecheck: release tree unreadable")
			}
			if filename == fullRoot || entry.IsDir() {
				if filename != fullRoot {
					visited++
					if visited > defaultMaxReleaseEntries {
						return errors.New("corecheck: release tree exceeds entry bound")
					}
				}
				return nil
			}
			visited++
			if visited > defaultMaxReleaseEntries {
				return errors.New("corecheck: release tree exceeds entry bound")
			}
			if entry.Type()&os.ModeSymlink != 0 || !entry.Type().IsRegular() {
				return errors.New("corecheck: release tree contains non-regular file")
			}
			if len(files) >= defaultMaxFiles {
				return errors.New("corecheck: release tree exceeds file bound")
			}
			rel, err := filepath.Rel(root, filename)
			if err != nil {
				return errors.New("corecheck: release path resolution failed")
			}
			rel = filepath.ToSlash(rel)
			if normalized, ok := normalizeRelative(rel); !ok || normalized != rel {
				return errors.New("corecheck: release path resolution failed")
			}
			digest, state := inspectExpectedFile(root, rel, defaultMaxFileBytes)
			if state != expectedOpen {
				return errors.New("corecheck: release file unreadable or oversized")
			}
			files = append(files, FileDigest{Path: rel, SHA256: digest})
			return nil
		})
		if err != nil {
			return Manifest{}, err
		}
	}
	for _, rootFile := range cleanScope.RootFiles {
		filename := filepath.Join(root, filepath.FromSlash(rootFile))
		info, err := os.Lstat(filename)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil || !info.Mode().IsRegular() {
			return Manifest{}, errors.New("corecheck: release root file is unsafe")
		}
		digest, state := inspectExpectedFile(root, rootFile, defaultMaxFileBytes)
		if state != expectedOpen {
			return Manifest{}, errors.New("corecheck: release root file unreadable or oversized")
		}
		files = append(files, FileDigest{Path: rootFile, SHA256: digest})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	manifest := Manifest{Schema: SchemaV1, Product: scope.Product, Version: version, Files: files}
	if _, err := validateManifest(manifest, cleanScope, version, defaultMaxFiles); err != nil {
		return Manifest{}, err
	}
	if _, err := EncodeManifest(manifest); err != nil {
		return Manifest{}, err
	}
	endInfo, err := os.Lstat(root)
	if err != nil || !os.SameFile(rootInfo, endInfo) {
		return Manifest{}, errors.New("corecheck: release root changed during build")
	}
	return manifest, nil
}

// EncodeManifest emits the canonical human-reviewable representation used by
// coremanifest and enforces the same byte ceiling as the runtime verifier.
func EncodeManifest(manifest Manifest) ([]byte, error) {
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, errors.New("corecheck: manifest encoding failed")
	}
	data = append(data, '\n')
	if len(data) > defaultMaxManifestBytes {
		return nil, errors.New("corecheck: manifest exceeds size bound")
	}
	return data, nil
}
