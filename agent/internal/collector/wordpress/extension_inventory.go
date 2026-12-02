package wordpress

// extension_inventory.go inventories installed WordPress plugins and themes
// from the same on-disk headers WordPress uses. It reads at most the first 8 KiB
// of candidate metadata files, never executes PHP, never opens a database, and
// emits only filesystem-derived slugs plus version strings.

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
	wpHeaderBytes              = 8 << 10
	maxPluginEntriesPerSite    = 2048
	maxPluginFilesPerDirectory = 256
	maxThemeEntriesPerSite     = 1024
)

type wpOpenState uint8

type wpDirectoryEntry struct {
	name string
	mode os.FileMode
}

const (
	wpOpenOK wpOpenState = iota
	wpOpenMissing
	wpOpenUnsafe
)

// inventoryWordPressPlugins returns a filesystem census of regular plugins.
// WordPress itself discovers plugin headers in top-level PHP files and one level
// below wp-content/plugins; this function applies the same structural boundary.
// Any unreadable/ambiguous/versionless recognized plugin makes complete false,
// so Center can still add exact positive matches but cannot close old facts.
func inventoryWordPressPlugins(sites []Site, discoveryComplete bool) ([]cmsinventory.Component, bool) {
	components := make([]cmsinventory.Component, 0)
	complete := discoveryComplete
	seen := make(map[string]string)
	for _, site := range sites {
		entries, exists, dirComplete := readBoundedDirectory(site.Root, "wp-content/plugins", maxPluginEntriesPerSite)
		if !dirComplete {
			complete = false
		}
		if exists {
			for _, entry := range entries {
				if entry.mode&os.ModeSymlink != 0 {
					complete = false
					continue
				}
				entryRelative := filepath.ToSlash(filepath.Join("wp-content", "plugins", entry.name))
				switch {
				case entry.mode.IsRegular() && strings.EqualFold(filepath.Ext(entry.name), ".php"):
					slug, validSlug := canonicalWordPressSlug(strings.TrimSuffix(entry.name, filepath.Ext(entry.name)))
					name, version, state := readWordPressHeaders(site.Root, entryRelative, "Plugin Name", "Version")
					if state != wpOpenOK {
						complete = false
						continue
					}
					if name == "" {
						continue
					}
					if !validSlug || !appendWordPressExtension(&components, seen, site.Root, slug, version, "plugin") {
						complete = false
					}
				case entry.mode.IsDir():
					slug, validSlug := canonicalWordPressSlug(entry.name)
					versions, recognized, readable := pluginDirectoryVersions(site.Root, entryRelative)
					if !readable {
						complete = false
					}
					if !recognized {
						continue
					}
					if !validSlug || len(versions) != 1 {
						complete = false
						continue
					}
					for version := range versions {
						if !appendWordPressExtension(&components, seen, site.Root, slug, version, "plugin") {
							complete = false
						}
					}
				}
				if len(components) >= cmsinventory.MaxExtensionComponents {
					return components, false
				}
			}
		}
		if !inventoryWordPressMUPlugins(site, &components, seen) {
			complete = false
		}
		if len(components) >= cmsinventory.MaxExtensionComponents {
			return components, false
		}
	}
	return components, complete
}

// inventoryWordPressMUPlugins covers the PHP files WordPress auto-loads directly
// from wp-content/mu-plugins. Nested directories are not auto-loaded by core and
// therefore do not define an independently identifiable plugin package here.
func inventoryWordPressMUPlugins(site Site, components *[]cmsinventory.Component, seen map[string]string) bool {
	entries, exists, complete := readBoundedDirectory(site.Root, "wp-content/mu-plugins", maxPluginEntriesPerSite)
	if !exists {
		return complete
	}
	for _, entry := range entries {
		if entry.mode&os.ModeSymlink != 0 {
			complete = false
			continue
		}
		if !entry.mode.IsRegular() || !strings.EqualFold(filepath.Ext(entry.name), ".php") {
			continue
		}
		slug, validSlug := canonicalWordPressSlug(strings.TrimSuffix(entry.name, filepath.Ext(entry.name)))
		relative := filepath.ToSlash(filepath.Join("wp-content", "mu-plugins", entry.name))
		name, version, state := readWordPressHeaders(site.Root, relative, "Plugin Name", "Version")
		if state != wpOpenOK {
			complete = false
			continue
		}
		if name == "" {
			continue
		}
		if !validSlug || !appendWordPressExtension(components, seen, site.Root, slug, version, "plugin") {
			complete = false
		}
	}
	return complete
}

// pluginDirectoryVersions scans only direct PHP children. More than one header
// with the same version is harmless; conflicting versions are left ambiguous and
// make the containing ecosystem snapshot incomplete.
func pluginDirectoryVersions(siteRoot, relativeDir string) (map[string]struct{}, bool, bool) {
	entries, exists, complete := readBoundedDirectory(siteRoot, relativeDir, maxPluginFilesPerDirectory)
	if !exists {
		return nil, false, false
	}
	versions := make(map[string]struct{})
	recognized := false
	for _, entry := range entries {
		if entry.mode&os.ModeSymlink != 0 {
			complete = false
			continue
		}
		if !entry.mode.IsRegular() || !strings.EqualFold(filepath.Ext(entry.name), ".php") {
			continue
		}
		relative := filepath.ToSlash(filepath.Join(filepath.FromSlash(relativeDir), entry.name))
		name, version, state := readWordPressHeaders(siteRoot, relative, "Plugin Name", "Version")
		if state != wpOpenOK {
			complete = false
			continue
		}
		if name == "" {
			continue
		}
		recognized = true
		version = strings.TrimSpace(version)
		if version == "" || len(version) > cmsinventory.MaxVersionBytes || strings.ContainsAny(version, "\x00\r\n") {
			complete = false
			continue
		}
		versions[version] = struct{}{}
	}
	return versions, recognized, complete
}

// inventoryWordPressThemes reads the standard style.css header of each direct
// child theme directory. Broken directories without a Theme Name header are not
// WordPress themes; a recognized theme without a usable Version is incomplete.
func inventoryWordPressThemes(sites []Site, discoveryComplete bool) ([]cmsinventory.Component, bool) {
	components := make([]cmsinventory.Component, 0)
	complete := discoveryComplete
	seen := make(map[string]string)
	for _, site := range sites {
		entries, exists, dirComplete := readBoundedDirectory(site.Root, "wp-content/themes", maxThemeEntriesPerSite)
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
			slug, validSlug := canonicalWordPressSlug(entry.name)
			relative := filepath.ToSlash(filepath.Join("wp-content", "themes", entry.name, "style.css"))
			name, version, state := readWordPressHeaders(site.Root, relative, "Theme Name", "Version")
			if state != wpOpenOK {
				// A directory without style.css is not a registered theme. Unsafe
				// or unreadable metadata means the census is partial.
				if state != wpOpenMissing {
					complete = false
				}
				continue
			}
			if name == "" {
				continue
			}
			if !validSlug || !appendWordPressExtension(&components, seen, site.Root, slug, version, "theme") {
				complete = false
			}
			if len(components) >= cmsinventory.MaxExtensionComponents {
				return components, false
			}
		}
	}
	return components, complete
}

func appendWordPressExtension(components *[]cmsinventory.Component, seen map[string]string, siteRoot, slug, version, kind string) bool {
	version = strings.TrimSpace(version)
	component := cmsinventory.Component{
		Name: slug, Version: version, Kind: kind, InstanceKey: siteRoot, SiteRoot: siteRoot,
	}
	if !cmsinventory.ValidComponent(component) {
		return false
	}
	key := siteRoot + "\x00" + slug
	if existing, duplicate := seen[key]; duplicate {
		return existing == version
	}
	if len(*components) >= cmsinventory.MaxExtensionComponents {
		return false
	}
	seen[key] = version
	*components = append(*components, component)
	return true
}

func canonicalWordPressSlug(value string) (string, bool) {
	value = strings.ToLower(strings.TrimSpace(value))
	return value, cmsinventory.ValidCMSComponentSlug(value)
}

// readBoundedDirectory uses a directory FD and reads at most limit+1 direct
// entries. Lstat/fstat identity comparison prevents a path swap from turning a
// metadata scan into traversal through an attacker-controlled symlink.
func readBoundedDirectory(root, relative string, limit int) ([]wpDirectoryEntry, bool, bool) {
	f, state := openWordPressDirectory(root, relative)
	if state == wpOpenMissing {
		return nil, false, true
	}
	if state != wpOpenOK {
		return nil, true, false
	}
	defer func() { _ = f.Close() }()
	rawEntries, readErr := f.ReadDir(limit + 1)
	complete := readErr == nil || errors.Is(readErr, io.EOF)
	if len(rawEntries) > limit {
		rawEntries = rawEntries[:limit]
		complete = false
	}
	entries := make([]wpDirectoryEntry, 0, len(rawEntries))
	for _, entry := range rawEntries {
		info, err := entry.Info()
		if err != nil {
			complete = false
			continue
		}
		entries = append(entries, wpDirectoryEntry{name: entry.Name(), mode: info.Mode()})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].name < entries[j].name })
	return entries, true, complete
}

// readWordPressHeaders mirrors get_file_data's security-relevant contract: only
// the first 8 KiB, one header per line, with comment-prefix characters ignored.
func readWordPressHeaders(root, relative, nameHeader, versionHeader string) (string, string, wpOpenState) {
	f, state := openWordPressMetadata(root, relative)
	if state != wpOpenOK {
		return "", "", state
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, wpHeaderBytes))
	if err != nil {
		return "", "", wpOpenUnsafe
	}
	return wordPressHeaderValue(b, nameHeader), wordPressHeaderValue(b, versionHeader), wpOpenOK
}

func wordpressRelativeParts(relative string) ([]string, bool) {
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

func wordPressHeaderValue(data []byte, header string) string {
	want := strings.ToLower(header) + ":"
	for _, line := range strings.Split(strings.ReplaceAll(string(data), "\r", "\n"), "\n") {
		line = strings.TrimLeft(line, " \t/*#@")
		if len(line) < len(want) || strings.ToLower(line[:len(want)]) != want {
			continue
		}
		value := strings.TrimSpace(line[len(want):])
		value = strings.TrimSpace(strings.TrimSuffix(value, "*/"))
		if strings.ContainsRune(value, '\x00') {
			return ""
		}
		return value
	}
	return ""
}
