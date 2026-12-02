package cmsdbaudit

import (
	"errors"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxCredentialBytes = 16 << 10
	maxAccounts        = 256
	maxActivePlugins   = 512
	maxPluginOption    = 64 << 10
	maxSnapshotBytes   = 1 << 20
	// maxSiteRootBytes bounds the configured site root, which every event
	// carries in Entities["file"] and TraceKey ("cmsdb:<cms>:<root>:..."). The
	// Center indexes TraceKey in the B-tree ix_events_trace, which rejects an
	// incompressible key of about 2.7 KB with SQLSTATE 54000 — a deterministic
	// insert failure the Worker redelivers forever. 1 KiB plus the 512-byte
	// plugin path keeps the longest trace key near 1.6 KB, and matches the CMS
	// inventory instance-key bound for the same site identity.
	maxSiteRootBytes = 1 << 10
)

var (
	errInvalidCredential = errors.New("cms database audit credential is invalid")
	errInvalidSnapshot   = errors.New("cms database audit result is invalid")
	errDatabaseAudit     = errors.New("cms database audit dependency failed")
)

type target struct {
	CMS                   string
	SiteRoot              string
	Socket                string
	Database              string
	Username              string
	Password              string
	TablePrefix           string
	ExpectedAdmins        []string
	ExpectedActivePlugins []string
}

type account struct {
	ID      int64
	Name    string
	Role    string
	Enabled bool
}

type snapshot struct {
	Accounts      []account
	ActivePlugins []string
}

func validateAndFreezeTarget(in target) (target, error) {
	if in.CMS != "wordpress" && in.CMS != "eyoucms" {
		return target{}, errInvalidCredential
	}
	if !canonicalAbsolutePath(in.SiteRoot) || !safeText(in.SiteRoot, maxSiteRootBytes) ||
		!canonicalAbsolutePath(in.Socket) ||
		!safeText(in.Database, 128) || !safeText(in.Username, 128) ||
		len(in.Password) == 0 || len(in.Password) > 4096 || strings.ContainsRune(in.Password, 0) ||
		!validTablePrefix(in.TablePrefix) {
		return target{}, errInvalidCredential
	}
	admins, ok := freezeUniqueStrings(in.ExpectedAdmins, maxAccounts, 256, validAccountName)
	if !ok {
		return target{}, errInvalidCredential
	}
	plugins, ok := freezeUniqueStrings(in.ExpectedActivePlugins, maxActivePlugins, 512, validPluginPath)
	if !ok || (in.CMS != "wordpress" && len(plugins) != 0) {
		return target{}, errInvalidCredential
	}
	out := in
	out.ExpectedAdmins = admins
	out.ExpectedActivePlugins = plugins
	return out, nil
}

func validateAndFreezeSnapshot(in snapshot) (snapshot, error) {
	if len(in.Accounts) > maxAccounts || len(in.ActivePlugins) > maxActivePlugins {
		return snapshot{}, errInvalidSnapshot
	}
	out := snapshot{
		Accounts:      make([]account, len(in.Accounts)),
		ActivePlugins: append([]string(nil), in.ActivePlugins...),
	}
	seenIDs := make(map[int64]struct{}, len(in.Accounts))
	seenNames := make(map[string]struct{}, len(in.Accounts))
	cost := 0
	for i, item := range in.Accounts {
		if item.ID <= 0 || !validAccountName(item.Name) || !validRole(item.Role) {
			return snapshot{}, errInvalidSnapshot
		}
		if _, exists := seenIDs[item.ID]; exists {
			return snapshot{}, errInvalidSnapshot
		}
		if _, exists := seenNames[item.Name]; exists {
			return snapshot{}, errInvalidSnapshot
		}
		seenIDs[item.ID] = struct{}{}
		seenNames[item.Name] = struct{}{}
		cost += len(item.Name) + len(item.Role) + 32
		out.Accounts[i] = item
	}
	seenPlugins := make(map[string]struct{}, len(in.ActivePlugins))
	for _, plugin := range in.ActivePlugins {
		if !validPluginPath(plugin) {
			return snapshot{}, errInvalidSnapshot
		}
		if _, exists := seenPlugins[plugin]; exists {
			return snapshot{}, errInvalidSnapshot
		}
		seenPlugins[plugin] = struct{}{}
		cost += len(plugin) + 16
	}
	if cost > maxSnapshotBytes {
		return snapshot{}, errInvalidSnapshot
	}
	sort.Slice(out.Accounts, func(i, j int) bool { return out.Accounts[i].ID < out.Accounts[j].ID })
	sort.Strings(out.ActivePlugins)
	return out, nil
}

func safeText(value string, max int) bool {
	if value == "" || len(value) > max || !utf8.ValidString(value) || strings.TrimSpace(value) != value {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func validAccountName(value string) bool { return safeText(value, 256) }

func validRole(value string) bool {
	if value == "administrator" || value == "super_admin" {
		return true
	}
	if !strings.HasPrefix(value, "role:") {
		return false
	}
	n, err := strconv.ParseInt(strings.TrimPrefix(value, "role:"), 10, 32)
	return err == nil && n >= 0
}

func validTablePrefix(value string) bool {
	if value == "" || len(value) > 64 {
		return false
	}
	for i := 0; i < len(value); i++ {
		b := value[i]
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') ||
			(b >= '0' && b <= '9') || b == '_' {
			continue
		}
		return false
	}
	return true
}

func validPluginPath(value string) bool {
	if !safeText(value, 512) || strings.Contains(value, "\\") || path.IsAbs(value) || path.Clean(value) != value {
		return false
	}
	for _, part := range strings.Split(value, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

func freezeUniqueStrings(values []string, maxItems, maxBytes int, valid func(string) bool) ([]string, bool) {
	if len(values) > maxItems {
		return nil, false
	}
	out := append([]string(nil), values...)
	seen := make(map[string]struct{}, len(out))
	for _, value := range out {
		if len(value) > maxBytes || !valid(value) {
			return nil, false
		}
		if _, exists := seen[value]; exists {
			return nil, false
		}
		seen[value] = struct{}{}
	}
	sort.Strings(out)
	return out, true
}

func canonicalAbsolutePath(value string) bool {
	if value == "" {
		return false
	}
	return (filepath.IsAbs(value) && filepath.Clean(value) == value) ||
		(path.IsAbs(value) && path.Clean(value) == value)
}
