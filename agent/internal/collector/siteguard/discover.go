package siteguard

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
)

// discoverSites is the frozen entry point of site discovery.
//
// It scans the configured nginx and apache per-site vhost directories, then
// falls back to BaoTa-style web roots, collapses http+https twins, resolves
// docroot ownership (Linux only, best-effort) and finally returns a
// deterministic, capped slice of Sites. It never panics: every filesystem or
// parse error simply skips the offending entry, so a non-web or non-Linux host
// degrades cleanly to an empty result.
func discoverSites(cfg Config, log *slog.Logger) []Site {
	// log may legitimately be nil (e.g. from unit tests); it is reserved for
	// future diagnostics and must never be dereferenced here.
	_ = log

	var sites []Site

	// 1. nginx per-site vhosts.
	sites = append(sites, disCollectVhosts(cfg.NginxVhostDirs, "nginx", parseNginxVhost)...)
	// 2. apache per-site vhosts.
	sites = append(sites, disCollectVhosts(cfg.ApacheVhostDirs, "apache", parseApacheVhost)...)

	// 3. Fallback discovery over web roots. A docroot already claimed by a
	//    vhost must NOT be re-added as a phantom "root" twin, so remember the
	//    set of vhost docroots first.
	covered := make(map[string]bool, len(sites))
	for _, s := range sites {
		covered[s.DocRoot] = true
	}
	sites = append(sites, disFallbackRoots(cfg.Roots, covered)...)

	// 4./5. Collapse identical (Domain, DocRoot) pairs and resolve ownership.
	sites = disMergeAndOwn(sites)

	// 6. Deterministic order + cap.
	sgSortSites(sites)
	if cfg.MaxSites > 0 && len(sites) > cfg.MaxSites {
		sites = sites[:cfg.MaxSites]
	}
	return sites
}

// disCollectVhosts reads every "*.conf" file in each of dirs, parses it with
// the supplied vhost parser and turns each usable vhSite into a Site tagged
// with source. Any unreadable directory or file is skipped silently.
func disCollectVhosts(dirs []string, source string, parse func(content string) []vhSite) []Site {
	var sites []Site
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue // unreadable dir -> nothing to contribute
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			name := e.Name()
			if !strings.HasSuffix(name, ".conf") {
				continue
			}
			content, ok := disReadCapped(filepath.Join(dir, name))
			if !ok {
				continue
			}
			for _, vh := range parse(content) {
				if s, ok := disSiteFromVhost(vh, source); ok {
					sites = append(sites, s)
				}
			}
		}
	}
	return sites
}

// disReadCapped opens path (FIFO-safe: sgOpenRegularFile never blocks on a
// special file and rejects any non-regular target) and reads at most
// sgMaxVhostBytes bytes. It returns (content, true) on success or ("", false) on
// any error.
func disReadCapped(path string) (string, bool) {
	f, err := sgOpenRegularFile(path)
	if err != nil {
		return "", false
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, sgMaxVhostBytes))
	if err != nil {
		return "", false
	}
	return string(b), true
}

// disSiteFromVhost converts a parsed vhSite into a Site. A vhSite with no root
// gives us nothing to isolate, so it is rejected (ok == false). Domain is the
// first server name that is both non-empty and not the nginx catch-all "_". A
// vhost that resolves to no tenant domain is likewise rejected (see below).
func disSiteFromVhost(vh vhSite, source string) (Site, bool) {
	if vh.Root == "" {
		return Site{}, false
	}
	domain := ""
	for _, sn := range vh.ServerNames {
		if sn != "" && sn != "_" {
			domain = sn
			break
		}
	}
	// A vhost with no tenant domain is a default/catch-all server block: nginx's
	// `server_name _;` (or a nameless block) that BaoTa/aaPanel ships as
	// 0.default.conf pointing at the root-owned nginx install tree
	// (/www/server/nginx/html). That is host infrastructure, not a tenant, so
	// admitting it raises a spurious docroot_owner_root on nginx's own directory
	// and pollutes the site census. A genuine web-root site that merely lacks a
	// vhost name is still recovered by disFallbackRoots under its directory name.
	if domain == "" {
		return Site{}, false
	}
	return Site{
		Domain:      domain,
		DocRoot:     filepath.Clean(vh.Root),
		Source:      source,
		ListenPorts: vh.Listen,
		PHPVersion:  disPHPFromSocket(vh.PHPSocket),
	}, true
}

// disFallbackRoots enumerates each web root and, for every visible
// subdirectory (BaoTa convention "/www/wwwroot/<domain>"), emits a "root"
// Site — unless that docroot is already covered by a vhost (either exactly, or
// as the parent of a vhost run-directory docroot; see disCovered). Hidden
// entries (name starting with ".") are ignored.
func disFallbackRoots(roots []string, covered map[string]bool) []Site {
	var sites []Site
	for _, root := range roots {
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			name := e.Name()
			if strings.HasPrefix(name, ".") {
				continue
			}
			candidate := filepath.Join(root, name) // already cleaned by Join
			if disCovered(covered, candidate) {
				continue // do not shadow a real vhost (or its run-directory parent)
			}
			sites = append(sites, Site{
				Domain:  name,
				DocRoot: candidate,
				Source:  "root",
			})
		}
	}
	return sites
}

// disCovered reports whether candidate is already accounted for by a vhost
// docroot. It matches not only an exact vhost docroot but also the case where a
// vhost docroot lives INSIDE candidate's tree — the BaoTa "运行目录"/run-directory
// layout (and any Laravel/ThinkPHP/Symfony `root .../public;`), where the vhost
// roots at /www/wwwroot/<domain>/public and the intermediate site dir
// /www/wwwroot/<domain> would otherwise be synthesized as a phantom "root" twin
// of a tenant that is already fully discovered. Suppressing that phantom removes
// a spurious HIGH nested_docroot (the tenant reported as nested under itself) and
// the matching no_user_separation false positive it triggers.
func disCovered(covered map[string]bool, candidate string) bool {
	if covered[candidate] {
		return true // exact vhost-docroot twin
	}
	for cp := range covered {
		if sgWithin(candidate, cp) {
			return true // candidate is an ancestor of a vhost docroot (run dir)
		}
	}
	return false
}

// disMergeAndOwn collapses sites sharing the SAME Domain AND DocRoot into one
// (unioning listen ports, keeping the first non-empty PHP version / source),
// then resolves docroot ownership best-effort. Sites that merely share a
// docroot under DIFFERENT domains are deliberately kept apart.
func disMergeAndOwn(sites []Site) []Site {
	merged := disMerge(sites)
	for i := range merged {
		info, err := os.Stat(merged[i].DocRoot)
		if err != nil {
			continue // missing docroot -> leave owner unresolved, keep the site
		}
		if uid, _, ok := sgStatOwner(info); ok {
			merged[i].UID = uid
			merged[i].SystemUser = sgUserName(uid)
		}
	}
	return merged
}

// disMerge collapses duplicate (Domain, DocRoot) entries. The de-dup key is
// Domain + NUL + DocRoot so that different domains sharing one docroot stay
// separate. First-seen order is preserved for stable results.
func disMerge(sites []Site) []Site {
	type acc struct {
		site  Site
		ports []int
		seen  map[int]bool
	}
	order := make([]string, 0, len(sites))
	byKey := make(map[string]*acc, len(sites))

	addPorts := func(a *acc, ports []int) {
		for _, p := range ports {
			if !a.seen[p] {
				a.seen[p] = true
				a.ports = append(a.ports, p)
			}
		}
	}

	for _, s := range sites {
		key := s.Domain + "\x00" + s.DocRoot
		a, ok := byKey[key]
		if !ok {
			a = &acc{site: s, seen: make(map[int]bool)}
			addPorts(a, s.ListenPorts)
			byKey[key] = a
			order = append(order, key)
			continue
		}
		// Merge into the existing accumulator.
		addPorts(a, s.ListenPorts)
		if a.site.PHPVersion == "" && s.PHPVersion != "" {
			a.site.PHPVersion = s.PHPVersion
		}
		if a.site.Source == "" && s.Source != "" {
			a.site.Source = s.Source
		}
	}

	out := make([]Site, 0, len(order))
	for _, key := range order {
		a := byKey[key]
		a.site.ListenPorts = a.ports // may be nil when no ports were seen
		out = append(out, a.site)
	}
	return out
}

// disPHPFromSocket best-effort extracts a PHP version from a fastcgi socket
// path such as "/tmp/php-cgi-74.sock", "php-fpm-80.sock" or
// "/run/php/php7.4-fpm.sock". Two bare digits like "74" normalise to "7.4";
// an already dotted token like "7.4" is kept as-is. Anything unparseable
// yields "". This is purely cosmetic.
func disPHPFromSocket(socket string) string {
	if socket == "" {
		return ""
	}
	s := strings.ToLower(socket)

	// Prefer digits that follow a "php" marker; otherwise scan the whole string.
	start := 0
	if i := strings.Index(s, "php"); i >= 0 {
		start = i + len("php")
	}

	// Locate the first digit at/after start.
	i := start
	for i < len(s) && !disIsDigit(s[i]) {
		i++
	}
	if i >= len(s) {
		return ""
	}

	// Consume a contiguous run of digits and dots.
	j := i
	for j < len(s) && (disIsDigit(s[j]) || s[j] == '.') {
		j++
	}

	token := strings.Trim(s[i:j], ".")
	switch {
	case token == "":
		return ""
	case strings.Contains(token, "."):
		return token // already looks like "7.4"
	case len(token) == 1:
		return token // single digit -> return unchanged
	default:
		// e.g. "74" -> "7.4", "80" -> "8.0", "56" -> "5.6".
		return token[:1] + "." + token[1:]
	}
}

// disIsDigit reports whether b is an ASCII decimal digit.
func disIsDigit(b byte) bool {
	return b >= '0' && b <= '9'
}
