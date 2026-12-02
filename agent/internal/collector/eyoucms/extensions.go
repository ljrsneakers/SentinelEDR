// extensions.go — checkExtensions: EyouCMS extension-surface persistence checks.
// It hunts the stealth spots an attacker uses to survive inside an EyouCMS
// install that are neither the framework core nor the public upload dirs: a
// backdoored weapp/ or application/plugins/ third-party app, an executable PHP
// hand-planted into the auto-generated data/runtime cache (log/cache poisoning),
// injected code in an auto-loaded application hook (common.php / tags.php /
// function.php) that runs on nearly every request, and raw PHP embedded in an
// otherwise tag-based .htm/.html template. Every probe is a bounded, read-only
// file inspection: a missing or unreadable path is skipped, never an error, so on
// a non-EyouCMS host checkExtensions simply returns nil.
package eyoucms

import (
	"path/filepath"
	"strings"

	"github.com/sentineledr/agent/internal/model"
)

// checkExtensions runs the four extension-surface probes in a fixed, deterministic
// order (plugin/app dirs, then the runtime cache, then the auto-loaded hooks, then
// templates) and returns one Finding per compromised file. A per-path seen-set
// de-dupes so a single file can never yield two findings; the scanned surfaces are
// naturally disjoint, so the set is a safety net rather than a functional need.
func checkExtensions(site Site) []Finding {
	var findings []Finding
	seen := map[string]bool{}
	add := func(f Finding) {
		if f.Target == "" || seen[f.Target] {
			return
		}
		seen[f.Target] = true
		findings = append(findings, f)
	}

	extScanPluginDirs(site, add) // 1) ey_weapp_backdoor
	extScanRuntime(site, add)    // 2) ey_runtime_backdoor
	extScanHooks(site, add)      // 3) ey_app_hook_injection
	extScanTemplates(site, add)  // 4) ey_template_php

	return findings
}

// extScanPluginDirs (finding 1: ey_weapp_backdoor) walks the packaged/third-party
// plugin and app directories — root weapp/, data/weapp/, and application/plugins/ —
// for a PHP file whose head carries an obfuscation or request-into-sink marker.
// Plugin code is third-party and a common backdoor host, so an obfuscated or
// request-driven preamble there is treated as a critical backdoor.
func extScanPluginDirs(site Site, add func(Finding)) {
	dirs := []string{site.weapp(), site.weappData(), site.plugins()}
	for _, dir := range dirs {
		if !isDir(dir) {
			continue
		}
		truncated := walkFiles(dir, maxFilesPerScan, func(path string) {
			if !isPHPFile(path) {
				return
			}
			b, ok := readFileLimited(path, eyMaxFileRead)
			if !ok {
				return
			}
			if bad, reason := suspiciousPHPHead(string(b)); bad {
				add(extFinding(
					"ey_weapp_backdoor",
					"EyouCMS plugin/app directory backdoor",
					"Obfuscated or request-driven PHP in an EyouCMS plugin/app directory is a backdoor — audit and remove the plugin.",
					model.SevCritical,
					"backdoor",
					path,
					reason,
				))
			}
		})
		if truncated {
			add(coverageFinding("extension", dir, filepath.Base(dir)))
		}
	}
}

// extScanRuntime (finding 2: ey_runtime_backdoor) walks data/runtime — the
// auto-generated ThinkPHP cache (compiled templates under temp/, logs under log/) —
// for an executable PHP file that carries a webshell marker. Nothing legitimate
// plants runnable, obfuscated PHP into this cache, so a hit is stealth persistence
// via cache/log poisoning.
func extScanRuntime(site Site, add func(Finding)) {
	dir := site.runtime()
	if !isDir(dir) {
		return
	}
	truncated := walkFiles(dir, maxFilesPerScan, func(path string) {
		if !isPHPFile(path) {
			return
		}
		b, ok := readFileLimited(path, eyMaxFileRead)
		if !ok {
			return
		}
		if bad, reason := suspiciousPHPHead(string(b)); bad {
			add(extFinding(
				"ey_runtime_backdoor",
				"EyouCMS runtime cache backdoor",
				"data/runtime is auto-generated ThinkPHP cache; hand-planted executable PHP with a webshell marker here is stealth persistence (cache/log poisoning) — clear the cache and audit.",
				model.SevCritical,
				"backdoor",
				path,
				reason,
			))
		}
	})
	if truncated {
		add(coverageFinding("extension", dir, "runtime"))
	}
}

// extScanHooks (finding 3: ey_app_hook_injection) inspects the fixed set of
// auto-loaded application hook files — application/common.php, application/tags.php,
// application/function.php and extend/function.php — for injected code. These run on
// nearly every request, so injected code here is request-triggered persistence.
func extScanHooks(site Site, add func(Finding)) {
	files := []string{
		filepath.Join(site.application(), "common.php"),
		filepath.Join(site.application(), "tags.php"),
		filepath.Join(site.application(), "function.php"),
		filepath.Join(site.extend(), "function.php"),
	}
	for _, path := range files {
		if !isRegularFile(path) {
			continue
		}
		b, ok := readFileLimited(path, eyMaxFileRead)
		if !ok {
			continue
		}
		if bad, reason := suspiciousPHPHead(string(b)); bad {
			add(extFinding(
				"ey_app_hook_injection",
				"EyouCMS auto-loaded application hook injection",
				"These files auto-load on nearly every request; injected code here runs as persistence on each hit.",
				model.SevHigh,
				"webshell",
				path,
				reason,
			))
		}
	}
}

// extScanTemplates (finding 4: ey_template_php) walks template/ and considers only
// .htm/.html theme files. EyouCMS templates are tag-based ({eyou:...}) and carry no
// raw PHP, so a file is flagged only when it BOTH contains a PHP open tag AND trips
// suspiciousPHPHead — a normal tag-based template is never flagged.
func extScanTemplates(site Site, add func(Finding)) {
	dir := site.template()
	if !isDir(dir) {
		return
	}
	truncated := walkFiles(dir, maxFilesPerScan, func(path string) {
		ext := strings.ToLower(filepath.Ext(path))
		if ext != ".htm" && ext != ".html" {
			return
		}
		b, ok := readFileLimited(path, eyMaxFileRead)
		if !ok {
			return
		}
		content := string(b)
		if !extHasPHPOpen(content) {
			return
		}
		if bad, reason := suspiciousPHPHead(content); bad {
			add(extFinding(
				"ey_template_php",
				"EyouCMS template PHP injection",
				"EyouCMS templates are tag-based .htm files; embedded PHP with a code/command sink is template injection.",
				model.SevHigh,
				"webshell",
				path,
				reason,
			))
		}
	})
	if truncated {
		add(coverageFinding("extension", dir, "template"))
	}
}

// extHasPHPOpen reports whether content carries a PHP open tag (`<?php` or `<?=`).
// The test is case-insensitive so an upper-cased `<?PHP` tag is still caught.
func extHasPHPOpen(content string) bool {
	lc := strings.ToLower(content)
	return strings.Contains(lc, "<?php") || strings.Contains(lc, "<?=")
}

// extFinding builds an extension-category Finding with the shared shape every probe
// uses: Category "extension", Target and the "file" entity set to path, and the
// evidence normalised through extSnippet.
func extFinding(id, title, detail string, sev model.Severity, attack, path, evidence string) Finding {
	return Finding{
		ID:         id,
		Category:   "extension",
		Title:      title,
		Severity:   sev,
		AttackType: attack,
		Target:     path,
		Detail:     detail,
		Evidence:   extSnippet(evidence),
		Entities:   map[string]string{"file": path},
	}
}

// extSnippet collapses runs of whitespace to single spaces and rune-caps the result
// to maxEvidenceLen, yielding a compact one-line evidence string.
func extSnippet(s string) string {
	return truncate(strings.Join(strings.Fields(s), " "), maxEvidenceLen)
}
