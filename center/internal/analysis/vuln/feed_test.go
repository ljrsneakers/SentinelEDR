package vuln

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestCompareDebianVersion(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0", 0},
		{"1:1.0", "2:0.1", -1},
		{"1.0~rc1", "1.0", -1},
		{"1.0-1", "1.0-2", -1},
		{"1.0-10", "1.0-2", 1},
		{"1.01", "1.1", 0},
		{"2.0+git", "2.0", 1},
	}
	for _, tt := range tests {
		got := compareDebianVersion(tt.a, tt.b)
		if (got < 0) != (tt.want < 0) || (got > 0) != (tt.want > 0) {
			t.Errorf("compareDebianVersion(%q,%q)=%d, want sign %d", tt.a, tt.b, got, tt.want)
		}
	}
}

func TestCompareRPMVersion(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0", 0},
		{"1:1.0-1", "2:0.1-1", -1},
		{"1.0~rc1-1", "1.0-1", -1},
		{"1.0^git1-1", "1.0-1", 1},
		{"1.0^git1-1", "1.0.1-1", -1},
		{"1.0-10.el9", "1.0-2.el9", 1},
		{"1.01-1", "1.1-1", 0},
		{"1.0a-1", "1.0.1-1", -1},
	}
	for _, test := range tests {
		got := compareRPMVersion(test.a, test.b)
		if (got < 0) != (test.want < 0) || (got > 0) != (test.want > 0) {
			t.Errorf("compareRPMVersion(%q,%q)=%d, want sign %d", test.a, test.b, got, test.want)
		}
	}
}

func TestExactVersionEquivalentUsesOnlyAuditedDistributionComparators(t *testing.T) {
	tests := []struct {
		name       string
		ecosystem  string
		left       string
		right      string
		equivalent bool
	}{
		{name: "debian epoch revision and leading zero", ecosystem: "Debian:12", left: "1.1", right: "0:1.01-0", equivalent: true},
		{name: "rpm epoch separator and leading zero", ecosystem: "Rocky Linux:9", left: "1.1-1", right: "0:1_01-1", equivalent: true},
		{name: "private rpm exact semantics", ecosystem: "SentinelEDR RPM:centos:7", left: "1.1-1", right: "0:1_01-1", equivalent: true},
		{name: "debian different", ecosystem: "Debian:12", left: "1.1", right: "1.2"},
		{name: "rpm different", ecosystem: "Rocky Linux:9", left: "1.1-1", right: "1.1-2"},
		{name: "unknown stays byte exact", ecosystem: "Exact Only", left: "1", right: "01"},
		{name: "unknown exact bytes", ecosystem: "Exact Only", left: "01", right: "01", equivalent: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := exactVersionEquivalent(test.ecosystem, test.left, test.right); got != test.equivalent {
				t.Fatalf("exactVersionEquivalent(%q,%q)=%v, want %v", test.left, test.right, got, test.equivalent)
			}
		})
	}
}

func TestDirectoryMatchesExactAndRangeVersions(t *testing.T) {
	dir := t.TempDir()
	records := []map[string]any{
		{
			"id": "DSA-TEST-1", "aliases": []string{"CVE-2026-0001"}, "summary": "openssl issue",
			"database_specific": map[string]any{"severity": "high"},
			"affected": []map[string]any{{
				"package": map[string]any{"ecosystem": "Debian:12", "name": "openssl"},
				"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "0"}, {"fixed": "3.0.12-1~deb12u2"}}}},
			}},
		},
		{
			"id": "USN-TEST-1", "summary": "curl issue",
			"affected": []map[string]any{{
				"package":            map[string]any{"ecosystem": "Ubuntu:22.04:LTS", "name": "curl"},
				"versions":           []string{"7.81.0-1ubuntu1.20"},
				"ecosystem_specific": map[string]any{"priority": "medium"},
			}},
		},
	}
	b, err := json.Marshal(records)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "feed.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := []byte(`{"schema_version":1,"record_count":2,"complete_ecosystems":["Debian:12","Ubuntu:22.04:LTS"]}`)
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	feed, err := NewDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}

	matches, covered := feed.Match(Snapshot{Ecosystem: "Debian:12", Packages: []Package{{Name: "openssl", Version: "3.0.11-1"}}, Complete: true})
	if !covered || len(matches) != 1 {
		t.Fatalf("covered=%v matches=%#v", covered, matches)
	}
	if matches[0].CVE != "CVE-2026-0001" || matches[0].FixedVersion != "3.0.12-1~deb12u2" || matches[0].Severity != "high" {
		t.Fatalf("match=%#v", matches[0])
	}

	matches, covered = feed.Match(Snapshot{Ecosystem: "Ubuntu:22.04:LTS", Packages: []Package{{Name: "curl", Version: "7.81.0-1ubuntu1.20"}}, Complete: true})
	if !covered || len(matches) != 1 || matches[0].Severity != "medium" {
		t.Fatalf("covered=%v matches=%#v", covered, matches)
	}

	matches, covered = feed.Match(Snapshot{Ecosystem: "Debian:11", Packages: []Package{{Name: "openssl", Version: "1"}}})
	if covered || len(matches) != 0 {
		t.Fatalf("uncovered ecosystem: covered=%v matches=%#v", covered, matches)
	}
}

func TestDirectoryExactVersionsUseDistributionSemantics(t *testing.T) {
	tests := []struct {
		name      string
		ecosystem string
		packageID string
		installed string
		listed    string
	}{
		{name: "debian forward", ecosystem: "Debian:12", packageID: "openssl", installed: "1.1", listed: "0:1.01-0"},
		{name: "debian reverse", ecosystem: "Debian:12", packageID: "openssl", installed: "0:1.01-0", listed: "1.1"},
		{name: "rpm forward", ecosystem: "Rocky Linux:9", packageID: "openssl", installed: "1.1-1", listed: "0:1_01-1"},
		{name: "rpm reverse", ecosystem: "Rocky Linux:9", packageID: "openssl", installed: "0:1_01-1", listed: "1.1-1"},
		{name: "private rpm exact", ecosystem: "SentinelEDR RPM:centos:7", packageID: "openssl", installed: "1.1-1", listed: "0:1_01-1"},
	}
	for _, test := range tests {
		for _, authoritative := range []bool{false, true} {
			mode := "additive"
			if authoritative {
				mode = "authoritative"
			}
			t.Run(test.name+"_"+mode, func(t *testing.T) {
				dir := t.TempDir()
				record := map[string]any{
					"id": "ADV-SEMANTIC-1",
					"affected": []map[string]any{{
						"package":  map[string]any{"ecosystem": test.ecosystem, "name": test.packageID},
						"versions": []string{test.listed},
					}},
				}
				payload, err := json.Marshal(record)
				if err != nil {
					t.Fatal(err)
				}
				writeFeedFile(t, dir, payload)
				if authoritative {
					writeFeedManifest(t, dir, 1, test.ecosystem)
				}
				feed, err := NewDirectory(dir)
				if err != nil {
					t.Fatal(err)
				}
				matches, covered := feed.Match(Snapshot{
					Ecosystem: test.ecosystem,
					Packages:  []Package{{Name: test.packageID, Version: test.installed}},
					Complete:  true,
				})
				if covered != authoritative || len(matches) != 1 || matches[0].Version != test.installed {
					t.Fatalf("covered=%v matches=%#v, want covered=%v and preserved installed version", covered, matches, authoritative)
				}
			})
		}
	}
}

func TestSemanticExactVersionKeepsEquivalentFixedCandidateEmpty(t *testing.T) {
	tests := []struct {
		name      string
		ecosystem string
		installed string
		fixed     string
		listed    string
	}{
		{name: "debian", ecosystem: "Debian:12", installed: "1.0", fixed: "2.0", listed: "0:2.00-0"},
		{name: "rpm", ecosystem: "Rocky Linux:9", installed: "1.0-1", fixed: "2.0-1", listed: "0:2_0-1"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			affected := osvAffected{
				Versions: []string{test.listed},
				Ranges: []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{
					{Introduced: "0"}, {Fixed: test.fixed},
				}}},
			}
			matched, fixed := affectedVersion(test.ecosystem, test.installed, affected)
			if !matched || fixed != "" {
				t.Fatalf("affectedVersion()=(%v,%q), want affected with no unproven fixed", matched, fixed)
			}
		})
	}

	if matched, _ := affectedVersion(WordPressCoreEcosystem, "1", osvAffected{Versions: []string{"01"}}); matched {
		t.Fatal("CMS exact versions must remain byte exact")
	}
	if matched, _ := affectedVersion("Exact Only", "1", osvAffected{Versions: []string{"01"}}); matched {
		t.Fatal("unknown exact-only versions must remain byte exact")
	}
	if matched, _ := affectedVersion("SentinelEDR RPM:centos:7", "1.0-1", osvAffected{Ranges: []osvRange{{
		Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: "2.0-1"}},
	}}}); matched {
		t.Fatal("private RPM exact semantics must not enable range interpretation")
	}
}

func TestSummaryTruncationPreservesUTF8Boundary(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  string
	}{
		{name: "ascii overflow", value: strings.Repeat("a", maxSummaryLen+1), want: strings.Repeat("a", maxSummaryLen)},
		{name: "three byte rune crosses boundary", value: strings.Repeat("a", maxSummaryLen-1) + "界tail", want: strings.Repeat("a", maxSummaryLen-1)},
		{name: "four byte rune crosses boundary", value: strings.Repeat("a", maxSummaryLen-2) + "🙂tail", want: strings.Repeat("a", maxSummaryLen-2)},
		{name: "three byte rune ends at boundary", value: strings.Repeat("a", maxSummaryLen-3) + "界tail", want: strings.Repeat("a", maxSummaryLen-3) + "界"},
		{name: "four byte rune ends at boundary", value: strings.Repeat("a", maxSummaryLen-4) + "🙂tail", want: strings.Repeat("a", maxSummaryLen-4) + "🙂"},
		{name: "bounded unicode unchanged", value: "中文摘要🙂", want: "中文摘要🙂"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := truncate(test.value, maxSummaryLen)
			if got != test.want || len(got) > maxSummaryLen || !utf8.ValidString(got) {
				t.Fatalf("truncate bytes=%d valid=%v, want bytes=%d valid UTF-8", len(got), utf8.ValidString(got), len(test.want))
			}
		})
	}
}

func TestMatcherOutputTextFreezing(t *testing.T) {
	if !validMatcherOutputText("中文摘要🙂", 1, maxSummaryLen) ||
		validMatcherOutputText(" bad ", 1, maxSummaryLen) ||
		validMatcherOutputText("bad\x00secret", 1, maxSummaryLen) ||
		validMatcherOutputText("bad\rsecret", 1, maxSummaryLen) ||
		validMatcherOutputText("bad\nsecret", 1, maxSummaryLen) ||
		validMatcherOutputText(string([]byte{0xff}), 1, maxSummaryLen) {
		t.Fatal("matcher output safe-text boundary mismatch")
	}
	if got := boundedOptionalMatcherText("  visible summary🙂  ", maxSummaryLen); got != "visible summary🙂" {
		t.Fatalf("bounded summary=%q", got)
	}
	if got := boundedOptionalMatcherText("bad\x00secret", maxSummaryLen); got != "" {
		t.Fatalf("unsafe optional summary=%q, want empty", got)
	}

	aliases := boundedAliases([]string{
		" CVE-2026-1 ", "bad\x00secret", "bad\rsecret", "bad\nsecret",
		string([]byte{0xff}), "A", "a", " A ",
	})
	if got := strings.Join(aliases, ","); got != "A,CVE-2026-1,a" {
		t.Fatalf("safe aliases=%q", aliases)
	}

	exactCVE := "CVE-" + strings.Repeat("1", maxPrimaryCVELen-4)
	overlongCVE := exactCVE + "1"
	if got := primaryCVE(exactCVE, nil); got != exactCVE {
		t.Fatalf("exact CVE=%q", got)
	}
	if got := primaryCVE(overlongCVE, []string{"CVE-2026-2"}); got != "CVE-2026-2" {
		t.Fatalf("fallback CVE=%q", got)
	}
	if got := primaryCVE("ADV-1", []string{overlongCVE}); got != "" {
		t.Fatalf("overlong alias CVE=%q, want empty", got)
	}
}

func TestDirectoryMatchProducesValidUTF8AtSummaryBoundary(t *testing.T) {
	dir := t.TempDir()
	summary := strings.Repeat("a", maxSummaryLen-1) + "界tail"
	records := []map[string]any{{
		"id": "DSA-UTF8-1", "summary": summary,
		"affected": []map[string]any{{
			"package":  map[string]any{"ecosystem": "Debian:12", "name": "openssl"},
			"versions": []string{"3.0.1"},
		}},
	}}
	payload, err := json.Marshal(records)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "feed.json"), payload, 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := []byte(`{"schema_version":1,"record_count":1,"complete_ecosystems":["Debian:12"]}`)
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	feed, err := NewDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}

	matches, covered := feed.Match(Snapshot{
		Ecosystem: "Debian:12", Packages: []Package{{Name: "openssl", Version: "3.0.1"}}, Complete: true,
	})
	if !covered || len(matches) != 1 {
		t.Fatalf("covered=%v matches=%#v", covered, matches)
	}
	if got := matches[0].Summary; got != strings.Repeat("a", maxSummaryLen-1) ||
		len(got) > maxSummaryLen || !utf8.ValidString(got) {
		t.Fatalf("summary bytes=%d valid=%v", len(got), utf8.ValidString(got))
	}
}

func TestDirectoryWithoutManifestMatchesButCannotCloseFacts(t *testing.T) {
	dir := t.TempDir()
	record := []byte(`{"id":"DSA-1","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.0"]}]}`)
	if err := os.WriteFile(filepath.Join(dir, "record.json"), record, 0o600); err != nil {
		t.Fatal(err)
	}
	feed, err := NewDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	matches, covered := feed.Match(Snapshot{Ecosystem: "Debian:12", Packages: []Package{{Name: "openssl", Version: "1.0"}}})
	if covered || len(matches) != 1 {
		t.Fatalf("covered=%v matches=%#v, want positive match without close authority", covered, matches)
	}
}

func TestCMSFeedRejectsInvalidPrivateScopeBeforeGrantingCompleteness(t *testing.T) {
	tests := []struct {
		name      string
		ecosystem string
		record    string
	}{
		{
			name: "wrong core package", ecosystem: WordPressCoreEcosystem,
			record: `{"id":"WP-1","affected":[{"package":{"ecosystem":"SentinelEDR CMS:wordpress-core","name":"not-wordpress"},"versions":["6.7.1"]}]}`,
		},
		{
			name: "unsafe extension slug", ecosystem: WordPressPluginEcosystem,
			record: `{"id":"WP-2","affected":[{"package":{"ecosystem":"SentinelEDR CMS:wordpress-plugin","name":"../wordfence"},"versions":["8.0.3"]}]}`,
		},
		{
			name: "range only private record", ecosystem: EyouCMSCoreEcosystem,
			record: `{"id":"EYOU-1","affected":[{"package":{"ecosystem":"SentinelEDR CMS:eyoucms-core","name":"eyoucms"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.6.8"}]}]}]}`,
		},
		{
			name: "non canonical version", ecosystem: EyouCMSWeappEcosystem,
			record: `{"id":"EYOU-2","affected":[{"package":{"ecosystem":"SentinelEDR CMS:eyoucms-weapp","name":"demo0001"},"versions":[" v1.2.3 "]}]}`,
		},
		{
			name: "version contains tab", ecosystem: WordPressCoreEcosystem,
			record: `{"id":"WP-3","affected":[{"package":{"ecosystem":"SentinelEDR CMS:wordpress-core","name":"wordpress"},"versions":["6.7\t.1"]}]}`,
		},
		{
			name: "version contains no break space", ecosystem: WordPressPluginEcosystem,
			record: `{"id":"WP-4","affected":[{"package":{"ecosystem":"SentinelEDR CMS:wordpress-plugin","name":"wordfence"},"versions":["8.0\u00a03"]}]}`,
		},
		{
			name: "version contains zero width space", ecosystem: EyouCMSCoreEcosystem,
			record: `{"id":"EYOU-3","affected":[{"package":{"ecosystem":"SentinelEDR CMS:eyoucms-core","name":"eyoucms"},"versions":["1.6\u200b.8"]}]}`,
		},
		{
			name: "version contains bidi override", ecosystem: EyouCMSWeappEcosystem,
			record: `{"id":"EYOU-4","affected":[{"package":{"ecosystem":"SentinelEDR CMS:eyoucms-weapp","name":"demo0001"},"versions":["1.2\u202e.3"]}]}`,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "record.json"), []byte(test.record), 0o600); err != nil {
				t.Fatal(err)
			}
			manifest, err := json.Marshal(map[string]any{
				"schema_version": 1, "record_count": 1, "complete_ecosystems": []string{test.ecosystem},
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "manifest.json"), manifest, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := NewDirectory(dir); err == nil {
				t.Fatal("invalid private CMS feed unexpectedly received close authority")
			}
		})
	}
}

func TestInvalidCMSReloadRetainsLastGoodPrivateIndex(t *testing.T) {
	dir := t.TempDir()
	recordPath := filepath.Join(dir, "record.json")
	valid := []byte(`{"id":"WP-1","affected":[{"package":{"ecosystem":"SentinelEDR CMS:wordpress-core","name":"wordpress"},"versions":["6.7.1"]}]}`)
	if err := os.WriteFile(recordPath, valid, 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := []byte(`{"schema_version":1,"record_count":1,"complete_ecosystems":["SentinelEDR CMS:wordpress-core"]}`)
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	feed, err := NewDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	invalid := []byte(`{"id":"WP-1","affected":[{"package":{"ecosystem":"SentinelEDR CMS:wordpress-core","name":"wordpress"},"versions":["6.7\u200b.1"]}]}`)
	if err := os.WriteFile(recordPath, invalid, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := feed.Reload(); err == nil {
		t.Fatal("invalid CMS reload unexpectedly succeeded")
	}
	matches, covered := feed.Match(Snapshot{
		Ecosystem: WordPressCoreEcosystem,
		Packages:  []Package{{Name: "wordpress", Version: "6.7.1", Kind: "core", InstanceKey: "/www/a", SiteRoot: "/www/a"}},
		Complete:  true,
	})
	if !covered || len(matches) != 1 || matches[0].AdvisoryID != "WP-1" {
		t.Fatalf("last good private index lost: covered=%v matches=%#v", covered, matches)
	}
}

func TestDirectoryMatchesRPMRangeWithRPMOrdering(t *testing.T) {
	dir := t.TempDir()
	record := []byte(`{"id":"RLSA-TEST-1","affected":[{"package":{"ecosystem":"Rocky Linux:9","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:3.0.7-28.el9"}]}]}]}`)
	if err := os.WriteFile(filepath.Join(dir, "record.json"), record, 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := []byte(`{"schema_version":1,"record_count":1,"complete_ecosystems":["Rocky Linux:9"]}`)
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	feed, err := NewDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	matches, covered := feed.Match(Snapshot{Ecosystem: "Rocky Linux:9", Packages: []Package{{Name: "openssl", Version: "1:3.0.7-27.el9_5.2"}}, Complete: true})
	if !covered || len(matches) != 1 || matches[0].FixedVersion != "1:3.0.7-28.el9" {
		t.Fatalf("covered=%v matches=%#v", covered, matches)
	}
}

func TestReloadFailureRetainsLastGoodIndex(t *testing.T) {
	dir := t.TempDir()
	recordPath := filepath.Join(dir, "record.json")
	record := []byte(`{"id":"DSA-1","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.0"]}]}`)
	if err := os.WriteFile(recordPath, record, 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := []byte(`{"schema_version":1,"record_count":1,"complete_ecosystems":["Debian:12"]}`)
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	feed, err := NewDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(recordPath, []byte(`{"broken":`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := feed.Reload(); err == nil {
		t.Fatal("corrupt refresh unexpectedly succeeded")
	}
	matches, covered := feed.Match(Snapshot{Ecosystem: "Debian:12", Packages: []Package{{Name: "openssl", Version: "1.0"}}})
	if !covered || len(matches) != 1 || matches[0].AdvisoryID != "DSA-1" {
		t.Fatalf("last good index lost: covered=%v matches=%#v", covered, matches)
	}
}

func TestManifestRecordCountMismatchRejectsFeed(t *testing.T) {
	dir := t.TempDir()
	record := []byte(`{"id":"DSA-1","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.0"]}]}`)
	if err := os.WriteFile(filepath.Join(dir, "record.json"), record, 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := []byte(`{"schema_version":1,"record_count":2,"complete_ecosystems":["Debian:12"]}`)
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewDirectory(dir); err == nil {
		t.Fatal("record-count mismatch unexpectedly accepted")
	}
}

func TestAuthoritativeFeedRejectsDuplicateRecordIdentity(t *testing.T) {
	const secretID = "ADV-DUPLICATE-SECRET"
	first := `{"id":"` + secretID + `","summary":"first","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.0"]}]}`
	second := `{"id":" ` + secretID + ` ","summary":"second-secret-body","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.0"],"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0"}]}]}]}`

	for _, test := range []struct {
		name  string
		write func(*testing.T, string)
	}{
		{
			name: "same file array",
			write: func(t *testing.T, dir string) {
				writeFeedFile(t, dir, []byte("["+first+","+second+"]"))
			},
		},
		{
			name: "different files",
			write: func(t *testing.T, dir string) {
				if err := os.WriteFile(filepath.Join(dir, "a.json"), []byte(first), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "z.json"), []byte(second), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			test.write(t, dir)
			writeFeedManifest(t, dir, 2, "Debian:12")
			if _, err := NewDirectory(dir); err == nil {
				t.Fatal("duplicate authoritative advisory identity unexpectedly accepted")
			} else if strings.Contains(err.Error(), secretID) || strings.Contains(err.Error(), "second-secret-body") {
				t.Fatalf("duplicate identity error exposed feed content: %v", err)
			}
		})
	}
}

func TestDuplicateRecordIdentityReloadRetainsLastGoodIndex(t *testing.T) {
	dir := t.TempDir()
	good := []byte(`{"id":"ADV-GOOD-1","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.0"]}]}`)
	writeFeedFile(t, dir, good)
	writeFeedManifest(t, dir, 1, "Debian:12")
	feed, err := NewDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}

	bad := []byte(`[
{"id":"ADV-DUPLICATE-SECRET","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.0"]}]},
{"id":"ADV-DUPLICATE-SECRET","summary":"secret-conflict","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.0"]}]}
]`)
	writeFeedFile(t, dir, bad)
	writeFeedManifest(t, dir, 2, "Debian:12")
	if _, err := feed.Reload(); err == nil {
		t.Fatal("duplicate identity reload unexpectedly succeeded")
	} else if strings.Contains(err.Error(), "ADV-DUPLICATE-SECRET") || strings.Contains(err.Error(), "secret-conflict") {
		t.Fatalf("reload error exposed duplicate content: %v", err)
	}
	matches, covered := feed.Match(Snapshot{
		Ecosystem: "Debian:12", Packages: []Package{{Name: "openssl", Version: "1.0"}}, Complete: true,
	})
	if !covered || len(matches) != 1 || matches[0].AdvisoryID != "ADV-GOOD-1" {
		t.Fatalf("last good index lost: covered=%v matches=%#v", covered, matches)
	}
}

func TestUnsafeAdvisoryIdentityFailsAllDirectoryModesAndReloadKeepsLastGood(t *testing.T) {
	for _, authoritative := range []bool{false, true} {
		mode := "additive"
		if authoritative {
			mode = "authoritative"
		}
		for _, marker := range []string{"\x00", "\r", "\n"} {
			t.Run(mode+fmt.Sprintf("_%U", []rune(marker)[0]), func(t *testing.T) {
				dir := t.TempDir()
				payload, err := json.Marshal(map[string]any{
					"id": "ADV" + marker + "SECRET", "affected": []any{map[string]any{
						"package":  map[string]any{"ecosystem": "Debian:12", "name": "openssl"},
						"versions": []string{"1.0"},
					}},
				})
				if err != nil {
					t.Fatal(err)
				}
				writeFeedFile(t, dir, payload)
				if authoritative {
					writeFeedManifest(t, dir, 1, "Debian:12")
				}
				if _, err := NewDirectory(dir); err == nil || strings.Contains(err.Error(), "SECRET") {
					t.Fatalf("directory error=%v, want fixed redacted failure", err)
				}
			})
		}
	}

	dir := t.TempDir()
	writeFeedFile(t, dir, []byte(`{"id":"ADV-GOOD-1","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.0"]}]}`))
	writeFeedManifest(t, dir, 1, "Debian:12")
	feed, err := NewDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	bad, err := json.Marshal(map[string]any{
		"id": "ADV\x00SECRET", "affected": []any{map[string]any{
			"package":  map[string]any{"ecosystem": "Debian:12", "name": "openssl"},
			"versions": []string{"1.0"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	writeFeedFile(t, dir, bad)
	if _, err := feed.Reload(); err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("reload error=%v, want fixed redacted failure", err)
	}
	matches, covered := feed.Match(Snapshot{
		Ecosystem: "Debian:12", Packages: []Package{{Name: "openssl", Version: "1.0"}}, Complete: true,
	})
	if !covered || len(matches) != 1 || matches[0].AdvisoryID != "ADV-GOOD-1" {
		t.Fatalf("last-good covered=%v matches=%#v", covered, matches)
	}
}

func TestDirectoryFreezesOptionalRecordMetadata(t *testing.T) {
	longCVE := "CVE-" + strings.Repeat("1", maxPrimaryCVELen-3)
	for _, authoritative := range []bool{false, true} {
		mode := "additive"
		if authoritative {
			mode = "authoritative"
		}
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			payload, err := json.Marshal(map[string]any{
				"id": longCVE, "summary": "bad\x00summary-secret",
				"aliases": []string{"CVE-2026-1", "bad\rsecret", "safe-alias"},
				"affected": []any{map[string]any{
					"package":  map[string]any{"ecosystem": "Debian:12", "name": "openssl"},
					"versions": []string{"1.0"},
				}},
			})
			if err != nil {
				t.Fatal(err)
			}
			writeFeedFile(t, dir, payload)
			if authoritative {
				writeFeedManifest(t, dir, 1, "Debian:12")
			}
			feed, err := NewDirectory(dir)
			if err != nil {
				t.Fatal(err)
			}
			matches, covered := feed.Match(Snapshot{
				Ecosystem: "Debian:12", Packages: []Package{{Name: "openssl", Version: "1.0"}}, Complete: true,
			})
			if covered != authoritative || len(matches) != 1 {
				t.Fatalf("covered=%v matches=%#v", covered, matches)
			}
			match := matches[0]
			if match.Summary != "" || match.CVE != "CVE-2026-1" ||
				strings.Join(match.Aliases, ",") != "CVE-2026-1,safe-alias" {
				t.Fatalf("frozen metadata=%#v", match)
			}
		})
	}
}

func TestDuplicateRecordIdentityCompatibilityBoundaries(t *testing.T) {
	t.Run("additive duplicate records remain positive-only compatible", func(t *testing.T) {
		dir := t.TempDir()
		writeFeedFile(t, dir, []byte(`[
{"id":"ADV-1","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.0"]}]},
{"id":"ADV-1","summary":"second","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.0"]}]}
]`))
		feed, err := NewDirectory(dir)
		if err != nil {
			t.Fatal(err)
		}
		matches, covered := feed.Match(Snapshot{Ecosystem: "Debian:12", Packages: []Package{{Name: "openssl", Version: "1.0"}}})
		if covered || len(matches) != 1 || matches[0].AdvisoryID != "ADV-1" {
			t.Fatalf("additive compatibility covered=%v matches=%#v", covered, matches)
		}
	})

	t.Run("one record may contain an applicability union", func(t *testing.T) {
		dir := t.TempDir()
		writeFeedFile(t, dir, []byte(`{"id":"ADV-1","affected":[
{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.0"]},
{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["2.0"]}
]}`))
		writeFeedManifest(t, dir, 1, "Debian:12")
		feed, err := NewDirectory(dir)
		if err != nil {
			t.Fatal(err)
		}
		matches, covered := feed.Match(Snapshot{Ecosystem: "Debian:12", Packages: []Package{{Name: "openssl", Version: "2.0"}}})
		if !covered || len(matches) != 1 || matches[0].AdvisoryID != "ADV-1" {
			t.Fatalf("affected union covered=%v matches=%#v", covered, matches)
		}
	})
}

func TestManifestRejectsInvalidPublicAffectedIdentity(t *testing.T) {
	tests := []struct {
		name      string
		ecosystem string
		packageN  string
	}{
		{name: "empty ecosystem", packageN: "openssl"},
		{name: "empty package", ecosystem: "Debian:12"},
		{name: "ecosystem over limit", ecosystem: strings.Repeat("e", maxEcosystemLength+1), packageN: "openssl"},
		{name: "package over limit", ecosystem: "Debian:12", packageN: strings.Repeat("p", maxPackageNameLen+1)},
		{name: "ecosystem contains NUL", ecosystem: "Debian\x00:12", packageN: "openssl"},
		{name: "ecosystem contains newline", ecosystem: "Debian\n:12", packageN: "openssl"},
		{name: "ecosystem contains tab", ecosystem: "Debian\t:12", packageN: "openssl"},
		{name: "ecosystem contains vertical tab", ecosystem: "Debian\v:12", packageN: "openssl"},
		{name: "ecosystem contains form feed", ecosystem: "Debian\f:12", packageN: "openssl"},
		{name: "ecosystem contains next line", ecosystem: "Debian\u0085:12", packageN: "openssl"},
		{name: "ecosystem contains no break space", ecosystem: "Debian\u00a0:12", packageN: "openssl"},
		{name: "ecosystem contains zero width space", ecosystem: "Debian\u200b:12", packageN: "openssl"},
		{name: "ecosystem contains bidi override", ecosystem: "Debian\u202e:12", packageN: "openssl"},
		{name: "package contains NUL", ecosystem: "Debian:12", packageN: "open\x00ssl"},
		{name: "package contains carriage return", ecosystem: "Debian:12", packageN: "open\rssl"},
		{name: "package contains tab", ecosystem: "Debian:12", packageN: "open\tssl"},
		{name: "package contains vertical tab", ecosystem: "Debian:12", packageN: "open\vssl"},
		{name: "package contains form feed", ecosystem: "Debian:12", packageN: "open\fssl"},
		{name: "package contains next line", ecosystem: "Debian:12", packageN: "open\u0085ssl"},
		{name: "package contains no break space", ecosystem: "Debian:12", packageN: "open\u00a0ssl"},
		{name: "package contains zero width space", ecosystem: "Debian:12", packageN: "open\u200bssl"},
		{name: "package contains bidi override", ecosystem: "Debian:12", packageN: "open\u202essl"},
		{name: "package contains internal space", ecosystem: "Debian:12", packageN: "open ssl"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			records := []map[string]any{
				{
					"id": "DSA-GOOD-1", "affected": []map[string]any{{
						"package":  map[string]any{"ecosystem": "Debian:12", "name": "openssl"},
						"versions": []string{"1.0"},
					}},
				},
				{
					"id": "DSA-BAD-SECRET", "affected": []map[string]any{{
						"package":  map[string]any{"ecosystem": test.ecosystem, "name": test.packageN},
						"versions": []string{"1.0"},
					}},
				},
			}
			payload, err := json.Marshal(records)
			if err != nil {
				t.Fatal(err)
			}

			authoritative := t.TempDir()
			if err := os.WriteFile(filepath.Join(authoritative, "feed.json"), payload, 0o600); err != nil {
				t.Fatal(err)
			}
			manifest := []byte(`{"schema_version":1,"record_count":2,"complete_ecosystems":["Debian:12"]}`)
			if err := os.WriteFile(filepath.Join(authoritative, "manifest.json"), manifest, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := NewDirectory(authoritative); err == nil {
				t.Fatal("authoritative feed silently skipped invalid affected identity")
			} else if strings.Contains(err.Error(), "DSA-BAD-SECRET") ||
				(test.packageN != "" && strings.Contains(err.Error(), test.packageN)) {
				t.Fatalf("feed error exposed affected content: %v", err)
			}

			additive := t.TempDir()
			if err := os.WriteFile(filepath.Join(additive, "feed.json"), payload, 0o600); err != nil {
				t.Fatal(err)
			}
			feed, err := NewDirectory(additive)
			if err != nil {
				t.Fatalf("additive feed compatibility regressed: %v", err)
			}
			matches, covered := feed.Match(Snapshot{
				Ecosystem: "Debian:12", Packages: []Package{{Name: "openssl", Version: "1.0"}}, Complete: true,
			})
			if covered || len(matches) != 1 || matches[0].AdvisoryID != "DSA-GOOD-1" {
				t.Fatalf("additive result covered=%v matches=%#v", covered, matches)
			}
		})
	}
}

func TestManifestRejectsUnsafeCompleteEcosystemIdentity(t *testing.T) {
	for _, marker := range []string{"\x00", "\t", "\v", "\f", "\u0085", "\u00a0", "\u200b", "\u202e"} {
		t.Run(fmt.Sprintf("%U", []rune(marker)[0]), func(t *testing.T) {
			dir := t.TempDir()
			writeFeedFile(t, dir, []byte(`{"id":"ADV-1","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.0"]}]}`))
			manifest, err := json.Marshal(map[string]any{
				"schema_version": 1, "record_count": 1,
				"complete_ecosystems": []string{"Debian" + marker + ":12-secret"},
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "manifest.json"), manifest, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := NewDirectory(dir); err == nil || strings.Contains(err.Error(), "secret") {
				t.Fatalf("manifest error=%v, want fixed redacted failure", err)
			}
		})
	}
}

func TestUnsafeAuthoritativeEcosystemReloadKeepsLastGoodCoverage(t *testing.T) {
	for _, location := range []string{"affected", "manifest"} {
		for _, marker := range []string{"\t", "\u00a0", "\u200b", "\u202e"} {
			t.Run(location+fmt.Sprintf("_%U", []rune(marker)[0]), func(t *testing.T) {
				dir := t.TempDir()
				writeFeedFile(t, dir, []byte(`{"id":"ADV-GOOD-1","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.0"]}]}`))
				writeFeedManifest(t, dir, 1, "Debian:12")
				feed, err := NewDirectory(dir)
				if err != nil {
					t.Fatal(err)
				}

				badEcosystem := "Debian" + marker + ":12-secret"
				if location == "affected" {
					payload, marshalErr := json.Marshal(map[string]any{
						"id": "ADV-BAD-SECRET", "affected": []any{map[string]any{
							"package":  map[string]any{"ecosystem": badEcosystem, "name": "openssl"},
							"versions": []string{"1.0"},
						}},
					})
					if marshalErr != nil {
						t.Fatal(marshalErr)
					}
					writeFeedFile(t, dir, payload)
				} else {
					manifest, marshalErr := json.Marshal(map[string]any{
						"schema_version": 1, "record_count": 1,
						"complete_ecosystems": []string{badEcosystem},
					})
					if marshalErr != nil {
						t.Fatal(marshalErr)
					}
					if writeErr := os.WriteFile(filepath.Join(dir, "manifest.json"), manifest, 0o600); writeErr != nil {
						t.Fatal(writeErr)
					}
				}

				if _, err := feed.Reload(); err == nil || strings.Contains(err.Error(), "secret") {
					t.Fatalf("reload error=%v, want fixed redacted failure", err)
				}
				matches, covered := feed.Match(Snapshot{
					Ecosystem: "Debian:12", Packages: []Package{{Name: "openssl", Version: "1.0"}}, Complete: true,
				})
				if !covered || len(matches) != 1 || matches[0].AdvisoryID != "ADV-GOOD-1" {
					t.Fatalf("last-good covered=%v matches=%#v", covered, matches)
				}
			})
		}
	}
}

func TestUnsafeAuthoritativePackageIdentityReloadKeepsLastGoodCoverage(t *testing.T) {
	for _, test := range []struct {
		name     string
		packageN string
	}{
		{name: "NUL", packageN: "open\x00ssl"},
		{name: "tab", packageN: "open\tssl"},
		{name: "no break space", packageN: "open\u00a0ssl"},
		{name: "zero width space", packageN: "open\u200bssl"},
		{name: "bidi override", packageN: "open\u202essl"},
		{name: "uppercase Debian name", packageN: "OpenSSL"},
		{name: "underscore Debian name", packageN: "open_ssl"},
		{name: "single byte Debian name", packageN: "o"},
		{name: "leading punctuation Debian name", packageN: ".openssl"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			feedPath := filepath.Join(dir, "feed.json")
			writeFeedFile(t, dir, []byte(`{"id":"ADV-GOOD-1","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.0"]}]}`))
			writeFeedManifest(t, dir, 1, "Debian:12")
			feed, err := NewDirectory(dir)
			if err != nil {
				t.Fatal(err)
			}
			bad, err := json.Marshal(map[string]any{
				"id": "ADV-BAD-SECRET",
				"affected": []map[string]any{{
					"package":  map[string]any{"ecosystem": "Debian:12", "name": test.packageN},
					"versions": []string{"1.0"},
				}},
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(feedPath, bad, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := feed.Reload(); err == nil || strings.Contains(err.Error(), "ADV-BAD-SECRET") || strings.Contains(err.Error(), "open") {
				t.Fatalf("reload error=%v, want fixed redacted failure", err)
			}
			matches, covered := feed.Match(Snapshot{Ecosystem: "Debian:12", Packages: []Package{{Name: "openssl", Version: "1.0"}}})
			if !covered || len(matches) != 1 || matches[0].AdvisoryID != "ADV-GOOD-1" {
				t.Fatalf("last-good covered=%v matches=%#v", covered, matches)
			}
		})
	}
}

func TestAdditiveFeedSkipsInvalidDebianPackageGrammarWithoutCoverage(t *testing.T) {
	for _, packageName := range []string{"OpenSSL", "open_ssl", "o", ".openssl"} {
		t.Run(packageName, func(t *testing.T) {
			dir := t.TempDir()
			record, err := json.Marshal(map[string]any{
				"id": "ADV-ADDITIVE-1",
				"affected": []map[string]any{{
					"package":  map[string]any{"ecosystem": "Debian:12", "name": packageName},
					"versions": []string{"1.0"},
				}},
			})
			if err != nil {
				t.Fatal(err)
			}
			writeFeedFile(t, dir, record)
			feed, err := NewDirectory(dir)
			if err != nil {
				t.Fatalf("additive invalid identity should be skipped: %v", err)
			}
			matches, covered := feed.Match(Snapshot{
				Ecosystem: "Debian:12", Packages: []Package{{Name: "openssl", Version: "1.0"}}, Complete: true,
			})
			if covered || len(matches) != 0 {
				t.Fatalf("covered=%v matches=%#v, want positive-only empty additive result", covered, matches)
			}
		})
	}
}

func TestPublicPackageIdentityKeepsVisiblePunctuationAndEcosystemSpaces(t *testing.T) {
	for _, value := range []string{"openssl", "libstdc++6", "python3.11", "kernel_core", "pkg:amd64", "包名"} {
		if !validPublicPackageIdentity(value) {
			t.Fatalf("visible package identity %q was rejected", value)
		}
	}
	if !validPublicEcosystemIdentity("Rocky Linux:9") ||
		!validPublicEcosystemIdentity("Red Hat Enterprise Linux:9") ||
		!validPublicEcosystemIdentity("生态 系统:一") {
		t.Fatal("ecosystem with an internal space was rejected")
	}
}

func TestDistributionPackageNameGrammarIsEcosystemSpecific(t *testing.T) {
	for _, value := range []string{"a0", "lib+ssl-3.0", strings.Repeat("a", maxPackageNameLen)} {
		if !validSnapshotPackageIdentity("Debian:12", value) || !validSnapshotPackageIdentity("Ubuntu:22.04:LTS", value) {
			t.Fatalf("valid Debian package name %q was rejected", value)
		}
	}
	for _, value := range []string{"a", ".aa", "+aa", "-aa", "OpenSSL", "lib_ssl", "lib/ssl", "lib:ssl", "包名"} {
		if validSnapshotPackageIdentity("Debian:12", value) {
			t.Fatalf("invalid Debian package name %q was accepted", value)
		}
	}
	for _, value := range []string{
		"a", "OpenSSL", "_pkg", "%{name}", "libstdc++", "kernel_core", "python3.11", "pkg-name",
		strings.Repeat("a", maxPackageNameLen),
	} {
		if !validSnapshotPackageIdentity("Rocky Linux:9", value) {
			t.Fatalf("valid RPM package name %q was rejected", value)
		}
	}
	for _, value := range []string{
		".pkg", "-pkg", "+pkg", "{pkg}", "bad..name", "pkg:amd64", "bad/name", "bad=name", "包名",
		strings.Repeat("a", maxPackageNameLen+1),
	} {
		if validSnapshotPackageIdentity("Rocky Linux:9", value) {
			t.Fatalf("invalid RPM package name %q was accepted", value)
		}
	}
	for _, value := range []string{"pkg:amd64", "包名"} {
		if !validSnapshotPackageIdentity("Exact Only", value) {
			t.Fatalf("custom visible package identity %q was rejected", value)
		}
	}
}

func TestFeedVersionBoundaryKeepsVisibleSyntax(t *testing.T) {
	for _, value := range []string{
		"0",
		"1:3.0.7-28.el9_5.2",
		"1.0~rc1+git",
		"版本-一",
		strings.Repeat("v", maxPackageVersion),
	} {
		if !validFeedVersionBoundary(value) {
			t.Fatalf("visible version boundary %q was rejected", value)
		}
	}
}

func TestDebianVersionGrammarIsEcosystemSpecific(t *testing.T) {
	exact := "1" + strings.Repeat("a", maxPackageVersion-1)
	for _, value := range []string{
		"0", "1.0", "1:3.0~rc1+git-2ubuntu9.2", "0001:2.0-1+b1", "1:2:3-4",
		"1.0-1-2", "1.0--1", exact,
	} {
		if !validSnapshotVersion("Debian:12", value) || !validSnapshotVersion("Ubuntu:24.04", value) {
			t.Fatalf("valid Debian version %q was rejected", value)
		}
	}
	for _, value := range []string{
		"", ":1", "1:", "x:1", "18446744073709551616:1", "alpha1", "1_0", "1/0",
		"1.0-", "1.0-1-", "1.0-1-2_3", "1.0:2", "版本1", exact + "a",
	} {
		if validSnapshotVersion("Debian:12", value) {
			t.Fatalf("invalid Debian version %q was accepted", value)
		}
	}
	for _, value := range []string{"1_0", "版本1"} {
		if !validSnapshotVersion("Exact Only", value) {
			t.Fatalf("non-distribution visible version %q was rejected", value)
		}
	}
}

func TestRPMVersionGrammarIsEcosystemSpecific(t *testing.T) {
	exact := "1" + strings.Repeat("a", maxPackageVersion-1)
	for _, ecosystem := range []string{
		"AlmaLinux:9", "Rocky Linux:9", "Red Hat:enterprise_linux:9::baseos",
		"SUSE:15", "openSUSE:15", "Photon OS:5", "TuxCare:els", "SentinelEDR RPM:centos:7",
	} {
		for _, value := range []string{
			"0", "1.0-1", "1:3.0.7-27.el9_5.2", "0001:1.0~rc1^git+1-2.el9_5", exact,
		} {
			if !validSnapshotVersion(ecosystem, value) {
				t.Fatalf("ecosystem=%q valid RPM EVR %q was rejected", ecosystem, value)
			}
		}
		for _, value := range []string{
			"", ":1", "1:", "x:1", "18446744073709551616:1", "1.0-", "1-2-3",
			"1/0-1", "1.0-é", "版本1-1", "._+~^-1", exact + "a",
		} {
			if validSnapshotVersion(ecosystem, value) {
				t.Fatalf("ecosystem=%q invalid RPM EVR %q was accepted", ecosystem, value)
			}
		}
	}
	for _, value := range []string{"1/0-1", "版本1-1"} {
		if !validSnapshotVersion("Exact Only", value) {
			t.Fatalf("unknown exact-only version %q was rejected", value)
		}
	}
}

func TestParseSnapshotRejectsInvalidRPMVersionGrammar(t *testing.T) {
	for _, ecosystem := range []string{"Rocky Linux:9", "Red Hat:enterprise_linux:9::baseos", "SentinelEDR RPM:centos:7"} {
		for _, version := range []string{"1/0-1", "x:1", "1.0-", "1-2-3"} {
			t.Run(ecosystem+"_"+version, func(t *testing.T) {
				_, recognized, err := ParseSnapshot(map[string]any{
					"attack_type": "package_inventory", "schema_version": 1,
					"ecosystem": ecosystem, "complete": true,
					"packages": []any{map[string]any{"name": "openssl", "version": version}},
				})
				if !recognized || err == nil || err.Error() != "vuln inventory: invalid package identity" {
					t.Fatalf("recognized=%v err=%v, want fixed rejection", recognized, err)
				}
			})
		}
	}
}

func TestParseSnapshotRejectsInvalidRPMPackageGrammar(t *testing.T) {
	for _, ecosystem := range []string{"Rocky Linux:9", "Red Hat:enterprise_linux:9::baseos", "SentinelEDR RPM:centos:7"} {
		for _, name := range []string{".openssl", "bad..name", "bad/name", "bad=name", "包名"} {
			t.Run(ecosystem+"_"+name, func(t *testing.T) {
				_, recognized, err := ParseSnapshot(map[string]any{
					"attack_type": "package_inventory", "schema_version": 1,
					"ecosystem": ecosystem, "complete": true,
					"packages": []any{map[string]any{"name": name, "version": "1.0-1"}},
				})
				if !recognized || err == nil || err.Error() != "vuln inventory: invalid package identity" {
					t.Fatalf("recognized=%v err=%v, want fixed rejection", recognized, err)
				}
			})
		}
	}
}

func TestAdditiveFeedSkipsInvalidRPMVersionAffected(t *testing.T) {
	dir := t.TempDir()
	payload := []byte(`{"id":"ADV-1","affected":[{"package":{"ecosystem":"Rocky Linux:9","name":"openssl"},"versions":["1/0-1"]},{"package":{"ecosystem":"Rocky Linux:9","name":"curl"},"versions":["1.0-1"]}]}`)
	writeFeedFile(t, dir, payload)
	feed, err := NewDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	badMatches, badCovered := feed.Match(Snapshot{
		Ecosystem: "Rocky Linux:9", Packages: []Package{{Name: "openssl", Version: "1/0-1"}}, Complete: true,
	})
	if badCovered || len(badMatches) != 0 {
		t.Fatalf("bad affected covered=%v matches=%#v, want additive skip", badCovered, badMatches)
	}
	goodMatches, goodCovered := feed.Match(Snapshot{
		Ecosystem: "Rocky Linux:9", Packages: []Package{{Name: "curl", Version: "1.0-1"}}, Complete: true,
	})
	if goodCovered || len(goodMatches) != 1 || goodMatches[0].Component != "curl" {
		t.Fatalf("healthy sibling covered=%v matches=%#v", goodCovered, goodMatches)
	}
}

func TestAdditiveFeedSkipsInvalidRPMPackageAffected(t *testing.T) {
	dir := t.TempDir()
	payload := []byte(`{"id":"ADV-1","affected":[{"package":{"ecosystem":"Rocky Linux:9","name":"bad/name"},"versions":["1.0-1"]},{"package":{"ecosystem":"Rocky Linux:9","name":"curl"},"versions":["1.0-1"]}]}`)
	writeFeedFile(t, dir, payload)
	feed, err := NewDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	badMatches, badCovered := feed.Match(Snapshot{
		Ecosystem: "Rocky Linux:9", Packages: []Package{{Name: "bad/name", Version: "1.0-1"}}, Complete: true,
	})
	if badCovered || len(badMatches) != 0 {
		t.Fatalf("bad affected covered=%v matches=%#v, want additive skip", badCovered, badMatches)
	}
	goodMatches, goodCovered := feed.Match(Snapshot{
		Ecosystem: "Rocky Linux:9", Packages: []Package{{Name: "curl", Version: "1.0-1"}}, Complete: true,
	})
	if goodCovered || len(goodMatches) != 1 || goodMatches[0].Component != "curl" {
		t.Fatalf("healthy sibling covered=%v matches=%#v", goodCovered, goodMatches)
	}
}

func TestInvalidAuthoritativeRPMVersionReloadRetainsLastGoodIndex(t *testing.T) {
	for _, invalidAffected := range []string{
		`{"package":{"ecosystem":"Rocky Linux:9","name":"openssl"},"versions":["1/0-1"]}`,
		`{"package":{"ecosystem":"Rocky Linux:9","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2/0-1"}]}]}`,
	} {
		t.Run(invalidAffected, func(t *testing.T) {
			dir := t.TempDir()
			recordPath := filepath.Join(dir, "feed.json")
			writeFeedFile(t, dir, []byte(`{"id":"RLSA-GOOD-1","affected":[{"package":{"ecosystem":"Rocky Linux:9","name":"openssl"},"versions":["1.0-1"]}]}`))
			writeFeedManifest(t, dir, 1, "Rocky Linux:9")
			feed, err := NewDirectory(dir)
			if err != nil {
				t.Fatal(err)
			}
			bad := []byte(`[{"id":"RLSA-GOOD-1","affected":[{"package":{"ecosystem":"Rocky Linux:9","name":"openssl"},"versions":["1.0-1"]}]},{"id":"RLSA-SECRET-1","affected":[` + invalidAffected + `]}]`)
			if err := os.WriteFile(recordPath, bad, 0o600); err != nil {
				t.Fatal(err)
			}
			writeFeedManifest(t, dir, 2, "Rocky Linux:9")
			if _, err := feed.Reload(); err == nil || strings.Contains(err.Error(), "SECRET") {
				t.Fatalf("reload err=%v, want fixed secret-free rejection", err)
			}
			matches, covered := feed.Match(Snapshot{
				Ecosystem: "Rocky Linux:9", Packages: []Package{{Name: "openssl", Version: "1.0-1"}}, Complete: true,
			})
			if !covered || len(matches) != 1 || matches[0].AdvisoryID != "RLSA-GOOD-1" {
				t.Fatalf("last-good covered=%v matches=%#v", covered, matches)
			}
		})
	}
}

func TestInvalidAuthoritativeRPMPackageReloadRetainsLastGoodIndex(t *testing.T) {
	dir := t.TempDir()
	recordPath := filepath.Join(dir, "feed.json")
	writeFeedFile(t, dir, []byte(`{"id":"RLSA-GOOD-1","affected":[{"package":{"ecosystem":"Rocky Linux:9","name":"openssl"},"versions":["1.0-1"]}]}`))
	writeFeedManifest(t, dir, 1, "Rocky Linux:9")
	feed, err := NewDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	bad := []byte(`[{"id":"RLSA-GOOD-1","affected":[{"package":{"ecosystem":"Rocky Linux:9","name":"openssl"},"versions":["1.0-1"]}]},{"id":"RLSA-SECRET-1","affected":[{"package":{"ecosystem":"Rocky Linux:9","name":"bad/name"},"versions":["1.0-1"]}]}]`)
	if err := os.WriteFile(recordPath, bad, 0o600); err != nil {
		t.Fatal(err)
	}
	writeFeedManifest(t, dir, 2, "Rocky Linux:9")
	if _, err := feed.Reload(); err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("reload err=%v, want fixed secret-free rejection", err)
	}
	matches, covered := feed.Match(Snapshot{
		Ecosystem: "Rocky Linux:9", Packages: []Package{{Name: "openssl", Version: "1.0-1"}}, Complete: true,
	})
	if !covered || len(matches) != 1 || matches[0].AdvisoryID != "RLSA-GOOD-1" {
		t.Fatalf("last-good covered=%v matches=%#v", covered, matches)
	}
}

func TestParseSnapshotRejectsInvalidDebianVersionGrammar(t *testing.T) {
	for _, ecosystem := range []string{"Debian:12", "Ubuntu:24.04"} {
		for _, version := range []string{"alpha1", "1_0", ":1", "1.0-"} {
			t.Run(ecosystem+"_"+version, func(t *testing.T) {
				_, recognized, err := ParseSnapshot(map[string]any{
					"attack_type": "package_inventory", "schema_version": 1,
					"ecosystem": ecosystem, "complete": true,
					"packages": []any{map[string]any{"name": "openssl", "version": version}},
				})
				if !recognized || err == nil || err.Error() != "vuln inventory: invalid package identity" {
					t.Fatalf("recognized=%v err=%v, want fixed rejection", recognized, err)
				}
			})
		}
	}
}

func TestAdditiveFeedSkipsInvalidDebianVersionAffected(t *testing.T) {
	dir := t.TempDir()
	payload := []byte(`{"id":"ADV-1","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1_0"]},{"package":{"ecosystem":"Debian:12","name":"curl"},"versions":["1.0"]}]}`)
	writeFeedFile(t, dir, payload)
	feed, err := NewDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	badMatches, badCovered := feed.Match(Snapshot{
		Ecosystem: "Debian:12", Packages: []Package{{Name: "openssl", Version: "1_0"}}, Complete: true,
	})
	if badCovered || len(badMatches) != 0 {
		t.Fatalf("bad affected covered=%v matches=%#v, want additive skip", badCovered, badMatches)
	}
	goodMatches, goodCovered := feed.Match(Snapshot{
		Ecosystem: "Debian:12", Packages: []Package{{Name: "curl", Version: "1.0"}}, Complete: true,
	})
	if goodCovered || len(goodMatches) != 1 || goodMatches[0].Component != "curl" {
		t.Fatalf("healthy sibling covered=%v matches=%#v", goodCovered, goodMatches)
	}
}

func TestInvalidAuthoritativeDebianVersionReloadRetainsLastGoodIndex(t *testing.T) {
	for _, invalidAffected := range []string{
		`{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1_0"]}`,
		`{"package":{"ecosystem":"Debian:12","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2_0"}]}]}`,
	} {
		t.Run(invalidAffected, func(t *testing.T) {
			dir := t.TempDir()
			recordPath := filepath.Join(dir, "feed.json")
			writeFeedFile(t, dir, []byte(`{"id":"DSA-GOOD-1","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.0"]}]}`))
			writeFeedManifest(t, dir, 1, "Debian:12")
			feed, err := NewDirectory(dir)
			if err != nil {
				t.Fatal(err)
			}
			bad := []byte(`[{"id":"DSA-GOOD-1","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.0"]}]},{"id":"DSA-SECRET-1","affected":[` + invalidAffected + `]}]`)
			if err := os.WriteFile(recordPath, bad, 0o600); err != nil {
				t.Fatal(err)
			}
			writeFeedManifest(t, dir, 2, "Debian:12")
			if _, err := feed.Reload(); err == nil || strings.Contains(err.Error(), "SECRET") {
				t.Fatalf("reload err=%v, want fixed secret-free rejection", err)
			}
			matches, covered := feed.Match(Snapshot{
				Ecosystem: "Debian:12", Packages: []Package{{Name: "openssl", Version: "1.0"}}, Complete: true,
			})
			if !covered || len(matches) != 1 || matches[0].AdvisoryID != "DSA-GOOD-1" {
				t.Fatalf("last-good covered=%v matches=%#v", covered, matches)
			}
		})
	}
}

func TestManifestAcceptsPublicAffectedIdentityAtExactBounds(t *testing.T) {
	dir := t.TempDir()
	ecosystem := strings.Repeat("e", maxEcosystemLength)
	packageName := strings.Repeat("p", maxPackageNameLen)
	record := map[string]any{
		"id": "ADV-BOUNDARY-1", "affected": []map[string]any{{
			"package":  map[string]any{"ecosystem": ecosystem, "name": packageName},
			"versions": []string{"1.0"},
		}},
	}
	payload, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "feed.json"), payload, 0o600); err != nil {
		t.Fatal(err)
	}
	manifest, err := json.Marshal(map[string]any{
		"schema_version": 1, "record_count": 1, "complete_ecosystems": []string{ecosystem},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	feed, err := NewDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	matches, covered := feed.Match(Snapshot{
		Ecosystem: ecosystem, Packages: []Package{{Name: packageName, Version: "1.0"}}, Complete: true,
	})
	if !covered || len(matches) != 1 || matches[0].AdvisoryID != "ADV-BOUNDARY-1" {
		t.Fatalf("boundary result covered=%v matches=%#v", covered, matches)
	}
}

func TestInvalidAuthoritativeAffectedReloadRetainsLastGoodIndex(t *testing.T) {
	dir := t.TempDir()
	recordPath := filepath.Join(dir, "feed.json")
	good := []byte(`{"id":"DSA-GOOD-1","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.0"]}]}`)
	if err := os.WriteFile(recordPath, good, 0o600); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(dir, "manifest.json")
	if err := os.WriteFile(manifestPath, []byte(`{"schema_version":1,"record_count":1,"complete_ecosystems":["Debian:12"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	feed, err := NewDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}

	bad := []byte(`[
{"id":"DSA-GOOD-1","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.0"]}]},
{"id":"DSA-BAD-SECRET","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.\u200b0"]}]}
]`)
	if err := os.WriteFile(recordPath, bad, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath, []byte(`{"schema_version":1,"record_count":2,"complete_ecosystems":["Debian:12"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := feed.Reload(); err == nil {
		t.Fatal("invalid authoritative reload unexpectedly succeeded")
	} else if strings.Contains(err.Error(), "DSA-BAD-SECRET") {
		t.Fatalf("reload error exposed affected content: %v", err)
	}
	matches, covered := feed.Match(Snapshot{
		Ecosystem: "Debian:12", Packages: []Package{{Name: "openssl", Version: "1.0"}}, Complete: true,
	})
	if !covered || len(matches) != 1 || matches[0].AdvisoryID != "DSA-GOOD-1" {
		t.Fatalf("last good index lost: covered=%v matches=%#v", covered, matches)
	}
}

func TestManifestRejectsUnsupportedPublicApplicability(t *testing.T) {
	tests := []struct {
		name     string
		affected map[string]any
	}{
		{name: "empty applicability", affected: map[string]any{}},
		{name: "unsupported range type", affected: map[string]any{
			"ranges": []map[string]any{{"type": "SEMVER", "events": []map[string]any{{"introduced": "0"}}}},
		}},
		{name: "empty range events", affected: map[string]any{
			"ranges": []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{}}},
		}},
		{name: "multiple event fields", affected: map[string]any{
			"ranges": []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "0", "fixed": "secret-version"}}}},
		}},
		{name: "closing event first", affected: map[string]any{
			"ranges": []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"fixed": "secret-version"}}}},
		}},
		{name: "repeated closing event", affected: map[string]any{
			"ranges": []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "0"}, {"fixed": "1"}, {"limit": "2"}}}},
		}},
		{name: "second introduced before close", affected: map[string]any{
			"ranges": []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "0"}, {"introduced": "2"}}}},
		}},
		{name: "non canonical exact version", affected: map[string]any{"versions": []string{" secret-version "}}},
		{name: "oversized exact version", affected: map[string]any{"versions": []string{strings.Repeat("v", maxPackageVersion+1)}}},
		{name: "exact version contains tab", affected: map[string]any{"versions": []string{"1.\t0"}}},
		{name: "exact version contains vertical tab", affected: map[string]any{"versions": []string{"1.\v0"}}},
		{name: "exact version contains form feed", affected: map[string]any{"versions": []string{"1.\f0"}}},
		{name: "exact version contains next line", affected: map[string]any{"versions": []string{"1.\u00850"}}},
		{name: "exact version contains no break space", affected: map[string]any{"versions": []string{"1.\u00a00"}}},
		{name: "exact version contains zero width space", affected: map[string]any{"versions": []string{"1.\u200b0"}}},
		{name: "exact version contains bidi override", affected: map[string]any{"versions": []string{"1.\u202e0"}}},
		{name: "range introduced contains tab", affected: map[string]any{
			"ranges": []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "1.\t0"}, {"fixed": "2.0"}}}},
		}},
		{name: "range fixed contains next line", affected: map[string]any{
			"ranges": []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "0"}, {"fixed": "1.\u00850"}}}},
		}},
		{name: "range last affected contains vertical tab", affected: map[string]any{
			"ranges": []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "0"}, {"last_affected": "1.\v0"}}}},
		}},
		{name: "range limit contains form feed", affected: map[string]any{
			"ranges": []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "0"}, {"limit": "1.\f0"}}}},
		}},
		{name: "range boundary contains no break space", affected: map[string]any{
			"ranges": []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "0"}, {"fixed": "1.\u00a00"}}}},
		}},
		{name: "range boundary contains zero width space", affected: map[string]any{
			"ranges": []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "0"}, {"fixed": "1.\u200b0"}}}},
		}},
		{name: "range boundary contains bidi override", affected: map[string]any{
			"ranges": []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "0"}, {"fixed": "1.\u202e0"}}}},
		}},
		{name: "valid exact plus ignored range", affected: map[string]any{
			"versions": []string{"1.0"},
			"ranges":   []map[string]any{{"type": "GIT", "events": []map[string]any{{"introduced": "secret-version"}}}},
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			test.affected["package"] = map[string]any{"ecosystem": "Debian:12", "name": "secret-package"}
			records := []map[string]any{
				{
					"id": "DSA-GOOD-1", "affected": []map[string]any{{
						"package": map[string]any{"ecosystem": "Debian:12", "name": "openssl"}, "versions": []string{"1.0"},
					}},
				},
				{"id": "DSA-SECRET-1", "affected": []map[string]any{test.affected}},
			}
			payload, err := json.Marshal(records)
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			writeFeedFile(t, dir, payload)
			writeFeedManifest(t, dir, 2, "Debian:12")
			if _, err := NewDirectory(dir); err == nil {
				t.Fatal("unsupported authoritative applicability unexpectedly accepted")
			} else if strings.Contains(err.Error(), "DSA-SECRET-1") || strings.Contains(err.Error(), "secret-package") ||
				strings.Contains(err.Error(), "secret-version") {
				t.Fatalf("feed error exposed applicability content: %v", err)
			}

			if err := os.Remove(filepath.Join(dir, "manifest.json")); err != nil {
				t.Fatal(err)
			}
			feed, err := NewDirectory(dir)
			if err != nil {
				t.Fatalf("additive compatibility regressed: %v", err)
			}
			matches, covered := feed.Match(Snapshot{
				Ecosystem: "Debian:12", Packages: []Package{{Name: "openssl", Version: "1.0"}}, Complete: true,
			})
			if covered || len(matches) != 1 || matches[0].AdvisoryID != "DSA-GOOD-1" {
				t.Fatalf("additive result covered=%v matches=%#v", covered, matches)
			}
		})
	}
}

func TestManifestRejectsRangeForExactOnlyEcosystem(t *testing.T) {
	dir := t.TempDir()
	record := []byte(`{"id":"ADV-SECRET-1","affected":[{"package":{"ecosystem":"Exact Only","name":"secret-package"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}`)
	writeFeedFile(t, dir, record)
	writeFeedManifest(t, dir, 1, "Exact Only")
	if _, err := NewDirectory(dir); err == nil {
		t.Fatal("range-only exact ecosystem unexpectedly accepted")
	} else if strings.Contains(err.Error(), "ADV-SECRET-1") || strings.Contains(err.Error(), "secret-package") {
		t.Fatalf("feed error exposed applicability content: %v", err)
	}
}

func TestManifestAcceptsSupportedPublicApplicabilityGrammar(t *testing.T) {
	dir := t.TempDir()
	exactVersion := "1" + strings.Repeat("v", maxPackageVersion-1)
	records := []map[string]any{
		{
			"id": "ADV-EXACT-1", "affected": []map[string]any{{
				"package": map[string]any{"ecosystem": "Debian:12", "name": "exact-package"}, "versions": []string{exactVersion},
			}},
		},
		{
			"id": "ADV-RANGE-1", "affected": []map[string]any{{
				"package": map[string]any{"ecosystem": "Debian:12", "name": "range-package"},
				"ranges": []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{
					{"introduced": "0"}, {"fixed": "2.0"}, {"introduced": "3.0"},
				}}},
			}},
		},
		{"id": "ADV-WITHDRAWN-1", "affected": []map[string]any{}},
	}
	payload, err := json.Marshal(records)
	if err != nil {
		t.Fatal(err)
	}
	writeFeedFile(t, dir, payload)
	writeFeedManifest(t, dir, 3, "Debian:12")
	feed, err := NewDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}

	matches, covered := feed.Match(Snapshot{Ecosystem: "Debian:12", Packages: []Package{
		{Name: "exact-package", Version: exactVersion}, {Name: "range-package", Version: "1.0"},
	}})
	if !covered || len(matches) != 2 {
		t.Fatalf("covered=%v matches=%#v", covered, matches)
	}
}

func TestManifestAcceptsExactVersionForRangeUnsupportedEcosystem(t *testing.T) {
	dir := t.TempDir()
	writeFeedFile(t, dir, []byte(`{"id":"ADV-EXACT-1","affected":[{"package":{"ecosystem":"Exact Only","name":"component"},"versions":["1.0"]}]}`))
	writeFeedManifest(t, dir, 1, "Exact Only")
	feed, err := NewDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	matches, covered := feed.Match(Snapshot{Ecosystem: "Exact Only", Packages: []Package{{Name: "component", Version: "1.0"}}})
	if !covered || len(matches) != 1 || matches[0].AdvisoryID != "ADV-EXACT-1" {
		t.Fatalf("covered=%v matches=%#v", covered, matches)
	}
}

func TestValidAuthoritativeRangeEventsGrammar(t *testing.T) {
	tests := []struct {
		name   string
		events []osvEvent
		want   bool
	}{
		{name: "open interval", events: []osvEvent{{Introduced: "0"}}, want: true},
		{name: "fixed interval", events: []osvEvent{{Introduced: "1"}, {Fixed: "2"}}, want: true},
		{name: "last affected interval", events: []osvEvent{{Introduced: "1"}, {LastAffected: "2"}}, want: true},
		{name: "last affected exact boundary", events: []osvEvent{{Introduced: "1"}, {LastAffected: "1"}}, want: true},
		{name: "limit interval", events: []osvEvent{{Introduced: "1"}, {Limit: "2"}}, want: true},
		{name: "tilde ordered interval", events: []osvEvent{{Introduced: "1.0~rc1"}, {Fixed: "1.0"}}, want: true},
		{name: "two intervals", events: []osvEvent{{Introduced: "1"}, {Fixed: "2"}, {Introduced: "3"}, {Limit: "4"}}, want: true},
		{name: "fixed adjacent intervals", events: []osvEvent{{Introduced: "1"}, {Fixed: "2"}, {Introduced: "2"}, {Fixed: "3"}}, want: true},
		{name: "limit adjacent intervals", events: []osvEvent{{Introduced: "1"}, {Limit: "2"}, {Introduced: "2"}, {LastAffected: "3"}}, want: true},
		{name: "last affected followed by gap", events: []osvEvent{{Introduced: "1"}, {LastAffected: "2"}, {Introduced: "3"}}, want: true},
		{name: "empty", want: false},
		{name: "closing first", events: []osvEvent{{Fixed: "2"}}, want: false},
		{name: "multiple fields", events: []osvEvent{{Introduced: "1", Fixed: "2"}}, want: false},
		{name: "second introduced", events: []osvEvent{{Introduced: "1"}, {Introduced: "2"}}, want: false},
		{name: "non canonical boundary", events: []osvEvent{{Introduced: " 1 "}}, want: false},
		{name: "fixed equals introduced", events: []osvEvent{{Introduced: "1"}, {Fixed: "1"}}, want: false},
		{name: "fixed precedes introduced", events: []osvEvent{{Introduced: "2"}, {Fixed: "1"}}, want: false},
		{name: "limit equals introduced", events: []osvEvent{{Introduced: "1"}, {Limit: "1"}}, want: false},
		{name: "last affected precedes introduced", events: []osvEvent{{Introduced: "2"}, {LastAffected: "1"}}, want: false},
		{name: "equivalent Debian boundaries", events: []osvEvent{{Introduced: "1.01"}, {Fixed: "1.1"}}, want: false},
		{name: "fixed intervals overlap", events: []osvEvent{{Introduced: "1"}, {Fixed: "3"}, {Introduced: "2"}, {Fixed: "4"}}, want: false},
		{name: "last affected endpoint overlaps", events: []osvEvent{{Introduced: "1"}, {LastAffected: "2"}, {Introduced: "2"}, {Fixed: "3"}}, want: false},
		{name: "later interval restarts at zero", events: []osvEvent{{Introduced: "0"}, {Fixed: "1"}, {Introduced: "0"}}, want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := validAuthoritativeRangeEvents(test.events, compareDebianVersion); got != test.want {
				t.Fatalf("validAuthoritativeRangeEvents()=%v, want %v", got, test.want)
			}
		})
	}
	if validAuthoritativeRangeEvents([]osvEvent{{Introduced: "0"}}, nil) {
		t.Fatal("nil comparator unexpectedly accepted")
	}
}

func TestManifestRejectsEmptyOrReversedAuthoritativeIntervals(t *testing.T) {
	tests := []struct {
		name      string
		ecosystem string
		events    []map[string]any
	}{
		{name: "Debian fixed equal", ecosystem: "Debian:12", events: []map[string]any{{"introduced": "secret-version"}, {"fixed": "secret-version"}}},
		{name: "Debian limit reversed", ecosystem: "Debian:12", events: []map[string]any{{"introduced": "2"}, {"limit": "1"}}},
		{name: "Debian last affected reversed", ecosystem: "Debian:12", events: []map[string]any{{"introduced": "2"}, {"last_affected": "1"}}},
		{name: "RPM fixed equivalent", ecosystem: "Rocky Linux:9", events: []map[string]any{{"introduced": "1.01-1"}, {"fixed": "1.1-1"}}},
		{name: "Debian overlapping segments", ecosystem: "Debian:12", events: []map[string]any{{"introduced": "1"}, {"fixed": "3"}, {"introduced": "2"}, {"fixed": "4"}}},
		{name: "RPM inclusive overlap", ecosystem: "Rocky Linux:9", events: []map[string]any{{"introduced": "1"}, {"last_affected": "2"}, {"introduced": "2"}, {"fixed": "3"}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			records := []map[string]any{
				{
					"id": "ADV-GOOD-1", "affected": []map[string]any{{
						"package": map[string]any{"ecosystem": test.ecosystem, "name": "good-package"}, "versions": []string{"1.0"},
					}},
				},
				{
					"id": "ADV-SECRET-1", "affected": []map[string]any{{
						"package":  map[string]any{"ecosystem": test.ecosystem, "name": "secret-package"},
						"versions": []string{"1.0"},
						"ranges":   []map[string]any{{"type": "ECOSYSTEM", "events": test.events}},
					}},
				},
			}
			payload, err := json.Marshal(records)
			if err != nil {
				t.Fatal(err)
			}
			writeFeedFile(t, dir, payload)
			writeFeedManifest(t, dir, 2, test.ecosystem)
			if _, err := NewDirectory(dir); err == nil {
				t.Fatal("empty or reversed authoritative interval unexpectedly accepted")
			} else if strings.Contains(err.Error(), "ADV-SECRET-1") || strings.Contains(err.Error(), "secret-package") ||
				strings.Contains(err.Error(), "secret-version") {
				t.Fatalf("feed error exposed range content: %v", err)
			}

			if err := os.Remove(filepath.Join(dir, "manifest.json")); err != nil {
				t.Fatal(err)
			}
			feed, err := NewDirectory(dir)
			if err != nil {
				t.Fatalf("additive range compatibility regressed: %v", err)
			}
			matches, covered := feed.Match(Snapshot{Ecosystem: test.ecosystem, Packages: []Package{{Name: "good-package", Version: "1.0"}}})
			if covered || len(matches) != 1 || matches[0].AdvisoryID != "ADV-GOOD-1" {
				t.Fatalf("additive result covered=%v matches=%#v", covered, matches)
			}
		})
	}
}

func TestEmptyAuthoritativeIntervalReloadRetainsLastGoodIndex(t *testing.T) {
	dir := t.TempDir()
	writeFeedFile(t, dir, []byte(`{"id":"ADV-GOOD-1","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.0"]}]}`))
	writeFeedManifest(t, dir, 1, "Debian:12")
	feed, err := NewDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}

	bad := []byte(`[
{"id":"ADV-GOOD-1","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.0"]}]},
{"id":"ADV-SECRET-1","affected":[{"package":{"ecosystem":"Debian:12","name":"secret-package"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"2"},{"fixed":"1"}]}]}]}
]`)
	writeFeedFile(t, dir, bad)
	writeFeedManifest(t, dir, 2, "Debian:12")
	if _, err := feed.Reload(); err == nil {
		t.Fatal("empty authoritative interval reload unexpectedly succeeded")
	} else if strings.Contains(err.Error(), "ADV-SECRET-1") || strings.Contains(err.Error(), "secret-package") {
		t.Fatalf("reload error exposed range content: %v", err)
	}
	matches, covered := feed.Match(Snapshot{Ecosystem: "Debian:12", Packages: []Package{{Name: "openssl", Version: "1.0"}}})
	if !covered || len(matches) != 1 || matches[0].AdvisoryID != "ADV-GOOD-1" {
		t.Fatalf("last good index lost: covered=%v matches=%#v", covered, matches)
	}
}

func TestHasUniqueJSONObjects(t *testing.T) {
	tests := []struct {
		name           string
		raw            string
		allowArrayRoot bool
		want           bool
	}{
		{name: "unique object", raw: `{"id":"ADV-1","nested":{"key":1},"items":[{"key":2}]}`, want: true},
		{name: "unique array root", raw: `[{"id":"ADV-1"},{"id":"ADV-2"}]`, allowArrayRoot: true, want: true},
		{name: "array root forbidden", raw: `[{"id":"ADV-1"}]`, want: false},
		{name: "duplicate same value", raw: `{"id":"ADV-1","id":"ADV-1"}`, want: false},
		{name: "duplicate different value", raw: `{"id":"ADV-1","id":"ADV-2"}`, want: false},
		{name: "escaped duplicate", raw: `{"affected":[],"aff\u0065cted":[]}`, want: false},
		{name: "nested duplicate", raw: `{"affected":[{"package":{"name":"one","name":"two"}}]}`, want: false},
		{name: "same key in separate objects", raw: `[{"id":"ADV-1"},{"id":"ADV-2"}]`, allowArrayRoot: true, want: true},
		{name: "large unknown number remains compatible", raw: `{"future":1e10000}`, want: true},
		{name: "scalar root", raw: `null`, allowArrayRoot: true, want: false},
		{name: "trailing document", raw: `{"id":"ADV-1"}{"id":"ADV-2"}`, allowArrayRoot: true, want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := hasUniqueJSONObjects([]byte(test.raw), test.allowArrayRoot); got != test.want {
				t.Fatalf("hasUniqueJSONObjects()=%v, want %v", got, test.want)
			}
		})
	}
}

func TestHasCanonicalAuthoritativeJSONKeys(t *testing.T) {
	tests := []struct {
		name           string
		raw            string
		rootSchema     feedJSONSchema
		allowArrayRoot bool
		want           bool
	}{
		{
			name:       "canonical manifest",
			raw:        `{"schema_version":1,"record_count":1,"complete_ecosystems":["Debian:12"]}`,
			rootSchema: feedJSONSchemaManifest,
			want:       true,
		},
		{
			name:       "manifest alias",
			raw:        `{"Schema_Version":1,"record_count":1,"complete_ecosystems":["Debian:12"]}`,
			rootSchema: feedJSONSchemaManifest,
			want:       false,
		},
		{
			name:           "canonical nested record",
			raw:            `[{"id":"ADV-1","severity":[{"type":"CVSS_V3","score":"7"}],"affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1"],"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0","fixed":"2"}]}],"severity":[{"type":"CVSS_V3","score":"7"}]}]}]`,
			rootSchema:     feedJSONSchemaRecord,
			allowArrayRoot: true,
			want:           true,
		},
		{
			name:           "record alias",
			raw:            `[{"id":"ADV-1","Affected":[]}]`,
			rootSchema:     feedJSONSchemaRecord,
			allowArrayRoot: true,
			want:           false,
		},
		{
			name:       "escaped record alias",
			raw:        `{"id":"ADV-1","\u0041ffected":[]}`,
			rootSchema: feedJSONSchemaRecord,
			want:       false,
		},
		{
			name:       "affected alias",
			raw:        `{"Package":{},"ranges":[],"versions":[]}`,
			rootSchema: feedJSONSchemaAffected,
			want:       false,
		},
		{
			name:           "array second record alias",
			raw:            `[{"id":"ADV-1"},{"ID":"ADV-2"}]`,
			rootSchema:     feedJSONSchemaRecord,
			allowArrayRoot: true,
			want:           false,
		},
		{
			name:       "package alias",
			raw:        `{"id":"ADV-1","affected":[{"package":{"ecosystem":"Debian:12","Name":"openssl"},"versions":["1"]}]}`,
			rootSchema: feedJSONSchemaRecord,
			want:       false,
		},
		{
			name:       "range alias",
			raw:        `{"id":"ADV-1","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"ranges":[{"Type":"ECOSYSTEM","events":[]}]}]}`,
			rootSchema: feedJSONSchemaRecord,
			want:       false,
		},
		{
			name:       "event alias",
			raw:        `{"id":"ADV-1","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"Introduced":"0"}]}]}]}`,
			rootSchema: feedJSONSchemaRecord,
			want:       false,
		},
		{
			name:       "severity alias",
			raw:        `{"id":"ADV-1","severity":[{"Type":"CVSS_V3","score":"7"}],"affected":[]}`,
			rootSchema: feedJSONSchemaRecord,
			want:       false,
		},
		{
			name:       "unknown extension keys remain case sensitive",
			raw:        `{"id":"ADV-1","future":{"Affected":[],"affected":[],"Foo":1,"foo":2},"database_specific":{"Vendor_Key":"HIGH","vendor_key":"low"},"affected":[]}`,
			rootSchema: feedJSONSchemaRecord,
			want:       true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := hasCanonicalAuthoritativeJSONKeys([]byte(test.raw), test.rootSchema, test.allowArrayRoot); got != test.want {
				t.Fatalf("hasCanonicalAuthoritativeJSONKeys()=%v, want %v", got, test.want)
			}
		})
	}
}

func TestMatcherMetadataSemanticKeysAreUniqueByCaseFold(t *testing.T) {
	tests := []struct {
		name   string
		record osvRecord
		want   bool
	}{
		{
			name:   "record severity alias",
			record: osvRecord{DatabaseSpecific: map[string]any{"severity": "high", "Severity": "low"}},
		},
		{
			name:   "record priority alias with non string value",
			record: osvRecord{DatabaseSpecific: map[string]any{"priority": "high", "Priority": 7}},
		},
		{
			name:   "record urgency alias",
			record: osvRecord{DatabaseSpecific: map[string]any{"urgency": "high", "URGENCY": "high"}},
		},
		{
			name:   "record unicode severity alias",
			record: osvRecord{DatabaseSpecific: map[string]any{"severity": "high", "ſeverity": "low"}},
		},
		{
			name: "affected database fixed version alias",
			record: osvRecord{Affected: []osvAffected{{
				DatabaseSpecific: map[string]any{"fixed_version": "2.0", "Fixed_Version": "3.0"},
			}}},
		},
		{
			name: "affected ecosystem severity alias",
			record: osvRecord{Affected: []osvAffected{{
				EcosystemSpecific: map[string]any{"severity": "high", "Severity": "low"},
			}}},
		},
		{
			name:   "single legacy spellings",
			record: osvRecord{DatabaseSpecific: map[string]any{"Severity": "high"}, Affected: []osvAffected{{EcosystemSpecific: map[string]any{"Fixed_Version": "2.0"}}}},
			want:   true,
		},
		{
			name:   "different semantic keys retain priority",
			record: osvRecord{DatabaseSpecific: map[string]any{"severity": "high", "priority": "low", "urgency": "medium"}},
			want:   true,
		},
		{
			name:   "unknown extension aliases",
			record: osvRecord{DatabaseSpecific: map[string]any{"Vendor_Key": "one", "vendor_key": "two"}},
			want:   true,
		},
		{
			name:   "unconsumed record fixed version aliases",
			record: osvRecord{DatabaseSpecific: map[string]any{"fixed_version": "2.0", "Fixed_Version": "3.0"}},
			want:   true,
		},
		{
			name: "cross map priority remains distinct",
			record: osvRecord{DatabaseSpecific: map[string]any{"Severity": "critical"}, Affected: []osvAffected{{
				DatabaseSpecific:  map[string]any{"severity": "low"},
				EcosystemSpecific: map[string]any{"SEVERITY": "high"},
			}}},
			want: true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := hasUniqueMatcherMetadataIdentities(test.record); got != test.want {
				t.Fatalf("hasUniqueMatcherMetadataIdentities()=%v, want %v", got, test.want)
			}
		})
	}
}

func TestAuthoritativeFeedRejectsNonCanonicalTypedKeys(t *testing.T) {
	t.Run("manifest", func(t *testing.T) {
		dir := t.TempDir()
		writeFeedFile(t, dir, []byte(`{"id":"ADV-1","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.0"]}]}`))
		manifest := []byte(`{"Schema_Version":1,"record_count":1,"complete_ecosystems":["Debian:12"]}`)
		if err := os.WriteFile(filepath.Join(dir, "manifest.json"), manifest, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := NewDirectory(dir); err == nil {
			t.Fatal("non-canonical manifest key unexpectedly accepted")
		} else if strings.Contains(err.Error(), "Schema_Version") {
			t.Fatalf("manifest error exposed field identity: %v", err)
		}
	})

	records := []struct {
		name    string
		payload string
	}{
		{
			name:    "canonical plus record alias",
			payload: `{"id":"ADV-SECRET-1","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.0"]}],"Affected":[]}`,
		},
		{
			name:    "nested package alias",
			payload: `{"id":"ADV-1","affected":[{"package":{"ecosystem":"Debian:12","Name":"secret-package"},"versions":["1.0"]}]}`,
		},
		{
			name:    "nested event alias",
			payload: `{"id":"ADV-1","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","Events":[{"introduced":"0"}]}]}]}`,
		},
	}
	for _, test := range records {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFeedFile(t, dir, []byte(test.payload))
			writeFeedManifest(t, dir, 1, "Debian:12")
			if _, err := NewDirectory(dir); err == nil {
				t.Fatal("non-canonical authoritative record key unexpectedly accepted")
			} else if strings.Contains(err.Error(), "ADV-SECRET-1") || strings.Contains(err.Error(), "secret-package") {
				t.Fatalf("record error exposed feed content: %v", err)
			}
		})
	}
}

func TestAuthoritativeTypedKeyAliasReloadRetainsLastGoodIndex(t *testing.T) {
	dir := t.TempDir()
	writeFeedFile(t, dir, []byte(`{"id":"ADV-GOOD-1","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.0"]}]}`))
	writeFeedManifest(t, dir, 1, "Debian:12")
	feed, err := NewDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}

	writeFeedFile(t, dir, []byte(`[{"id":"ADV-GOOD-1","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.0"]}]},{"id":"ADV-SECRET-1","Affected":[]}]`))
	writeFeedManifest(t, dir, 2, "Debian:12")
	if _, err := feed.Reload(); err == nil {
		t.Fatal("typed-key alias reload unexpectedly succeeded")
	} else if strings.Contains(err.Error(), "ADV-SECRET-1") {
		t.Fatalf("reload error exposed feed content: %v", err)
	}
	matches, covered := feed.Match(Snapshot{Ecosystem: "Debian:12", Packages: []Package{{Name: "openssl", Version: "1.0"}}})
	if !covered || len(matches) != 1 || matches[0].AdvisoryID != "ADV-GOOD-1" {
		t.Fatalf("last good index lost: covered=%v matches=%#v", covered, matches)
	}
}

func TestAuthoritativeJSONPreflightStructureBudget(t *testing.T) {
	const unlimited = ^uint64(0)

	t.Run("exact cost and plus one", func(t *testing.T) {
		raw := []byte(`[{}]`)
		result := preflightAuthoritativeJSON(raw, feedJSONSchemaRecord, true, unlimited, maxFeedJSONDepth)
		wantCost := uint64(2*feedJSONContainerCost + feedJSONArrayElementCost)
		if result.issue != feedJSONPreflightOK || result.cost != wantCost {
			t.Fatalf("result=%#v want cost=%d", result, wantCost)
		}
		if exact := preflightAuthoritativeJSON(raw, feedJSONSchemaRecord, true, result.cost, maxFeedJSONDepth); exact.issue != feedJSONPreflightOK {
			t.Fatalf("exact budget rejected: %#v", exact)
		}
		if over := preflightAuthoritativeJSON(raw, feedJSONSchemaRecord, true, result.cost-1, maxFeedJSONDepth); over.issue != feedJSONPreflightResource {
			t.Fatalf("cost+1 issue=%v", over.issue)
		}
	})

	t.Run("decoded strings and members are charged", func(t *testing.T) {
		raw := []byte(`{"id":"abcd"}`)
		result := preflightAuthoritativeJSON(raw, feedJSONSchemaRecord, false, unlimited, maxFeedJSONDepth)
		wantCost := uint64(feedJSONContainerCost + feedJSONMemberCost + len("id") + feedJSONScalarCost + len("abcd"))
		if result.issue != feedJSONPreflightOK || result.cost != wantCost {
			t.Fatalf("result=%#v want cost=%d", result, wantCost)
		}
	})

	t.Run("depth exact and plus one", func(t *testing.T) {
		exact := []byte(strings.Repeat("[", maxFeedJSONDepth) + "0" + strings.Repeat("]", maxFeedJSONDepth))
		if result := preflightAuthoritativeJSON(exact, feedJSONSchemaRecord, true, unlimited, maxFeedJSONDepth); result.issue != feedJSONPreflightOK {
			t.Fatalf("exact depth rejected: %#v", result)
		}
		over := []byte(strings.Repeat("[", maxFeedJSONDepth+1) + "0" + strings.Repeat("]", maxFeedJSONDepth+1))
		if result := preflightAuthoritativeJSON(over, feedJSONSchemaRecord, true, unlimited, maxFeedJSONDepth); result.issue != feedJSONPreflightResource {
			t.Fatalf("depth+1 issue=%v", result.issue)
		}
	})

	t.Run("late dense array element fails whole document", func(t *testing.T) {
		raw := []byte(`[{},{}]`)
		full := preflightAuthoritativeJSON(raw, feedJSONSchemaRecord, true, unlimited, maxFeedJSONDepth)
		if full.issue != feedJSONPreflightOK {
			t.Fatalf("full preflight=%#v", full)
		}
		if result := preflightAuthoritativeJSON(raw, feedJSONSchemaRecord, true, full.cost-1, maxFeedJSONDepth); result.issue != feedJSONPreflightResource {
			t.Fatalf("late over-budget issue=%v", result.issue)
		}
	})
}

func TestReadAuthoritativeRecordsChecksRemainingStructureBudgetBeforeUnmarshal(t *testing.T) {
	dir := t.TempDir()
	payload := []byte(`{"id":"ADV-1","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.0"]}]}`)
	writeFeedFile(t, dir, payload)
	preflight := preflightAuthoritativeJSON(payload, feedJSONSchemaRecord, true, ^uint64(0), maxFeedJSONDepth)
	if preflight.issue != feedJSONPreflightOK || preflight.cost == 0 {
		t.Fatalf("preflight=%#v", preflight)
	}

	records, _, cost, err := readRecords(dir, "feed.json", true, preflight.cost)
	if err != nil || len(records) != 1 || cost != preflight.cost {
		t.Fatalf("exact budget records=%d cost=%d err=%v", len(records), cost, err)
	}
	records, _, cost, err = readRecords(dir, "feed.json", true, preflight.cost-1)
	if err == nil || records != nil || cost != 0 {
		t.Fatalf("over-budget records=%#v cost=%d err=%v", records, cost, err)
	}
	if strings.Contains(err.Error(), "ADV-1") || strings.Contains(err.Error(), "openssl") {
		t.Fatalf("budget error exposed feed content: %v", err)
	}
}

func TestAuthoritativeStructureBudgetReloadRetainsLastGoodIndex(t *testing.T) {
	dir := t.TempDir()
	exactDepth := strings.Repeat("[", maxFeedJSONDepth-1) + "0" + strings.Repeat("]", maxFeedJSONDepth-1)
	good := []byte(`{"id":"ADV-GOOD-1","future":` + exactDepth + `,"affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.0"]}]}`)
	writeFeedFile(t, dir, good)
	writeFeedManifest(t, dir, 1, "Debian:12")
	feed, err := NewDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}

	deep := strings.Repeat("[", maxFeedJSONDepth) + "0" + strings.Repeat("]", maxFeedJSONDepth)
	bad := []byte(`{"id":"ADV-SECRET-1","future":` + deep + `,"affected":[{"package":{"ecosystem":"Debian:12","name":"secret-package"},"versions":["1.0"]}]}`)
	writeFeedFile(t, dir, bad)
	if _, err := feed.Reload(); err == nil {
		t.Fatal("over-depth reload unexpectedly succeeded")
	} else if strings.Contains(err.Error(), "ADV-SECRET-1") || strings.Contains(err.Error(), "secret-package") {
		t.Fatalf("reload error exposed feed content: %v", err)
	}
	matches, covered := feed.Match(Snapshot{Ecosystem: "Debian:12", Packages: []Package{{Name: "openssl", Version: "1.0"}}})
	if !covered || len(matches) != 1 || matches[0].AdvisoryID != "ADV-GOOD-1" {
		t.Fatalf("last good index lost: covered=%v matches=%#v", covered, matches)
	}
}

func TestAuthoritativeFeedRejectsDuplicateJSONObjectKeys(t *testing.T) {
	t.Run("manifest", func(t *testing.T) {
		for _, manifest := range [][]byte{
			[]byte(`{"schema_version":1,"schema_version":1,"record_count":1,"complete_ecosystems":["Debian:12"]}`),
			[]byte(`{"schema_version":1,"schema\u005fversion":2,"record_count":1,"complete_ecosystems":["Debian:12"]}`),
		} {
			dir := t.TempDir()
			writeFeedFile(t, dir, []byte(`{"id":"ADV-1","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.0"]}]}`))
			if err := os.WriteFile(filepath.Join(dir, "manifest.json"), manifest, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := NewDirectory(dir); err == nil {
				t.Fatal("duplicate manifest key unexpectedly accepted")
			}
		}
	})

	records := []struct {
		name    string
		payload string
	}{
		{
			name:    "top level same value",
			payload: `{"id":"ADV-1","summary":"secret-summary","summary":"secret-summary","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.0"]}]}`,
		},
		{
			name:    "nested package escaped key",
			payload: `{"id":"ADV-1","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl","n\u0061me":"secret-package"},"versions":["1.0"]}]}`,
		},
		{
			name:    "nested event key",
			payload: `{"id":"ADV-1","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0","introduced":"secret-version"}]}]}]}`,
		},
	}
	for _, test := range records {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFeedFile(t, dir, []byte(test.payload))
			writeFeedManifest(t, dir, 1, "Debian:12")
			if _, err := NewDirectory(dir); err == nil {
				t.Fatal("duplicate authoritative record key unexpectedly accepted")
			} else if strings.Contains(err.Error(), "secret-summary") || strings.Contains(err.Error(), "secret-package") ||
				strings.Contains(err.Error(), "secret-version") {
				t.Fatalf("duplicate-key error exposed feed content: %v", err)
			}
		})
	}
}

func TestAuthoritativeFeedDuplicateKeyReloadRetainsLastGoodIndex(t *testing.T) {
	dir := t.TempDir()
	writeFeedFile(t, dir, []byte(`{"id":"ADV-GOOD-1","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.0"]}]}`))
	writeFeedManifest(t, dir, 1, "Debian:12")
	feed, err := NewDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}

	writeFeedFile(t, dir, []byte(`{"id":"ADV-GOOD-1","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl","n\u0061me":"secret-package"},"versions":["1.0"]}]}`))
	if _, err := feed.Reload(); err == nil {
		t.Fatal("duplicate-key reload unexpectedly succeeded")
	} else if strings.Contains(err.Error(), "secret-package") {
		t.Fatalf("reload error exposed feed content: %v", err)
	}
	matches, covered := feed.Match(Snapshot{Ecosystem: "Debian:12", Packages: []Package{{Name: "openssl", Version: "1.0"}}})
	if !covered || len(matches) != 1 || matches[0].AdvisoryID != "ADV-GOOD-1" {
		t.Fatalf("last good index lost: covered=%v matches=%#v", covered, matches)
	}
}

func TestAuthoritativeUnknownOSVFieldsAndAdditiveDuplicateKeysRemainCompatible(t *testing.T) {
	authoritative := t.TempDir()
	writeFeedFile(t, authoritative, []byte(`{"id":"ADV-1","modified":"2026-08-19T00:00:00Z","future":{"Affected":[],"affected":[],"Foo":1,"foo":2},"database_specific":{"Vendor_Key":"HIGH","vendor_key":"low"},"affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.0"],"ecosystem_specific":{"Events":[],"events":[],"future_field":true}}]}`))
	writeFeedManifest(t, authoritative, 1, "Debian:12")
	feed, err := NewDirectory(authoritative)
	if err != nil {
		t.Fatalf("unique unknown OSV fields regressed: %v", err)
	}
	if matches, covered := feed.Match(Snapshot{Ecosystem: "Debian:12", Packages: []Package{{Name: "openssl", Version: "1.0"}}}); !covered || len(matches) != 1 {
		t.Fatalf("authoritative match covered=%v matches=%#v", covered, matches)
	}

	additive := t.TempDir()
	writeFeedFile(t, additive, []byte(`{"id":"ADV-1","affected":[],"aff\u0065cted":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.0"]}]}`))
	feed, err = NewDirectory(additive)
	if err != nil {
		t.Fatalf("additive duplicate-key compatibility regressed: %v", err)
	}
	if matches, covered := feed.Match(Snapshot{Ecosystem: "Debian:12", Packages: []Package{{Name: "openssl", Version: "1.0"}}}); covered || len(matches) != 1 {
		t.Fatalf("additive match covered=%v matches=%#v", covered, matches)
	}
}

func TestAuthoritativeFeedRejectsAmbiguousMatcherMetadata(t *testing.T) {
	tests := []struct {
		name      string
		payload   string
		ecosystem string
		count     int
	}{
		{
			name:      "record severity",
			payload:   `{"id":"ADV-SECRET-1","database_specific":{"severity":"high","Severity":"low"},"affected":[{"package":{"ecosystem":"Debian:12","name":"secret-package"},"versions":["1.0"]}]}`,
			ecosystem: "Debian:12",
			count:     1,
		},
		{
			name:      "affected fixed version",
			payload:   `{"id":"ADV-SECRET-1","affected":[{"package":{"ecosystem":"Exact Only","name":"secret-package"},"versions":["1.0"],"ecosystem_specific":{"fixed_version":"2.0","Fixed_Version":"3.0"}}]}`,
			ecosystem: "Exact Only",
			count:     1,
		},
		{
			name:      "bad second array record",
			payload:   `[{"id":"ADV-GOOD-1","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.0"]}]},{"id":"ADV-SECRET-1","database_specific":{"urgency":"high","Urgency":"low"},"affected":[{"package":{"ecosystem":"Debian:12","name":"secret-package"},"versions":["1.0"]}]}]`,
			ecosystem: "Debian:12",
			count:     2,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFeedFile(t, dir, []byte(test.payload))
			writeFeedManifest(t, dir, test.count, test.ecosystem)
			if _, err := NewDirectory(dir); err == nil {
				t.Fatal("ambiguous matcher metadata unexpectedly accepted")
			} else if strings.Contains(err.Error(), "ADV-SECRET-1") || strings.Contains(err.Error(), "secret-package") ||
				strings.Contains(err.Error(), "Fixed_Version") {
				t.Fatalf("metadata identity error exposed feed content: %v", err)
			}
		})
	}
}

func TestMatcherMetadataLegacyCasingAndCrossMapPriority(t *testing.T) {
	dir := t.TempDir()
	writeFeedFile(t, dir, []byte(`{"id":"ADV-1","database_specific":{"Severity":"critical"},"affected":[{"package":{"ecosystem":"Exact Only","name":"component"},"versions":["1.0"],"database_specific":{"severity":"low"},"ecosystem_specific":{"SEVERITY":"high","Fixed_Version":"2.0"}}]}`))
	writeFeedManifest(t, dir, 1, "Exact Only")
	feed, err := NewDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	matches, covered := feed.Match(Snapshot{Ecosystem: "Exact Only", Packages: []Package{{Name: "component", Version: "1.0"}}})
	if !covered || len(matches) != 1 || matches[0].Severity != "low" || matches[0].FixedVersion != "2.0" {
		t.Fatalf("covered=%v matches=%#v", covered, matches)
	}
}

func TestMatcherMetadataConflictReloadRetainsLastGoodIndex(t *testing.T) {
	dir := t.TempDir()
	writeFeedFile(t, dir, []byte(`{"id":"ADV-GOOD-1","database_specific":{"Severity":"high"},"affected":[{"package":{"ecosystem":"Exact Only","name":"component"},"versions":["1.0"],"ecosystem_specific":{"Fixed_Version":"2.0"}}]}`))
	writeFeedManifest(t, dir, 1, "Exact Only")
	feed, err := NewDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}

	writeFeedFile(t, dir, []byte(`{"id":"ADV-SECRET-1","database_specific":{"severity":"critical","Severity":"low"},"affected":[{"package":{"ecosystem":"Exact Only","name":"secret-package"},"versions":["1.0"]}]}`))
	if _, err := feed.Reload(); err == nil {
		t.Fatal("ambiguous matcher metadata reload unexpectedly succeeded")
	} else if strings.Contains(err.Error(), "ADV-SECRET-1") || strings.Contains(err.Error(), "secret-package") {
		t.Fatalf("reload error exposed feed content: %v", err)
	}
	matches, covered := feed.Match(Snapshot{Ecosystem: "Exact Only", Packages: []Package{{Name: "component", Version: "1.0"}}})
	if !covered || len(matches) != 1 || matches[0].AdvisoryID != "ADV-GOOD-1" || matches[0].Severity != "high" || matches[0].FixedVersion != "2.0" {
		t.Fatalf("last good index lost: covered=%v matches=%#v", covered, matches)
	}
}

func TestAdditiveFeedRetainsMatcherMetadataAliasCompatibility(t *testing.T) {
	dir := t.TempDir()
	writeFeedFile(t, dir, []byte(`{"id":"ADV-1","database_specific":{"severity":"high","Severity":"low"},"affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.0"]}]}`))
	feed, err := NewDirectory(dir)
	if err != nil {
		t.Fatalf("additive metadata compatibility regressed: %v", err)
	}
	matches, covered := feed.Match(Snapshot{Ecosystem: "Debian:12", Packages: []Package{{Name: "openssl", Version: "1.0"}}})
	if covered || len(matches) != 1 {
		t.Fatalf("covered=%v matches=%#v", covered, matches)
	}
}

func TestManifestRejectsInvalidUTF8RecordButAdditiveRemainsCompatible(t *testing.T) {
	prefix := []byte(`{"id":"ADV-1","summary":"`)
	suffix := []byte(`","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.0"]}]}`)
	record := append(append(prefix, 0xff), suffix...)

	dir := t.TempDir()
	writeFeedFile(t, dir, record)
	writeFeedManifest(t, dir, 1, "Debian:12")
	if _, err := NewDirectory(dir); err == nil {
		t.Fatal("invalid UTF-8 authoritative record unexpectedly accepted")
	}
	if err := os.Remove(filepath.Join(dir, "manifest.json")); err != nil {
		t.Fatal(err)
	}
	feed, err := NewDirectory(dir)
	if err != nil {
		t.Fatalf("additive invalid UTF-8 compatibility regressed: %v", err)
	}
	if _, covered := feed.Match(Snapshot{Ecosystem: "Debian:12", Packages: []Package{{Name: "openssl", Version: "1.0"}}}); covered {
		t.Fatal("additive feed unexpectedly received close authority")
	}
}

func TestUnsupportedAuthoritativeApplicabilityReloadRetainsLastGoodIndex(t *testing.T) {
	dir := t.TempDir()
	recordPath := filepath.Join(dir, "feed.json")
	writeFeedFile(t, dir, []byte(`{"id":"DSA-GOOD-1","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.0"]}]}`))
	writeFeedManifest(t, dir, 1, "Debian:12")
	feed, err := NewDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	bad := []byte(`[
{"id":"DSA-GOOD-1","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.0"]}]},
{"id":"DSA-SECRET-1","affected":[{"package":{"ecosystem":"Debian:12","name":"secret-package"},"ranges":[{"type":"SEMVER","events":[{"introduced":"secret-version"}]}]}]}
]`)
	if err := os.WriteFile(recordPath, bad, 0o600); err != nil {
		t.Fatal(err)
	}
	writeFeedManifest(t, dir, 2, "Debian:12")
	if _, err := feed.Reload(); err == nil {
		t.Fatal("unsupported authoritative reload unexpectedly succeeded")
	} else if strings.Contains(err.Error(), "DSA-SECRET-1") || strings.Contains(err.Error(), "secret-package") ||
		strings.Contains(err.Error(), "secret-version") {
		t.Fatalf("reload error exposed applicability content: %v", err)
	}
	matches, covered := feed.Match(Snapshot{Ecosystem: "Debian:12", Packages: []Package{{Name: "openssl", Version: "1.0"}}})
	if !covered || len(matches) != 1 || matches[0].AdvisoryID != "DSA-GOOD-1" {
		t.Fatalf("last good index lost: covered=%v matches=%#v", covered, matches)
	}
}

func writeFeedFile(t *testing.T, dir string, payload []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "feed.json"), payload, 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeFeedManifest(t *testing.T, dir string, recordCount int, ecosystems ...string) {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"schema_version": 1, "record_count": recordCount, "complete_ecosystems": ecosystems,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), payload, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestDirectoryRejectsSymlinkedManifest(t *testing.T) {
	dir := t.TempDir()
	record := []byte(`{"id":"DSA-1","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.0"]}]}`)
	if err := os.WriteFile(filepath.Join(dir, "record.json"), record, 0o600); err != nil {
		t.Fatal(err)
	}
	external := filepath.Join(t.TempDir(), "manifest.json")
	manifest := []byte(`{"schema_version":1,"record_count":1,"complete_ecosystems":["Debian:12"]}`)
	if err := os.WriteFile(external, manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(external, filepath.Join(dir, "manifest.json")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := NewDirectory(dir); err == nil {
		t.Fatal("symlinked manifest unexpectedly accepted")
	}
}

func TestParseSnapshotBoundsAndDeduplicates(t *testing.T) {
	data := map[string]any{
		"attack_type": "package_inventory", "schema_version": 1,
		"ecosystem": "Debian:12", "complete": true,
		"packages": []any{
			map[string]any{"name": "openssl", "version": "3.0.1"},
			map[string]any{"name": "openssl", "version": "3.0.1"},
		},
	}
	snapshot, recognized, err := ParseSnapshot(data)
	if err != nil || !recognized || len(snapshot.Packages) != 1 {
		t.Fatalf("snapshot=%#v recognized=%v err=%v", snapshot, recognized, err)
	}
	if _, recognized, err := ParseSnapshot(map[string]any{"attack_type": "misconfig"}); err != nil || recognized {
		t.Fatalf("non-inventory recognized=%v err=%v", recognized, err)
	}
}

func TestParseSnapshotRejectsInvisiblePackageIdentity(t *testing.T) {
	invisible := []string{"\t", "\v", "\f", "\u0085", "\u00a0", "\u200b", "\u202e"}
	for _, marker := range invisible {
		for _, field := range []string{"name", "version"} {
			t.Run(field+fmt.Sprintf("_%U", []rune(marker)[0]), func(t *testing.T) {
				pkg := map[string]any{"name": "openssl", "version": "3.0.1"}
				pkg[field] = pkg[field].(string) + marker + "secret"
				_, recognized, err := ParseSnapshot(map[string]any{
					"attack_type": "package_inventory", "schema_version": 1,
					"ecosystem": "Debian:12", "complete": true,
					"packages": []any{pkg},
				})
				if !recognized || err == nil || strings.Contains(err.Error(), "secret") {
					t.Fatalf("recognized=%v err=%v, want fixed rejection", recognized, err)
				}
			})
		}
	}
}

func TestParseSnapshotRejectsInvalidDebianPackageGrammar(t *testing.T) {
	for _, ecosystem := range []string{"Debian:12", "Ubuntu:22.04:LTS"} {
		for _, name := range []string{"OpenSSL", "open_ssl", "o", ".openssl", "lib/ssl", "包名"} {
			t.Run(ecosystem+"_"+name, func(t *testing.T) {
				_, recognized, err := ParseSnapshot(map[string]any{
					"attack_type": "package_inventory", "schema_version": 1,
					"ecosystem": ecosystem, "complete": true,
					"packages": []any{map[string]any{"name": name, "version": "1:3.0~rc1+git-2"}},
				})
				if !recognized || err == nil || err.Error() != "vuln inventory: invalid package identity" {
					t.Fatalf("recognized=%v err=%v, want fixed rejection", recognized, err)
				}
			})
		}
	}
}

func TestParseSnapshotRejectsInvisibleOrOversizedEcosystem(t *testing.T) {
	for _, marker := range []string{"\t", "\v", "\f", "\u0085", "\u00a0", "\u200b", "\u202e"} {
		t.Run(fmt.Sprintf("invisible_%U", []rune(marker)[0]), func(t *testing.T) {
			_, recognized, err := ParseSnapshot(map[string]any{
				"attack_type": "package_inventory", "schema_version": 1,
				"ecosystem": "Debian:" + marker + "secret", "complete": true,
				"packages": []any{map[string]any{"name": "openssl", "version": "3.0.1"}},
			})
			if !recognized || err == nil || strings.Contains(err.Error(), "secret") {
				t.Fatalf("recognized=%v err=%v, want fixed rejection", recognized, err)
			}
		})
	}

	exact := strings.Repeat("a", maxEcosystemLength)
	for _, test := range []struct {
		name      string
		ecosystem string
		wantErr   bool
	}{
		{name: "exact byte limit", ecosystem: exact},
		{name: "over byte limit", ecosystem: exact + "a", wantErr: true},
		{name: "ASCII internal space", ecosystem: "Rocky Linux:9"},
		{name: "visible unicode", ecosystem: "可见 Ecosystem:1"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, recognized, err := ParseSnapshot(map[string]any{
				"attack_type": "package_inventory", "schema_version": 1,
				"ecosystem": test.ecosystem, "complete": true,
				"packages": []any{map[string]any{"name": "openssl", "version": "3.0.1"}},
			})
			if !recognized || (err != nil) != test.wantErr {
				t.Fatalf("recognized=%v err=%v, wantErr=%v", recognized, err, test.wantErr)
			}
		})
	}
}

func TestParseSnapshotKeepsVisibleIdentityAndEdgeTrim(t *testing.T) {
	snapshot, recognized, err := ParseSnapshot(map[string]any{
		"attack_type": "package_inventory", "schema_version": 1,
		"ecosystem": " Rocky Linux:9 ", "complete": true,
		"packages": []any{map[string]any{
			"name": " libstdc++6 ", "version": " 1:3.0.7-28.el9_5.2 ",
		}},
	})
	if err != nil || !recognized || len(snapshot.Packages) != 1 {
		t.Fatalf("snapshot=%#v recognized=%v err=%v", snapshot, recognized, err)
	}
	if got := snapshot.Packages[0]; got.Name != "libstdc++6" || got.Version != "1:3.0.7-28.el9_5.2" {
		t.Fatalf("package=%#v, want trimmed visible identity", got)
	}
	if snapshot.Ecosystem != "Rocky Linux:9" {
		t.Fatalf("ecosystem=%q, want trimmed visible identity", snapshot.Ecosystem)
	}
}

func TestCMSInventoryMatchesExactVersionsPerSiteAndRejectsRanges(t *testing.T) {
	dir := t.TempDir()
	record := []byte(`{"id":"WP-TEST-1","aliases":["CVE-2026-9"],"affected":[{"package":{"ecosystem":"SentinelEDR CMS:wordpress-core","name":"wordpress"},"versions":["6.7.1"],"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"6.7.2"}]}],"ecosystem_specific":{"fixed_version":"6.7.2"}}]}`)
	if err := os.WriteFile(filepath.Join(dir, "wordpress.json"), record, 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := []byte(`{"schema_version":1,"record_count":1,"complete_ecosystems":["SentinelEDR CMS:wordpress-core"]}`)
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	feed, err := NewDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, recognized, err := ParseCMSSnapshot(map[string]any{
		"attack_type": "cms_inventory", "schema_version": 1,
		"ecosystem": WordPressCoreEcosystem, "complete": true,
		"components": []any{
			map[string]any{"name": "wordpress", "version": "6.7.1", "kind": "core", "instance_key": "/www/a", "site_root": "/www/a"},
			map[string]any{"name": "wordpress", "version": "6.7.1", "kind": "core", "instance_key": "/www/b", "site_root": "/www/b"},
			map[string]any{"name": "wordpress", "version": "6.7.0", "kind": "core", "instance_key": "/www/c", "site_root": "/www/c"},
		},
	})
	if err != nil || !recognized {
		t.Fatalf("recognized=%v err=%v", recognized, err)
	}
	matches, covered := feed.Match(snapshot)
	if !covered || len(matches) != 2 {
		t.Fatalf("covered=%v matches=%#v", covered, matches)
	}
	if matches[0].InstanceKey == matches[1].InstanceKey || matches[0].SiteRoot == "" || matches[1].SiteRoot == "" || matches[0].FixedVersion != "6.7.2" {
		t.Fatalf("instances collapsed: %#v", matches)
	}
}

func TestParseCMSSnapshotRejectsSpoofedScopeAndUnsafeRoot(t *testing.T) {
	tests := []map[string]any{
		{
			"attack_type": "cms_inventory", "schema_version": 1,
			"ecosystem": "WordPress", "components": []any{},
		},
		{
			"attack_type": "cms_inventory", "schema_version": 1,
			"ecosystem": WordPressCoreEcosystem,
			"components": []any{map[string]any{
				"name": "wordpress", "version": "6.7.1", "kind": "core",
				"instance_key": "/www/a/../secret", "site_root": "/www/a/../secret",
			}},
		},
		{
			"attack_type": "cms_inventory", "schema_version": 1,
			"ecosystem": EyouCMSCoreEcosystem,
			"components": []any{map[string]any{
				"name": "wordpress", "version": "1.6.7", "kind": "core",
				"instance_key": "/www/a", "site_root": "/www/a",
			}},
		},
	}
	for i, data := range tests {
		if _, recognized, err := ParseCMSSnapshot(data); err == nil || !recognized {
			t.Fatalf("case %d recognized=%v err=%v", i, recognized, err)
		}
	}
}

func TestCMSRootVisibleIdentityBoundary(t *testing.T) {
	exact := "/" + strings.Repeat("a", maxInstanceKeyLen-1)
	for _, value := range []string{
		"/www/site root",
		"/www/站点🙂",
		exact,
	} {
		if !validCMSRoot(value) {
			t.Fatalf("validCMSRoot(%q)=false, want true", value)
		}
	}
	for _, value := range []string{
		"/",
		"relative/path",
		exact + "a",
		"/www/a/../secret",
		"/www\\secret",
	} {
		if validCMSRoot(value) {
			t.Fatalf("validCMSRoot(%q)=true, want false", value)
		}
	}
}

func TestParseCMSSnapshotRejectsInvisibleOrMismatchedRootAsWholeSnapshot(t *testing.T) {
	for _, marker := range []string{"\t", "\v", "\f", "\u0085", "\u00a0", "\u200b", "\u202e"} {
		t.Run(fmt.Sprintf("invisible_%U", []rune(marker)[0]), func(t *testing.T) {
			secret := "/www/secret" + marker + "root"
			snapshot, recognized, err := ParseCMSSnapshot(map[string]any{
				"attack_type": "cms_inventory", "schema_version": 1,
				"ecosystem": WordPressCoreEcosystem, "complete": true,
				"components": []any{
					map[string]any{
						"name": "wordpress", "version": "6.7.1", "kind": "core",
						"instance_key": "/www/good", "site_root": "/www/good",
					},
					map[string]any{
						"name": "wordpress", "version": "6.7.1", "kind": "core",
						"instance_key": secret, "site_root": secret,
					},
				},
			})
			if !recognized || err == nil || len(snapshot.Packages) != 0 || strings.Contains(err.Error(), "secret") {
				t.Fatalf("snapshot=%#v recognized=%v err=%v, want fixed whole-snapshot rejection", snapshot, recognized, err)
			}
		})
	}

	snapshot, recognized, err := ParseCMSSnapshot(map[string]any{
		"attack_type": "cms_inventory", "schema_version": 1,
		"ecosystem": WordPressCoreEcosystem, "complete": true,
		"components": []any{map[string]any{
			"name": "wordpress", "version": "6.7.1", "kind": "core",
			"instance_key": "/www/a", "site_root": "/www/b",
		}},
	})
	if !recognized || err == nil || len(snapshot.Packages) != 0 {
		t.Fatalf("snapshot=%#v recognized=%v err=%v, want mismatched-root rejection", snapshot, recognized, err)
	}
}

func TestParseCMSSnapshotRejectsInvisibleVersion(t *testing.T) {
	for _, marker := range []string{"\t", "\v", "\f", "\u0085", "\u00a0", "\u200b", "\u202e"} {
		t.Run(fmt.Sprintf("%U", []rune(marker)[0]), func(t *testing.T) {
			_, recognized, err := ParseCMSSnapshot(map[string]any{
				"attack_type": "cms_inventory", "schema_version": 1,
				"ecosystem": WordPressCoreEcosystem, "complete": true,
				"components": []any{map[string]any{
					"name": "wordpress", "version": "6.7.1" + marker + "secret", "kind": "core",
					"instance_key": "/www/a", "site_root": "/www/a",
				}},
			})
			if !recognized || err == nil || strings.Contains(err.Error(), "secret") {
				t.Fatalf("recognized=%v err=%v, want fixed rejection", recognized, err)
			}
		})
	}
}

func TestParseCMSSnapshotKeepsVisibleVersionAndEdgeTrim(t *testing.T) {
	snapshot, recognized, err := ParseCMSSnapshot(map[string]any{
		"attack_type": "cms_inventory", "schema_version": 1,
		"ecosystem": WordPressCoreEcosystem, "complete": true,
		"components": []any{map[string]any{
			"name": " wordpress ", "version": " v1.2.3-beta+1 ", "kind": " core ",
			"instance_key": " /www/站点 root🙂 ", "site_root": " /www/站点 root🙂 ",
		}},
	})
	if err != nil || !recognized || len(snapshot.Packages) != 1 {
		t.Fatalf("snapshot=%#v recognized=%v err=%v", snapshot, recognized, err)
	}
	if got := snapshot.Packages[0].Version; got != "v1.2.3-beta+1" {
		t.Fatalf("version=%q, want trimmed visible version", got)
	}
	if got := snapshot.Packages[0].InstanceKey; got != "/www/站点 root🙂" || snapshot.Packages[0].SiteRoot != got {
		t.Fatalf("instance/site root=%q/%q, want trimmed visible identity", got, snapshot.Packages[0].SiteRoot)
	}
}

func TestWordPressExtensionInventoryMatchesExactSlugAndVersion(t *testing.T) {
	dir := t.TempDir()
	records := []byte(`[
{"id":"WP-PLUGIN-1","affected":[{"package":{"ecosystem":"SentinelEDR CMS:wordpress-plugin","name":"wordfence"},"versions":["8.0.3"],"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"8.0.4"}]}],"ecosystem_specific":{"fixed_version":"8.0.4"}}]},
{"id":"WP-THEME-1","affected":[{"package":{"ecosystem":"SentinelEDR CMS:wordpress-theme","name":"twentytwentysix"},"versions":["1.2"]}]}
]`)
	if err := os.WriteFile(filepath.Join(dir, "wordpress-extensions.json"), records, 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := []byte(`{"schema_version":1,"record_count":2,"complete_ecosystems":["SentinelEDR CMS:wordpress-plugin","SentinelEDR CMS:wordpress-theme"]}`)
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	feed, err := NewDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}

	snapshot, recognized, err := ParseCMSSnapshot(map[string]any{
		"attack_type": "cms_inventory", "schema_version": 1,
		"ecosystem": WordPressPluginEcosystem, "complete": true,
		"components": []any{
			map[string]any{"name": "wordfence", "version": "8.0.3", "kind": "plugin", "instance_key": "/www/a", "site_root": "/www/a"},
			map[string]any{"name": "wordfence", "version": "8.0.2", "kind": "plugin", "instance_key": "/www/b", "site_root": "/www/b"},
		},
	})
	if err != nil || !recognized {
		t.Fatalf("recognized=%v err=%v", recognized, err)
	}
	matches, covered := feed.Match(snapshot)
	if !covered || len(matches) != 1 || matches[0].Component != "wordfence" || matches[0].Kind != "plugin" ||
		matches[0].InstanceKey != "/www/a" || matches[0].FixedVersion != "8.0.4" {
		t.Fatalf("covered=%v matches=%#v", covered, matches)
	}
}

func TestParseCMSSnapshotRejectsUnsafeWordPressExtensionIdentity(t *testing.T) {
	for i, component := range []map[string]any{
		{"name": "../wordfence", "version": "8.0.3", "kind": "plugin", "instance_key": "/www/a", "site_root": "/www/a"},
		{"name": "WordFence", "version": "8.0.3", "kind": "plugin", "instance_key": "/www/a", "site_root": "/www/a"},
		{"name": "wordfence", "version": "8.0.3", "kind": "theme", "instance_key": "/www/a", "site_root": "/www/a"},
	} {
		_, recognized, err := ParseCMSSnapshot(map[string]any{
			"attack_type": "cms_inventory", "schema_version": 1,
			"ecosystem": WordPressPluginEcosystem, "components": []any{component},
		})
		if !recognized || err == nil {
			t.Fatalf("case %d recognized=%v err=%v", i, recognized, err)
		}
	}
}

func TestEyouCMSWeappInventoryMatchesOnlyExactCodeAndVersion(t *testing.T) {
	dir := t.TempDir()
	records := []byte(`[
{"id":"EYOU-WEAPP-1","affected":[{"package":{"ecosystem":"SentinelEDR CMS:eyoucms-weapp","name":"demo0001"},"versions":["v1.2.3"],"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"v9.9.9"}]}],"ecosystem_specific":{"fixed_version":"v1.2.4"}}]}
]`)
	if err := os.WriteFile(filepath.Join(dir, "eyoucms-weapps.json"), records, 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := []byte(`{"schema_version":1,"record_count":1,"complete_ecosystems":["SentinelEDR CMS:eyoucms-weapp"]}`)
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	feed, err := NewDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}

	snapshot, recognized, err := ParseCMSSnapshot(map[string]any{
		"attack_type": "cms_inventory", "schema_version": 1,
		"ecosystem": EyouCMSWeappEcosystem, "complete": true,
		"components": []any{
			map[string]any{"name": "demo0001", "version": "v1.2.3", "kind": "plugin", "instance_key": "/www/a", "site_root": "/www/a"},
			map[string]any{"name": "demo0001", "version": "v1.2.2", "kind": "plugin", "instance_key": "/www/b", "site_root": "/www/b"},
		},
	})
	if err != nil || !recognized {
		t.Fatalf("recognized=%v err=%v", recognized, err)
	}
	matches, covered := feed.Match(snapshot)
	if !covered || len(matches) != 1 || matches[0].Component != "demo0001" || matches[0].Kind != "plugin" ||
		matches[0].InstanceKey != "/www/a" || matches[0].FixedVersion != "v1.2.4" {
		t.Fatalf("covered=%v matches=%#v", covered, matches)
	}
}

func TestDirectoryMatchWorkBudgetIsExactAndAllOrNothing(t *testing.T) {
	records := []byte(`[
{"id":"DSA-OPENSSL-1","summary":"openssl issue","aliases":["CVE-2026-1"],"affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.0"],"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0"}]}]}]},
{"id":"DSA-CURL-1","summary":"curl issue","affected":[{"package":{"ecosystem":"Debian:12","name":"curl"},"versions":["1.0"]}]}
]`)

	for _, authoritative := range []bool{false, true} {
		name := "additive"
		if authoritative {
			name = "authoritative"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "feed.json"), records, 0o600); err != nil {
				t.Fatal(err)
			}
			if authoritative {
				manifest := []byte(`{"schema_version":1,"record_count":2,"complete_ecosystems":["Debian:12"]}`)
				if err := os.WriteFile(filepath.Join(dir, "manifest.json"), manifest, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			feed, err := NewDirectory(dir)
			if err != nil {
				t.Fatal(err)
			}
			snapshot := Snapshot{Ecosystem: "Debian:12", Packages: []Package{
				{Name: "curl", Version: "1.0"},
				{Name: "openssl", Version: "1.0"},
			}}
			exact, ok := directoryMatchWork(feed.idx.Load(), snapshot, ^uint64(0))
			if !ok || exact == 0 {
				t.Fatalf("exact work=%d ok=%v", exact, ok)
			}
			matches, covered := feed.matchWithLimits(snapshot, exact, maxDirectoryMatches)
			if len(matches) != 2 || covered != authoritative {
				t.Fatalf("exact budget covered=%v matches=%#v", covered, matches)
			}
			matches, covered = feed.matchWithLimits(snapshot, exact-1, maxDirectoryMatches)
			if matches != nil || covered {
				t.Fatalf("overflow returned partial authority: covered=%v matches=%#v", covered, matches)
			}
		})
	}
}

func TestDirectoryMatchWorkChargesRepeatedPackageFanout(t *testing.T) {
	dir := t.TempDir()
	record := []byte(`{"id":"DSA-1","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.0","2.0"]}]}`)
	if err := os.WriteFile(filepath.Join(dir, "feed.json"), record, 0o600); err != nil {
		t.Fatal(err)
	}
	feed, err := NewDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	one := Snapshot{Ecosystem: "Debian:12", Packages: []Package{{Name: "openssl", Version: "1.0"}}}
	two := Snapshot{Ecosystem: "Debian:12", Packages: []Package{
		{Name: "openssl", Version: "1.0"},
		{Name: "openssl", Version: "2.0"},
	}}
	oneWork, ok := directoryMatchWork(feed.idx.Load(), one, ^uint64(0))
	if !ok {
		t.Fatal("single package work was not representable")
	}
	twoWork, ok := directoryMatchWork(feed.idx.Load(), two, ^uint64(0))
	if !ok || twoWork != oneWork*2 {
		t.Fatalf("repeated fanout work=%d, want %d", twoWork, oneWork*2)
	}
	if matches, covered := feed.matchWithLimits(two, oneWork, maxDirectoryMatches); matches != nil || covered {
		t.Fatalf("single-package budget authorized repeated fanout: covered=%v matches=%#v", covered, matches)
	}
	if matches, _ := feed.matchWithLimits(two, twoWork, maxDirectoryMatches); len(matches) != 1 {
		// 同一 advisory/package/instance 的事实身份保持单行聚合语义；两个版本
		// 仍分别消耗候选扫描与聚合预算。
		t.Fatalf("exact repeated fanout returned %d matches", len(matches))
	}
}

func TestDirectoryAggregatesInstalledVersionsIntoStableFact(t *testing.T) {
	dir := t.TempDir()
	record := []byte(`{
  "id":"DSA-1",
  "affected":[
    {"package":{"ecosystem":"Debian:12","name":"openssl"},"severity":[{"score":"3.0"}],"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0"}]}]},
    {"package":{"ecosystem":"Debian:12","name":"openssl"},"severity":[{"score":"9.8"}],"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"1.5"},{"fixed":"3.0"}]}]}
  ]
}`)
	if err := os.WriteFile(filepath.Join(dir, "feed.json"), record, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(`{"schema_version":1,"record_count":1,"complete_ecosystems":["Debian:12"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	feed, err := NewDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}

	orders := [][]Package{
		{{Name: "openssl", Version: "1.0"}, {Name: "openssl", Version: "2.5"}, {Name: "openssl", Version: "1.6"}},
		{{Name: "openssl", Version: "1.6"}, {Name: "openssl", Version: "1.0"}, {Name: "openssl", Version: "2.5"}},
	}
	for _, packages := range orders {
		matches, covered := feed.Match(Snapshot{Ecosystem: "Debian:12", Packages: packages})
		if !covered || len(matches) != 1 {
			t.Fatalf("covered=%v matches=%#v", covered, matches)
		}
		match := matches[0]
		if match.Version != "1.6" || match.Severity != "critical" || match.FixedVersion != "3.0" {
			t.Fatalf("aggregated match=%#v", match)
		}
	}
}

func TestDirectoryInstalledVersionAggregationPreservesAdditiveFirstRecord(t *testing.T) {
	dir := t.TempDir()
	records := []byte(`[
{"id":"ADV-1","summary":"first","affected":[{"package":{"ecosystem":"Custom","name":"demo"},"versions":["z","a"],"ecosystem_specific":{"fixed_version":"fixed"}}]},
{"id":"ADV-1","summary":"second","affected":[{"package":{"ecosystem":"Custom","name":"demo"},"versions":["z","a"],"ecosystem_specific":{"fixed_version":"other"}}]}
]`)
	if err := os.WriteFile(filepath.Join(dir, "feed.json"), records, 0o600); err != nil {
		t.Fatal(err)
	}
	feed, err := NewDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}

	for _, packages := range [][]Package{
		{{Name: "demo", Version: "z"}, {Name: "demo", Version: "a"}},
		{{Name: "demo", Version: "a"}, {Name: "demo", Version: "z"}},
	} {
		matches, covered := feed.Match(Snapshot{Ecosystem: "Custom", Packages: packages})
		if covered || len(matches) != 1 {
			t.Fatalf("covered=%v matches=%#v", covered, matches)
		}
		if got := matches[0]; got.Version != "a" || got.FixedVersion != "fixed" || got.Summary != "first" {
			t.Fatalf("additive aggregate=%#v", got)
		}
	}
}

func TestDirectoryInstalledVersionFixedMustAdvanceEveryAffectedVersion(t *testing.T) {
	dir := t.TempDir()
	record := []byte(`{
  "id":"DSA-DOWNGRADE-1",
  "affected":[
    {"package":{"ecosystem":"Debian:12","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0"}]}]},
    {"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["5.0"]}
  ]
}`)
	if err := os.WriteFile(filepath.Join(dir, "feed.json"), record, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(`{"schema_version":1,"record_count":1,"complete_ecosystems":["Debian:12"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	feed, err := NewDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}

	for _, packages := range [][]Package{
		{{Name: "openssl", Version: "1.0"}, {Name: "openssl", Version: "5.0"}},
		{{Name: "openssl", Version: "5.0"}, {Name: "openssl", Version: "1.0"}},
	} {
		matches, covered := feed.Match(Snapshot{Ecosystem: "Debian:12", Packages: packages})
		if !covered || len(matches) != 1 {
			t.Fatalf("covered=%v matches=%#v", covered, matches)
		}
		if got := matches[0]; got.FixedVersion != "" {
			t.Fatalf("downgrade candidate survived aggregation: %#v", got)
		}
	}
}

func TestMergeInstalledVersionMatchUnknownFixedConflictIsSticky(t *testing.T) {
	firstCandidate := indexedAffected{}
	aggregate := installedVersionMatch{
		candidate: &firstCandidate,
		match: Match{
			Version:      "a",
			FixedVersion: "fixed-a",
			Severity:     "medium",
		},
	}
	mergeInstalledVersionMatch("Custom", &aggregate, Package{Version: "b"}, "fixed-b", "medium")
	mergeInstalledVersionMatch("Custom", &aggregate, Package{Version: "c"}, "fixed-a", "medium")
	if aggregate.match.FixedVersion != "" || !aggregate.fixedConflict {
		t.Fatalf("conflicting unknown fixed candidates were not held empty: %#v", aggregate)
	}
}

func TestMergeInstalledVersionMatchUsesStableVersionAndLatestFix(t *testing.T) {
	firstCandidate := indexedAffected{}
	orders := []struct {
		initial Package
		fixed   string
		next    Package
		nextFix string
	}{
		{initial: Package{Version: "1.1"}, fixed: "2.0", next: Package{Version: "1.01"}, nextFix: "3.0"},
		{initial: Package{Version: "1.01"}, fixed: "3.0", next: Package{Version: "1.1"}, nextFix: "2.0"},
	}
	for _, test := range orders {
		aggregate := installedVersionMatch{
			candidate:             &firstCandidate,
			newestAffectedVersion: test.initial.Version,
			match: Match{
				Version:      test.initial.Version,
				FixedVersion: test.fixed,
				Severity:     "high",
			},
		}
		mergeInstalledVersionMatch("Debian:12", &aggregate, test.next, test.nextFix, "high")
		finalizeInstalledVersionMatch("Debian:12", &aggregate)
		if aggregate.match.Version != "1.01" || aggregate.match.FixedVersion != "3.0" {
			t.Fatalf("stable merge=%#v", aggregate)
		}
	}
}

func TestDirectoryMatchOutputLimitDoesNotReturnPrefix(t *testing.T) {
	dir := t.TempDir()
	records := []byte(`[
{"id":"DSA-1","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.0"]}]},
{"id":"DSA-2","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"versions":["1.0"]}]}
]`)
	if err := os.WriteFile(filepath.Join(dir, "feed.json"), records, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(`{"schema_version":1,"record_count":2,"complete_ecosystems":["Debian:12"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	feed, err := NewDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := Snapshot{Ecosystem: "Debian:12", Packages: []Package{{Name: "openssl", Version: "1.0"}}}
	exact, ok := directoryMatchWork(feed.idx.Load(), snapshot, ^uint64(0))
	if !ok {
		t.Fatal("match work was not representable")
	}
	if matches, covered := feed.matchWithLimits(snapshot, exact, 1); matches != nil || covered {
		t.Fatalf("output overflow returned prefix: covered=%v matches=%#v", covered, matches)
	}
	if matches, covered := feed.matchWithLimits(snapshot, exact, 2); !covered || len(matches) != 2 {
		t.Fatalf("exact output limit covered=%v matches=%#v", covered, matches)
	}
}

func TestCandidateMatchWorkChargesEveryDynamicApplicabilityClass(t *testing.T) {
	baseRecord := osvRecord{ID: "DSA-1"}
	baseAffected := osvAffected{}
	base := candidateMatchWork(baseRecord, baseAffected)
	tests := map[string]func(*osvRecord, *osvAffected){
		"summary": func(record *osvRecord, _ *osvAffected) { record.Summary = "summary" },
		"alias":   func(record *osvRecord, _ *osvAffected) { record.Aliases = []string{"CVE-2026-1"} },
		"record severity": func(record *osvRecord, _ *osvAffected) {
			record.Severity = []osvSeverity{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N"}}
		},
		"affected severity": func(_ *osvRecord, affected *osvAffected) {
			affected.Severity = []osvSeverity{{Type: "CVSS_V3", Score: "9.8"}}
		},
		"record metadata": func(record *osvRecord, _ *osvAffected) {
			record.DatabaseSpecific = map[string]any{"severity": "high"}
		},
		"affected metadata": func(_ *osvRecord, affected *osvAffected) {
			affected.DatabaseSpecific = map[string]any{"fixed_version": "2.0"}
			affected.EcosystemSpecific = map[string]any{"urgency": "high"}
		},
		"exact version": func(_ *osvRecord, affected *osvAffected) { affected.Versions = []string{"1.0"} },
		"range event": func(_ *osvRecord, affected *osvAffected) {
			affected.Ranges = []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: "2.0"}}}}
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			record := baseRecord
			affected := baseAffected
			mutate(&record, &affected)
			if got := candidateMatchWork(record, affected); got <= base {
				t.Fatalf("dynamic class was not charged: got=%d base=%d", got, base)
			}
		})
	}
}

func TestCandidateMatchWorkChargesSemanticExactComparatorScans(t *testing.T) {
	record := osvRecord{ID: "DSA-1"}
	base := candidateMatchWork(record, osvAffected{})
	listed := "0:1.01-0"
	got := candidateMatchWork(record, osvAffected{Versions: []string{listed}})
	want := base + matchCollectionEntryCost + multiplyMatchWork(matchStringsWork(listed), 9)
	if got != want {
		t.Fatalf("semantic exact work=%d, want %d", got, want)
	}
}

func TestParseCMSSnapshotRejectsUnsafeEyouCMSWeappIdentity(t *testing.T) {
	for i, component := range []map[string]any{
		{"name": "../demo0001", "version": "v1.2.3", "kind": "plugin", "instance_key": "/www/a", "site_root": "/www/a"},
		{"name": "Demo0001", "version": "v1.2.3", "kind": "plugin", "instance_key": "/www/a", "site_root": "/www/a"},
		{"name": "demo0001", "version": "v1.2.3", "kind": "theme", "instance_key": "/www/a", "site_root": "/www/a"},
	} {
		_, recognized, err := ParseCMSSnapshot(map[string]any{
			"attack_type": "cms_inventory", "schema_version": 1,
			"ecosystem": EyouCMSWeappEcosystem, "components": []any{component},
		})
		if !recognized || err == nil {
			t.Fatalf("case %d recognized=%v err=%v", i, recognized, err)
		}
	}
}

func TestAffectedRangeDoesNotFlagFixedVersion(t *testing.T) {
	affected := osvAffected{Ranges: []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: "2.0-1"}}}}}
	if ok, _ := affectedVersion("Debian:12", "2.0-1", affected); ok {
		t.Fatal("fixed boundary must be exclusive")
	}
	if ok, fixed := affectedVersion("Debian:12", "1.9-9", affected); !ok || fixed != "2.0-1" {
		t.Fatalf("affected=%v fixed=%q", ok, fixed)
	}
}

func TestAdditiveRangeFixedVersionSuccessBoundary(t *testing.T) {
	fixedRange := func(fixed string) osvAffected {
		return osvAffected{Ranges: []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: fixed}}}}}
	}
	exact := "2." + strings.Repeat("a", maxPackageVersion-2)
	tests := []struct {
		name      string
		fixed     string
		wantFixed string
	}{
		{name: "safe", fixed: "2.0", wantFixed: "2.0"},
		{name: "exact byte limit", fixed: exact, wantFixed: exact},
		{name: "over byte limit", fixed: exact + "a"},
		{name: "leading whitespace", fixed: " 2.0"},
		{name: "trailing whitespace", fixed: "2.0 "},
		{name: "nul", fixed: "2.0\x00secret"},
		{name: "carriage return", fixed: "2.0\rsecret"},
		{name: "line feed", fixed: "2.0\nsecret"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			matched, fixed := affectedVersion("Debian:12", "1.0", fixedRange(test.fixed))
			if !matched || fixed != test.wantFixed {
				t.Fatalf("affectedVersion()=(%v,%q), want (true,%q)", matched, fixed, test.wantFixed)
			}
		})
	}
}

func TestAffectedVersionProvesFixedAgainstCompleteApplicabilityUnion(t *testing.T) {
	fixedRange := func(introduced, fixed string) osvRange {
		return osvRange{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: introduced}, {Fixed: fixed}}}
	}
	tests := []struct {
		name      string
		ecosystem string
		version   string
		affected  osvAffected
		wantOK    bool
		wantFixed string
	}{
		{
			name:      "single range retains safe fixed",
			ecosystem: "Debian:12",
			version:   "1.0",
			affected:  osvAffected{Ranges: []osvRange{fixedRange("0", "2.0")}},
			wantOK:    true, wantFixed: "2.0",
		},
		{
			name:      "overlap chooses latest covering fixed",
			ecosystem: "Debian:12",
			version:   "1.5",
			affected:  osvAffected{Ranges: []osvRange{fixedRange("0", "2.0"), fixedRange("1.0", "3.0")}},
			wantOK:    true, wantFixed: "3.0",
		},
		{
			name:      "overlap reverse order is identical",
			ecosystem: "Debian:12",
			version:   "1.5",
			affected:  osvAffected{Ranges: []osvRange{fixedRange("1.0", "3.0"), fixedRange("0", "2.0")}},
			wantOK:    true, wantFixed: "3.0",
		},
		{
			name:      "adjacent future range makes first fixed unsafe",
			ecosystem: "Debian:12",
			version:   "1.0",
			affected:  osvAffected{Ranges: []osvRange{fixedRange("0", "2.0"), fixedRange("2.0", "3.0")}},
			wantOK:    true,
		},
		{
			name:      "exact hit cannot borrow unrelated future fixed",
			ecosystem: "Debian:12",
			version:   "1.0",
			affected:  osvAffected{Versions: []string{"1.0"}, Ranges: []osvRange{fixedRange("2.0", "3.0")}},
			wantOK:    true,
		},
		{
			name:      "candidate still exact affected",
			ecosystem: "Debian:12",
			version:   "1.0",
			affected:  osvAffected{Versions: []string{"1.0", "2.0"}, Ranges: []osvRange{fixedRange("0", "2.0")}},
			wantOK:    true,
		},
		{
			name:      "inclusive last affected rejects candidate",
			ecosystem: "Debian:12",
			version:   "1.0",
			affected: osvAffected{Ranges: []osvRange{
				fixedRange("0", "2.0"),
				{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {LastAffected: "2.0"}}},
			}},
			wantOK: true,
		},
		{
			name:      "exclusive limit accepts candidate",
			ecosystem: "Debian:12",
			version:   "1.0",
			affected: osvAffected{Ranges: []osvRange{
				fixedRange("0", "2.0"),
				{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Limit: "2.0"}}},
			}},
			wantOK: true, wantFixed: "2.0",
		},
		{
			name:      "open overlapping range rejects candidate",
			ecosystem: "Debian:12",
			version:   "1.0",
			affected: osvAffected{Ranges: []osvRange{
				fixedRange("0", "2.0"),
				{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}}},
			}},
			wantOK: true,
		},
		{
			name:      "rpm comparator chooses safe latest fixed",
			ecosystem: "Rocky Linux:9",
			version:   "1:3.0.7-27.el9",
			affected: osvAffected{Ranges: []osvRange{
				fixedRange("0", "1:3.0.7-28.el9"),
				fixedRange("1:3.0.7-20.el9", "1:3.0.7-29.el9"),
			}},
			wantOK: true, wantFixed: "1:3.0.7-29.el9",
		},
		{
			name:      "equivalent fixed boundaries use stable byte order",
			ecosystem: "Debian:12",
			version:   "1.0",
			affected: osvAffected{Ranges: []osvRange{
				fixedRange("0", "1.1"),
				fixedRange("0", "1.01"),
			}},
			wantOK: true, wantFixed: "1.01",
		},
		{
			name:      "equivalent fixed boundaries reverse order is stable",
			ecosystem: "Debian:12",
			version:   "1.0",
			affected: osvAffected{Ranges: []osvRange{
				fixedRange("0", "1.01"),
				fixedRange("0", "1.1"),
			}},
			wantOK: true, wantFixed: "1.01",
		},
		{
			name:      "unaffected remains unaffected",
			ecosystem: "Debian:12",
			version:   "4.0",
			affected:  osvAffected{Versions: []string{"1.0"}, Ranges: []osvRange{fixedRange("0", "3.0")}},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			gotOK, gotFixed := affectedVersion(test.ecosystem, test.version, test.affected)
			if gotOK != test.wantOK || gotFixed != test.wantFixed {
				t.Fatalf("affectedVersion()=(%v,%q), want (%v,%q)", gotOK, gotFixed, test.wantOK, test.wantFixed)
			}
		})
	}
}

func TestMatchAffectedGroupIsOrderIndependentAndUnionSafe(t *testing.T) {
	fixedRange := func(introduced, fixed string) osvRange {
		return osvRange{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: introduced}, {Fixed: fixed}}}
	}
	openRange := func(introduced string) osvRange {
		return osvRange{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: introduced}}}
	}
	tests := []struct {
		name         string
		ecosystem    string
		record       osvRecord
		group        []osvAffected
		wantFixed    string
		wantSeverity string
	}{
		{
			name:      "matching siblings choose latest fixed and highest affected severity",
			ecosystem: "Debian:12",
			group: []osvAffected{
				{Ranges: []osvRange{fixedRange("0", "2.0")}, DatabaseSpecific: map[string]any{"severity": "low"}},
				{Ranges: []osvRange{fixedRange("0", "3.0")}, DatabaseSpecific: map[string]any{"severity": "critical"}},
			},
			wantFixed: "3.0", wantSeverity: "critical",
		},
		{
			name:      "sibling exact declaration rejects candidate",
			ecosystem: "Debian:12",
			group: []osvAffected{
				{Ranges: []osvRange{fixedRange("0", "2.0")}},
				{Versions: []string{"2.0"}},
			},
			wantSeverity: "medium",
		},
		{
			name:      "nonmatching future sibling range rejects candidate",
			ecosystem: "Debian:12",
			group: []osvAffected{
				{Ranges: []osvRange{fixedRange("0", "2.0")}},
				{Ranges: []osvRange{fixedRange("2.0", "3.0")}},
			},
			wantSeverity: "medium",
		},
		{
			name:      "nonmatching open sibling range rejects candidate",
			ecosystem: "Debian:12",
			group: []osvAffected{
				{Ranges: []osvRange{fixedRange("0", "2.0")}},
				{Ranges: []osvRange{openRange("2.0")}},
			},
			wantSeverity: "medium",
		},
		{
			name:      "unrelated sibling keeps safe candidate",
			ecosystem: "Debian:12",
			group: []osvAffected{
				{Ranges: []osvRange{fixedRange("0", "2.0")}},
				{Versions: []string{"4.0"}},
			},
			wantFixed: "2.0", wantSeverity: "medium",
		},
		{
			name:      "nonmatching sibling cannot lend severity or fixed",
			ecosystem: "Debian:12",
			group: []osvAffected{
				{Versions: []string{"1.0"}, DatabaseSpecific: map[string]any{"severity": "low"}},
				{Versions: []string{"4.0"}, DatabaseSpecific: map[string]any{"severity": "critical"}, Ranges: []osvRange{fixedRange("4.0", "5.0")}},
			},
			wantSeverity: "low",
		},
		{
			name:      "equivalent sibling fixed values use stable byte order",
			ecosystem: "Debian:12",
			group: []osvAffected{
				{Ranges: []osvRange{fixedRange("0", "1.1")}},
				{Ranges: []osvRange{fixedRange("0", "1.01")}},
			},
			wantFixed: "1.01", wantSeverity: "medium",
		},
		{
			name:      "affected severity wins over shared record fallback",
			ecosystem: "Debian:12",
			record:    osvRecord{DatabaseSpecific: map[string]any{"severity": "critical"}},
			group: []osvAffected{
				{Versions: []string{"1.0"}, DatabaseSpecific: map[string]any{"severity": "low"}},
				{Versions: []string{"1.0"}},
			},
			wantSeverity: "low",
		},
		{
			name:      "unknown comparator conflicting fixed values fail closed",
			ecosystem: "Exact Only",
			group: []osvAffected{
				{Versions: []string{"1.0"}, EcosystemSpecific: map[string]any{"fixed_version": "2.0"}},
				{Versions: []string{"1.0"}, EcosystemSpecific: map[string]any{"fixed_version": "3.0"}},
			},
			wantSeverity: "medium",
		},
		{
			name:      "unknown comparator identical fixed values remain usable",
			ecosystem: "Exact Only",
			group: []osvAffected{
				{Versions: []string{"1.0"}, EcosystemSpecific: map[string]any{"fixed_version": "2.0"}},
				{Versions: []string{"1.0"}, DatabaseSpecific: map[string]any{"fixed_version": "2.0"}},
			},
			wantFixed: "2.0", wantSeverity: "medium",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for _, group := range [][]osvAffected{test.group, reverseAffected(test.group)} {
				matched, fixed, severity := matchAffectedGroup(test.ecosystem, "1.0", test.record, group)
				if !matched || fixed != test.wantFixed || severity != test.wantSeverity {
					t.Fatalf("matchAffectedGroup()=(%v,%q,%q), want (true,%q,%q)", matched, fixed, severity, test.wantFixed, test.wantSeverity)
				}
			}
		})
	}
}

func reverseAffected(values []osvAffected) []osvAffected {
	reversed := append([]osvAffected(nil), values...)
	for left, right := 0, len(reversed)-1; left < right; left, right = left+1, right-1 {
		reversed[left], reversed[right] = reversed[right], reversed[left]
	}
	return reversed
}

func TestDirectoryGroupsSiblingAffectedIntoOneStableFact(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		name := "forward"
		affected := `
{"package":{"ecosystem":"Debian:12","name":"component"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0"}]}],"database_specific":{"severity":"low"}},
{"package":{"ecosystem":"Debian:12","name":"component"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0"}]}],"database_specific":{"severity":"critical"}}`
		if reverse {
			name = "reverse"
			affected = `
{"package":{"ecosystem":"Debian:12","name":"component"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0"}]}],"database_specific":{"severity":"critical"}},
{"package":{"ecosystem":"Debian:12","name":"component"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0"}]}],"database_specific":{"severity":"low"}}`
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writeFeedFile(t, dir, []byte(`{"id":"ADV-1","affected":[`+affected+`]}`))
			writeFeedManifest(t, dir, 1, "Debian:12")
			feed, err := NewDirectory(dir)
			if err != nil {
				t.Fatal(err)
			}
			snapshot := Snapshot{Ecosystem: "Debian:12", Packages: []Package{{Name: "component", Version: "1.0"}}}
			exact, ok := directoryMatchWork(feed.idx.Load(), snapshot, ^uint64(0))
			if !ok || exact == 0 {
				t.Fatalf("match work=%d ok=%v", exact, ok)
			}
			matches, covered := feed.matchWithLimits(snapshot, exact, 1)
			if !covered || len(matches) != 1 || matches[0].FixedVersion != "3.0" || matches[0].Severity != "critical" {
				t.Fatalf("covered=%v matches=%#v", covered, matches)
			}
			if matches, covered := feed.matchWithLimits(snapshot, exact-1, 1); matches != nil || covered {
				t.Fatalf("under-budget match returned authority: covered=%v matches=%#v", covered, matches)
			}
		})
	}
}

func TestSeverityArraysUseHighestSupportedTierIndependentOfOrder(t *testing.T) {
	values := []osvSeverity{
		{Type: "unsupported", Score: "not-a-score"},
		{Type: "CVSS_V3", Score: "2.0"},
		{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
	}
	for _, ordered := range [][]osvSeverity{values, reverseSeverities(values)} {
		if got := highestSeverity(ordered); got != "critical" {
			t.Fatalf("highestSeverity()=%q, want critical", got)
		}
	}
	if got := highestSeverity([]osvSeverity{{Score: "bad"}}); got != "" {
		t.Fatalf("unsupported severity=%q, want empty", got)
	}

	affected := osvAffected{
		DatabaseSpecific: map[string]any{"severity": "low"},
		Severity:         []osvSeverity{{Score: "9.8"}},
	}
	if got := recordSeverity(osvRecord{}, affected); got != "low" {
		t.Fatalf("affected map priority=%q, want low", got)
	}
	record := osvRecord{
		DatabaseSpecific: map[string]any{"severity": "low"},
		Severity:         []osvSeverity{{Score: "9.8"}},
	}
	if got := recordSeverity(record, osvAffected{}); got != "low" {
		t.Fatalf("record map priority=%q, want low", got)
	}
	record = osvRecord{Severity: []osvSeverity{{Score: "2.0"}, {Score: "8.0"}}}
	if got := recordSeverity(record, osvAffected{Severity: []osvSeverity{{Score: "bad"}}}); got != "high" {
		t.Fatalf("record array fallback=%q, want high", got)
	}
}

func reverseSeverities(values []osvSeverity) []osvSeverity {
	reversed := append([]osvSeverity(nil), values...)
	for left, right := 0, len(reversed)-1; left < right; left, right = left+1, right-1 {
		reversed[left], reversed[right] = reversed[right], reversed[left]
	}
	return reversed
}

func TestDirectorySeverityArraysAreStableAndFullyBudgeted(t *testing.T) {
	tests := []struct {
		name     string
		affected bool
	}{
		{name: "affected", affected: true},
		{name: "record"},
	}

	for _, test := range tests {
		for _, reverse := range []bool{false, true} {
			order := "forward"
			if reverse {
				order = "reverse"
			}
			t.Run(test.name+"/"+order, func(t *testing.T) {
				dir := t.TempDir()
				scores := `[{"type":"CVSS_V3","score":"2.0"},{"type":"CVSS_V3","score":"9.8"}]`
				if reverse {
					scores = `[{"type":"CVSS_V3","score":"9.8"},{"type":"CVSS_V3","score":"2.0"}]`
				}
				var payload string
				if test.affected {
					payload = `{"id":"ADV-1","database_specific":{"severity":"low"},"affected":[{"package":{"ecosystem":"Debian:12","name":"component"},"severity":` + scores + `,"versions":["1.0"]}]}`
				} else {
					payload = `{"id":"ADV-1","severity":` + scores + `,"affected":[{"package":{"ecosystem":"Debian:12","name":"component"},"versions":["1.0"]}]}`
				}
				writeFeedFile(t, dir, []byte(payload))
				writeFeedManifest(t, dir, 1, "Debian:12")
				feed, err := NewDirectory(dir)
				if err != nil {
					t.Fatal(err)
				}
				snapshot := Snapshot{Ecosystem: "Debian:12", Packages: []Package{{Name: "component", Version: "1.0"}}}
				exact, ok := directoryMatchWork(feed.idx.Load(), snapshot, ^uint64(0))
				if !ok || exact == 0 {
					t.Fatalf("match work=%d ok=%v", exact, ok)
				}
				matches, covered := feed.matchWithLimits(snapshot, exact, 1)
				if !covered || len(matches) != 1 || matches[0].Severity != "critical" {
					t.Fatalf("covered=%v matches=%#v", covered, matches)
				}
				if matches, covered := feed.matchWithLimits(snapshot, exact-1, 1); matches != nil || covered {
					t.Fatalf("under-budget match returned authority: covered=%v matches=%#v", covered, matches)
				}
			})
		}
	}
}

func TestBoundedAliasesSelectsStableBytewiseTopK(t *testing.T) {
	aliases := make([]string, 0, 69)
	for i := 63; i >= 0; i-- {
		aliases = append(aliases, fmt.Sprintf("ALIAS-%02d", i))
	}
	aliases = append(aliases, " ALIAS-05 ", "", strings.Repeat("x", 257), "CVE-2026-9999")

	want := make([]string, 0, maxAliases)
	for i := 0; i < maxAliases; i++ {
		want = append(want, fmt.Sprintf("ALIAS-%02d", i))
	}
	wantJoined := strings.Join(want, "\x00")
	for _, ordered := range [][]string{aliases, reverseStrings(aliases)} {
		got := boundedAliases(ordered)
		if len(got) != maxAliases || strings.Join(got, "\x00") != wantJoined {
			t.Fatalf("boundedAliases()=%q, want bytewise top-%d %q", got, maxAliases, want)
		}
		if cve := primaryCVE("ADV-1", got); cve != "" {
			t.Fatalf("aliases cap unexpectedly added CVE priority: %q", cve)
		}
	}

	short := []string{" z ", "a", "A", " A ", "a", "b"}
	if got := boundedAliases(short); strings.Join(got, ",") != "A,a,b,z" {
		t.Fatalf("short aliases=%q, want unchanged trim/dedupe/sort semantics", got)
	}
	unicodeAliases := []string{"中", "啊", "é", "ß"}
	forward := boundedAliases(unicodeAliases)
	backward := boundedAliases(reverseStrings(unicodeAliases))
	if strings.Join(forward, "\x00") != strings.Join(backward, "\x00") {
		t.Fatalf("UTF-8 alias order changed selection: forward=%q reverse=%q", forward, backward)
	}
	for _, alias := range forward {
		if !utf8.ValidString(alias) {
			t.Fatalf("bounded alias is not valid UTF-8: %q", alias)
		}
	}
}

func reverseStrings(values []string) []string {
	reversed := append([]string(nil), values...)
	for left, right := 0, len(reversed)-1; left < right; left, right = left+1, right-1 {
		reversed[left], reversed[right] = reversed[right], reversed[left]
	}
	return reversed
}

func TestDirectoryAliasesAndPrimaryCVEAreStableAndFullyBudgeted(t *testing.T) {
	aliases := make([]string, 0, 41)
	for i := 39; i >= 0; i-- {
		aliases = append(aliases, fmt.Sprintf("ZZZ-%02d", i))
	}
	aliases = append(aliases, "CVE-2026-0001")

	var firstAliases string
	for _, reverse := range []bool{false, true} {
		order := "forward"
		ordered := aliases
		if reverse {
			order = "reverse"
			ordered = reverseStrings(aliases)
		}
		t.Run(order, func(t *testing.T) {
			dir := t.TempDir()
			affected := osvAffected{Versions: []string{"1.0"}}
			affected.Package.Ecosystem = "Debian:12"
			affected.Package.Name = "component"
			payload, err := json.Marshal(osvRecord{ID: "ADV-1", Aliases: ordered, Affected: []osvAffected{affected}})
			if err != nil {
				t.Fatal(err)
			}
			writeFeedFile(t, dir, payload)
			writeFeedManifest(t, dir, 1, "Debian:12")
			feed, err := NewDirectory(dir)
			if err != nil {
				t.Fatal(err)
			}
			snapshot := Snapshot{Ecosystem: "Debian:12", Packages: []Package{{Name: "component", Version: "1.0"}}}
			exact, ok := directoryMatchWork(feed.idx.Load(), snapshot, ^uint64(0))
			if !ok || exact == 0 {
				t.Fatalf("match work=%d ok=%v", exact, ok)
			}
			matches, covered := feed.matchWithLimits(snapshot, exact, 1)
			if !covered || len(matches) != 1 || len(matches[0].Aliases) != maxAliases || matches[0].CVE != "CVE-2026-0001" {
				t.Fatalf("covered=%v matches=%#v", covered, matches)
			}
			joined := strings.Join(matches[0].Aliases, "\x00")
			if firstAliases == "" {
				firstAliases = joined
			} else if joined != firstAliases {
				t.Fatalf("alias selection changed with input order")
			}
			if matches, covered := feed.matchWithLimits(snapshot, exact-1, 1); matches != nil || covered {
				t.Fatalf("under-budget match returned authority: covered=%v matches=%#v", covered, matches)
			}
		})
	}
}

func TestDirectoryFixedVersionIsIndependentOfRangeOrder(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		name := "forward"
		ranges := `[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0"}]},{"type":"ECOSYSTEM","events":[{"introduced":"1.0"},{"fixed":"3.0"}]}]`
		if reverse {
			name = "reverse"
			ranges = `[{"type":"ECOSYSTEM","events":[{"introduced":"1.0"},{"fixed":"3.0"}]},{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0"}]}]`
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			payload := []byte(`{"id":"ADV-1","affected":[{"package":{"ecosystem":"Debian:12","name":"component"},"ranges":` + ranges + `}]}`)
			writeFeedFile(t, dir, payload)
			writeFeedManifest(t, dir, 1, "Debian:12")
			feed, err := NewDirectory(dir)
			if err != nil {
				t.Fatal(err)
			}
			matches, covered := feed.Match(Snapshot{Ecosystem: "Debian:12", Packages: []Package{{Name: "component", Version: "1.5"}}})
			if !covered || len(matches) != 1 || matches[0].FixedVersion != "3.0" {
				t.Fatalf("covered=%v matches=%#v", covered, matches)
			}
		})
	}

	t.Run("additive keeps match but drops unrelated fixed", func(t *testing.T) {
		dir := t.TempDir()
		writeFeedFile(t, dir, []byte(`{"id":"ADV-1","affected":[{"package":{"ecosystem":"Debian:12","name":"component"},"versions":["1.0"],"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"2.0"},{"fixed":"3.0"}]}]}]}`))
		feed, err := NewDirectory(dir)
		if err != nil {
			t.Fatal(err)
		}
		matches, covered := feed.Match(Snapshot{Ecosystem: "Debian:12", Packages: []Package{{Name: "component", Version: "1.0"}}})
		if covered || len(matches) != 1 || matches[0].FixedVersion != "" {
			t.Fatalf("covered=%v matches=%#v", covered, matches)
		}
	})
}

func TestAffectedRPMRangeAndUnknownEcosystemFailClosed(t *testing.T) {
	affected := osvAffected{Ranges: []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: "1:3.0.7-28.el9"}}}}}
	if ok, fixed := affectedVersion("Rocky Linux:9", "1:3.0.7-27.el9_5.2", affected); !ok || fixed != "1:3.0.7-28.el9" {
		t.Fatalf("affected=%v fixed=%q", ok, fixed)
	}
	if ok, _ := affectedVersion("SentinelEDR RPM:centos:7", "1:3.0.7-27.el9_5.2", affected); ok {
		t.Fatal("unknown ecosystem range must not be interpreted")
	}
	affected.Versions = []string{"1:3.0.7-27.el9_5.2"}
	if ok, _ := affectedVersion("SentinelEDR RPM:centos:7", "1:3.0.7-27.el9_5.2", affected); !ok {
		t.Fatal("authoritative exact version should remain usable")
	}
}

func TestCVSSV3BaseScore(t *testing.T) {
	tests := []struct {
		vector string
		want   float64
	}{
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8},
		{"CVSS:3.0/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:N", 2.9},
	}
	for _, test := range tests {
		got, ok := cvssV3BaseScore(test.vector)
		if !ok || got != test.want {
			t.Errorf("cvssV3BaseScore(%q)=(%v,%v), want (%v,true)", test.vector, got, ok, test.want)
		}
	}
	if _, ok := cvssV3BaseScore("CVSS:4.0/AV:N"); ok {
		t.Fatal("unsupported vector accepted")
	}
}
