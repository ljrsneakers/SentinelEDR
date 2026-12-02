package pkginventory

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/sentineledr/agent/internal/model"
)

func TestParseDPKGStatusUsesSourcePackageAndDeduplicates(t *testing.T) {
	status := `Package: libssl3
Status: install ok installed
Version: 3.0.2-0ubuntu1.20
Source: openssl (3.0.2-0ubuntu1.20)

Package: openssl
Status: install ok installed
Version: 3.0.2-0ubuntu1.20
Source: openssl

Package: removed-package
Status: deinstall ok config-files
Version: 1.0

Package: zlib1g
Status: install ok installed
Version: 1:1.2.11.dfsg-2ubuntu9.2

Package: libsource-bin
Status: install ok installed
Version: 2.0-1+b1
Source: libsource (2.0-1)
`
	got, complete, err := parseDPKGStatus(strings.NewReader(status), 10)
	if err != nil {
		t.Fatal(err)
	}
	if !complete {
		t.Fatal("complete = false, want true")
	}
	if len(got) != 3 {
		t.Fatalf("packages = %#v, want 3 unique source packages", got)
	}
	if got[0] != (Package{Name: "libsource", Version: "2.0-1"}) {
		t.Fatalf("packages[0] = %#v", got[0])
	}
	if got[1] != (Package{Name: "openssl", Version: "3.0.2-0ubuntu1.20"}) {
		t.Fatalf("packages[1] = %#v", got[1])
	}
	if got[2].Name != "zlib1g" {
		t.Fatalf("packages[2] = %#v", got[2])
	}
}

func TestParseDPKGStatusMarksCappedSnapshotIncomplete(t *testing.T) {
	status := "Package: aa\nStatus: install ok installed\nVersion: 1\n\n" +
		"Package: bb\nStatus: install ok installed\nVersion: 1\n"
	got, complete, err := parseDPKGStatus(strings.NewReader(status), 1)
	if err != nil {
		t.Fatal(err)
	}
	if complete || len(got) != 1 {
		t.Fatalf("complete=%v packages=%#v, want false and one package", complete, got)
	}
}

func TestValidDebianPackageName(t *testing.T) {
	tests := []struct {
		value string
		want  bool
	}{
		{value: "a0", want: true},
		{value: "lib+ssl-3.0", want: true},
		{value: strings.Repeat("a", maxDPKGPackageName), want: true},
		{value: "a"},
		{value: ".aa"},
		{value: "+aa"},
		{value: "-aa"},
		{value: "OpenSSL"},
		{value: "lib_ssl"},
		{value: "lib/ssl"},
		{value: "lib:ssl"},
		{value: "包名"},
		{value: strings.Repeat("a", maxDPKGPackageName+1)},
	}
	for _, test := range tests {
		if got := validDebianPackageName(test.value); got != test.want {
			t.Errorf("validDebianPackageName(%q)=%v, want %v", test.value, got, test.want)
		}
	}
}

func TestValidDebianVersion(t *testing.T) {
	exact := "1" + strings.Repeat("a", maxDPKGVersion-1)
	tests := []struct {
		value string
		want  bool
	}{
		{value: "0", want: true},
		{value: "1.0", want: true},
		{value: "1:3.0~rc1+git-2ubuntu9.2", want: true},
		{value: "0001:2.0-1+b1", want: true},
		{value: "1:2:3-4", want: true},
		{value: "1.0-1-2", want: true},
		{value: "1.0--1", want: true},
		{value: exact, want: true},
		{value: ""},
		{value: ":1"},
		{value: "1:"},
		{value: "x:1"},
		{value: "18446744073709551616:1"},
		{value: "alpha1"},
		{value: "1_0"},
		{value: "1/0"},
		{value: "1.0-"},
		{value: "1.0-1-"},
		{value: "1.0-1-2_3"},
		{value: "1.0:2"},
		{value: "版本1"},
		{value: exact + "a"},
	}
	for _, test := range tests {
		if got := validDebianVersion(test.value); got != test.want {
			t.Errorf("validDebianVersion(%q)=%v, want %v", test.value, got, test.want)
		}
	}
}

func TestValidRPMVersion(t *testing.T) {
	exact := "1" + strings.Repeat("a", maxRPMVersion-1)
	tests := []struct {
		value string
		want  bool
	}{
		{value: "0", want: true},
		{value: "1.0-1", want: true},
		{value: "1:3.0.7-27.el9_5.2", want: true},
		{value: "0001:1.0~rc1^git+1-2.el9_5", want: true},
		{value: "fd431d51-4ae0493b", want: true},
		{value: exact, want: true},
		{value: ""},
		{value: ":1"},
		{value: "1:"},
		{value: "x:1"},
		{value: "18446744073709551616:1"},
		{value: "1.0-"},
		{value: "1-2-3"},
		{value: "1/0-1"},
		{value: "1.0-é"},
		{value: "版本1-1"},
		{value: "._+~^-1"},
		{value: exact + "a"},
	}
	for _, test := range tests {
		if got := validRPMVersion(test.value); got != test.want {
			t.Errorf("validRPMVersion(%q)=%v, want %v", test.value, got, test.want)
		}
	}
}

func TestValidRPMPackageName(t *testing.T) {
	exact := "a" + strings.Repeat("b", maxRPMName-1)
	for _, value := range []string{
		"a", "OpenSSL", "_pkg", "%{name}", "libstdc++", "kernel_core", "python3.11", "pkg-name", exact,
	} {
		if !validRPMPackageName(value) {
			t.Errorf("validRPMPackageName(%q)=false, want true", value)
		}
	}
	for _, value := range []string{
		"", exact + "a", ".pkg", "-pkg", "+pkg", "{pkg}", "bad..name", "bad/name", `bad\name`,
		"bad:name", "bad=name", "bad<name", "bad name", "包名",
	} {
		if validRPMPackageName(value) {
			t.Errorf("validRPMPackageName(%q)=true, want false", value)
		}
	}
}

func TestParseDPKGStatusRejectsInvalidInstalledPackageAndSourceNames(t *testing.T) {
	tests := []struct {
		name     string
		identity string
	}{
		{name: "uppercase package", identity: "Package: OpenSSL"},
		{name: "underscore package", identity: "Package: lib_ssl"},
		{name: "single byte package", identity: "Package: a"},
		{name: "leading punctuation package", identity: "Package: .openssl"},
		{name: "uppercase source", identity: "Package: libssl3\nSource: OpenSSL (3)"},
		{name: "underscore source", identity: "Package: libssl3\nSource: open_ssl"},
		{name: "single byte source", identity: "Package: libssl3\nSource: a (3)"},
	}
	healthy := "Package: healthy\nStatus: hold ok installed\nVersion: 9\n\n"
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			bad := test.identity + "\nStatus: install ok installed\nVersion: 3\n"
			for _, input := range []string{healthy + bad, bad + "\n" + healthy} {
				packages, complete, err := parseDPKGStatus(strings.NewReader(input), 10)
				if err != nil {
					t.Fatal(err)
				}
				if complete || len(packages) != 1 || packages[0] != (Package{Name: "healthy", Version: "9"}) {
					t.Fatalf("complete=%v packages=%#v, want healthy fact and incomplete invalid-name census", complete, packages)
				}
			}
		})
	}
}

func TestParseDPKGStatusRejectsInvalidInstalledVersions(t *testing.T) {
	tests := []struct {
		name     string
		identity string
	}{
		{name: "binary version", identity: "Package: openssl\nVersion: 1_0"},
		{name: "source version", identity: "Package: libssl3\nVersion: 3\nSource: openssl (1_0)"},
		{name: "empty epoch", identity: "Package: openssl\nVersion: :1"},
		{name: "empty revision", identity: "Package: openssl\nVersion: 1.0-"},
		{name: "upstream not digit", identity: "Package: openssl\nVersion: alpha1"},
		{name: "oversized", identity: "Package: openssl\nVersion: 1" + strings.Repeat("a", maxDPKGVersion)},
	}
	healthy := "Package: healthy\nStatus: hold ok installed\nVersion: 9\n\n"
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			bad := test.identity + "\nStatus: install ok installed\n"
			for _, input := range []string{healthy + bad, bad + "\n" + healthy} {
				packages, complete, err := parseDPKGStatus(strings.NewReader(input), 10)
				if err != nil {
					t.Fatal(err)
				}
				if complete || len(packages) != 1 || packages[0] != (Package{Name: "healthy", Version: "9"}) {
					t.Fatalf("complete=%v packages=%#v, want healthy fact and incomplete invalid-version census", complete, packages)
				}
			}
		})
	}
}

func TestParseDPKGStatusKeepsDebianPackageNameAndVersionSyntax(t *testing.T) {
	status := "Package: lib+ssl-3.0\nStatus: install ok installed\nVersion: 1:3.0~rc1+git-2\n"
	packages, complete, err := parseDPKGStatus(strings.NewReader(status), 10)
	if err != nil {
		t.Fatal(err)
	}
	if !complete || len(packages) != 1 || packages[0] != (Package{Name: "lib+ssl-3.0", Version: "1:3.0~rc1+git-2"}) {
		t.Fatalf("complete=%v packages=%#v, want valid package and opaque Debian version", complete, packages)
	}
}

func TestParseDPKGStatusMarksInstalledIdentityOmissionsIncomplete(t *testing.T) {
	tests := []struct {
		name   string
		status string
	}{
		{name: "missing name", status: "Status: install ok installed\nVersion: 1\n"},
		{name: "missing version", status: "Package: openssl\nStatus: install ok installed\n"},
		{name: "empty source", status: "Package: libssl3\nStatus: install ok installed\nVersion: 3\nSource:\n"},
		{name: "unclosed source version", status: "Package: libssl3\nStatus: install ok installed\nVersion: 3\nSource: openssl (3\n"},
		{name: "empty source version", status: "Package: libssl3\nStatus: install ok installed\nVersion: 3\nSource: openssl ()\n"},
		{name: "source trailing text", status: "Package: libssl3\nStatus: install ok installed\nVersion: 3\nSource: openssl (3) trailing\n"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			packages, complete, err := parseDPKGStatus(strings.NewReader(test.status), 10)
			if err != nil {
				t.Fatal(err)
			}
			if complete || len(packages) != 0 {
				t.Fatalf("complete=%v packages=%#v, want incomplete empty census", complete, packages)
			}
		})
	}
}

func TestParseDPKGStatusUsesActualInstalledState(t *testing.T) {
	status := `Package: held
Status: hold ok installed
Version: 1

Package: pending-remove
Status: deinstall ok installed
Version: 2

Package: pending-purge
Status: purge reinstreq installed
Version: 3

Package: removed
Status: deinstall ok config-files
`
	packages, complete, err := parseDPKGStatus(strings.NewReader(status), 10)
	if err != nil {
		t.Fatal(err)
	}
	want := []Package{{Name: "held", Version: "1"}, {Name: "pending-purge", Version: "3"}, {Name: "pending-remove", Version: "2"}}
	if !complete || !reflect.DeepEqual(packages, want) {
		t.Fatalf("complete=%v packages=%#v, want complete actual-installed census %#v", complete, packages, want)
	}
}

// TestParseDPKGStatusCountsFilePresentStates pins that a package whose payload is
// on disk is counted in EVERY dpkg current state except the two that mean the
// payload is gone. The "triggers-awaited"/"triggers-pending" states mean fully
// installed but awaiting trigger processing (a common, persistent state after an
// interrupted `dpkg --configure -a` or `apt`), and "unpacked"/"half-configured"/
// "half-installed" leave an interrupted install with the vulnerable binaries
// extracted — a vulnerable openssl in any of these must still be reported, and the
// census must stay complete. Only "not-installed" and "config-files" (payload
// removed) are excluded. Before the fix these five states were dropped as
// !installed while complete stayed true — a silent false negative letting Center
// close a CVE for a package still on disk.
func TestParseDPKGStatusCountsFilePresentStates(t *testing.T) {
	status := `Package: bash
Status: install ok half-configured
Version: 5.1

Package: curl
Status: install ok triggers-awaited
Version: 7.81

Package: libc6
Status: install ok unpacked
Version: 2.35

Package: openssl
Status: install ok triggers-pending
Version: 3.0

Package: zlib1g
Status: install ok half-installed
Version: 1.2

Package: removed
Status: deinstall ok config-files
Version: 9

Package: absent
Status: purge ok not-installed
Version: 0
`
	packages, complete, err := parseDPKGStatus(strings.NewReader(status), 20)
	if err != nil {
		t.Fatal(err)
	}
	want := []Package{
		{Name: "bash", Version: "5.1"},
		{Name: "curl", Version: "7.81"},
		{Name: "libc6", Version: "2.35"},
		{Name: "openssl", Version: "3.0"},
		{Name: "zlib1g", Version: "1.2"},
	}
	if !complete || !reflect.DeepEqual(packages, want) {
		t.Fatalf("complete=%v packages=%#v, want file-present states counted and payload-absent excluded %#v", complete, packages, want)
	}
}

func TestParseDPKGStatusTreatsTrackedFieldNamesAsASCIICaseInsensitive(t *testing.T) {
	status := `package: libssl3
sTaTuS: hold ok installed
VERSION: 3.0-binary
source: openssl (3.0-source)
`
	packages, complete, err := parseDPKGStatus(strings.NewReader(status), 10)
	if err != nil {
		t.Fatal(err)
	}
	want := []Package{{Name: "openssl", Version: "3.0-source"}}
	if !complete || !reflect.DeepEqual(packages, want) {
		t.Fatalf("complete=%v packages=%#v, want case-insensitive field names and case-sensitive values %#v", complete, packages, want)
	}

	packages, complete, err = parseDPKGStatus(strings.NewReader("package: openssl\nstatus: HOLD ok installed\nversion: 3\n"), 10)
	if err != nil {
		t.Fatal(err)
	}
	if complete || len(packages) != 0 {
		t.Fatalf("complete=%v packages=%#v, want Status value case to remain significant", complete, packages)
	}
	if canonical, ok := canonicalDPKGFieldName("ſource"); ok || canonical != "" {
		t.Fatalf("canonicalDPKGFieldName accepted Unicode case alias %q", canonical)
	}
}

func TestParseDPKGStatusRejectsMissingMalformedOrDuplicateStatus(t *testing.T) {
	tests := []struct {
		name      string
		paragraph string
	}{
		{name: "missing", paragraph: "Package: broken\nVersion: 1\n"},
		{name: "two words", paragraph: "Package: broken\nStatus: install installed\nVersion: 1\n"},
		{name: "four words", paragraph: "Package: broken\nStatus: install ok installed extra\nVersion: 1\n"},
		{name: "unknown desired action", paragraph: "Package: broken\nStatus: pin ok installed\nVersion: 1\n"},
		{name: "unknown error flag", paragraph: "Package: broken\nStatus: install broken installed\nVersion: 1\n"},
		{name: "unknown current state", paragraph: "Package: broken\nStatus: install ok ready\nVersion: 1\n"},
		{name: "duplicate", paragraph: "Package: broken\nStatus: install ok installed\nStatus: hold ok installed\nVersion: 1\n"},
	}
	healthy := "Package: healthy\nStatus: hold ok installed\nVersion: 9\n\n"
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for _, input := range []string{healthy + test.paragraph, test.paragraph + "\n" + healthy} {
				packages, complete, err := parseDPKGStatus(strings.NewReader(input), 10)
				if err != nil {
					t.Fatal(err)
				}
				if complete || len(packages) != 1 || packages[0] != (Package{Name: "healthy", Version: "9"}) {
					t.Fatalf("complete=%v packages=%#v, want healthy positive fact and incomplete census", complete, packages)
				}
			}
		})
	}
}

func TestParseDPKGStatusDoesNotTreatContinuationsAsStatusFields(t *testing.T) {
	status := "Package: openssl\n" +
		"Status: hold ok installed\n" +
		"Version: 3.0\n" +
		"Description: supported package\n" +
		" Status: deinstall ok config-files\n" +
		" Package: curl\n" +
		"\tVersion: 9.9\n" +
		"\tSource: poisoned (9.9)\n" +
		" source: hidden (9.9)\n" +
		"\tcontinuation without colon\n" +
		"\tStatus: purge ok not-installed\n" +
		"Conffiles: list\n" +
		" /etc/example.conf hash\n" +
		"\tSource: still continuation text\n"
	packages, complete, err := parseDPKGStatus(strings.NewReader(status), 10)
	if err != nil {
		t.Fatal(err)
	}
	if !complete || len(packages) != 1 || packages[0] != (Package{Name: "openssl", Version: "3.0"}) {
		t.Fatalf("complete=%v packages=%#v, want one held installed package", complete, packages)
	}
}

func TestParseDPKGStatusRejectsMalformedPhysicalLines(t *testing.T) {
	tests := []struct {
		name      string
		paragraph string
	}{
		{name: "source without colon", paragraph: "Package: libssl3\nStatus: install ok installed\nVersion: 3\nSource openssl (3)\n"},
		{name: "leading garbage", paragraph: "not a control field\nPackage: openssl\nStatus: install ok installed\nVersion: 3\n"},
		{name: "middle garbage", paragraph: "Package: openssl\ninvalid line\nStatus: install ok installed\nVersion: 3\n"},
		{name: "trailing garbage", paragraph: "Package: openssl\nStatus: install ok installed\nVersion: 3\ninvalid line\n"},
		{name: "comment", paragraph: "Package: openssl\n# comments are not valid in dpkg status\nStatus: install ok installed\nVersion: 3\n"},
		{name: "comment with colon", paragraph: "Package: openssl\n# invalid: comment\nStatus: install ok installed\nVersion: 3\n"},
	}
	healthy := "Package: healthy\nStatus: hold ok installed\nVersion: 9\n\n"
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for _, input := range []string{healthy + test.paragraph, test.paragraph + "\n" + healthy} {
				packages, complete, err := parseDPKGStatus(strings.NewReader(input), 10)
				if err != nil {
					t.Fatal(err)
				}
				if complete || len(packages) != 1 || packages[0] != (Package{Name: "healthy", Version: "9"}) {
					t.Fatalf("complete=%v packages=%#v, want healthy fact and incomplete malformed census", complete, packages)
				}
			}
		})
	}
}

func TestParseDPKGStatusRejectsStandaloneGarbageParagraph(t *testing.T) {
	status := "unrecognized garbage paragraph\n\nPackage: openssl\nStatus: install ok installed\nVersion: 3\n"
	packages, complete, err := parseDPKGStatus(strings.NewReader(status), 10)
	if err != nil {
		t.Fatal(err)
	}
	if complete || len(packages) != 1 || packages[0] != (Package{Name: "openssl", Version: "3"}) {
		t.Fatalf("complete=%v packages=%#v, want healthy fact and incomplete standalone garbage paragraph", complete, packages)
	}
}

func TestParseDPKGStatusRejectsContinuationAfterTrackedSimpleField(t *testing.T) {
	tests := []struct {
		name      string
		paragraph string
	}{
		{name: "package", paragraph: "Package: openssl\n hidden package identity\nStatus: install ok installed\nVersion: 3\n"},
		{name: "status", paragraph: "Package: openssl\nStatus: install ok installed\n hidden state\nVersion: 3\n"},
		{name: "version", paragraph: "Package: libssl3\nStatus: install ok installed\nVersion: 3\n Source: openssl (3)\n"},
		{name: "source", paragraph: "Package: libssl3\nStatus: install ok installed\nVersion: 3\nSource: openssl\n (3)\n"},
		{name: "orphan", paragraph: " orphan continuation\nPackage: openssl\nStatus: install ok installed\nVersion: 3\n"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			packages, complete, err := parseDPKGStatus(strings.NewReader(test.paragraph), 10)
			if err != nil {
				t.Fatal(err)
			}
			if complete || len(packages) != 0 {
				t.Fatalf("complete=%v packages=%#v, want simple-field continuation rejected", complete, packages)
			}
		})
	}
}

func TestParseDPKGStatusPreservesSeparatorsCRLFAndEOF(t *testing.T) {
	status := "Package: curl\r\nStatus: install ok installed\r\nVersion: 1\r\n\r\n\r\n" +
		"Package: openssl\r\nStatus: hold ok installed\r\nVersion: 3"
	packages, complete, err := parseDPKGStatus(strings.NewReader(status), 10)
	if err != nil {
		t.Fatal(err)
	}
	want := []Package{{Name: "curl", Version: "1"}, {Name: "openssl", Version: "3"}}
	if !complete || !reflect.DeepEqual(packages, want) {
		t.Fatalf("complete=%v packages=%#v, want complete CRLF/EOF census %#v", complete, packages, want)
	}
}

func TestParseDPKGStatusRejectsDuplicateInstalledIdentityFields(t *testing.T) {
	tests := []struct {
		name      string
		paragraph string
	}{
		{name: "same package", paragraph: "Package: openssl\nPackage: openssl\nStatus: install ok installed\nVersion: 3\n"},
		{name: "different package", paragraph: "Package: openssl\nPackage: curl\nStatus: install ok installed\nVersion: 3\n"},
		{name: "same version", paragraph: "Package: openssl\nStatus: install ok installed\nVersion: 3\nVersion: 3\n"},
		{name: "different version", paragraph: "Package: openssl\nStatus: install ok installed\nVersion: 3\nVersion: 4\n"},
		{name: "same source", paragraph: "Package: libssl3\nStatus: install ok installed\nVersion: 3\nSource: openssl (3)\nSource: openssl (3)\n"},
		{name: "different source", paragraph: "Package: libssl3\nStatus: install ok installed\nVersion: 3\nSource: openssl\nSource: curl (4)\n"},
	}
	healthy := "Package: healthy\nStatus: hold ok installed\nVersion: 9\n\n"
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for _, input := range []string{healthy + test.paragraph, test.paragraph + "\n" + healthy} {
				packages, complete, err := parseDPKGStatus(strings.NewReader(input), 10)
				if err != nil {
					t.Fatal(err)
				}
				if complete || len(packages) != 1 || packages[0] != (Package{Name: "healthy", Version: "9"}) {
					t.Fatalf("complete=%v packages=%#v, want healthy positive fact and incomplete census", complete, packages)
				}
			}
		})
	}
}

func TestParseDPKGStatusRejectsTrackedFieldCaseAliases(t *testing.T) {
	tests := []struct {
		name      string
		paragraph string
	}{
		{name: "package", paragraph: "Package: openssl\nPACKAGE: openssl\nStatus: install ok installed\nVersion: 3\n"},
		{name: "status", paragraph: "Package: openssl\nStatus: install ok installed\nstatus: install ok installed\nVersion: 3\n"},
		{name: "version", paragraph: "Package: openssl\nStatus: install ok installed\nVersion: 3\nversion: 4\n"},
		{name: "source same", paragraph: "Package: libssl3\nStatus: install ok installed\nVersion: 3\nSource: openssl (3)\nsource: openssl (3)\n"},
		{name: "source conflict", paragraph: "Package: libssl3\nStatus: install ok installed\nVersion: 3\nsource: openssl (3)\nSOURCE: curl (4)\n"},
	}
	healthy := "Package: healthy\nStatus: hold ok installed\nVersion: 9\n\n"
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for _, input := range []string{healthy + test.paragraph, test.paragraph + "\n" + healthy} {
				packages, complete, err := parseDPKGStatus(strings.NewReader(input), 10)
				if err != nil {
					t.Fatal(err)
				}
				if complete || len(packages) != 1 || packages[0] != (Package{Name: "healthy", Version: "9"}) {
					t.Fatalf("complete=%v packages=%#v, want healthy fact and incomplete alias-bearing census", complete, packages)
				}
			}
		})
	}
}

func TestParseDPKGStatusRejectsWhitespaceBeforeTrackedFieldColon(t *testing.T) {
	tests := []string{
		"Package: libssl3\nStatus: install ok installed\nVersion: 3\nSource : openssl (3)\n",
		"Package: libssl3\nStatus: install ok installed\nVersion: 3\nsource\t: openssl (3)\n",
	}
	for _, status := range tests {
		packages, complete, err := parseDPKGStatus(strings.NewReader(status), 10)
		if err != nil {
			t.Fatal(err)
		}
		if complete || len(packages) != 0 {
			t.Fatalf("complete=%v packages=%#v, want malformed tracked field name rejected without fallback", complete, packages)
		}
	}
}

func TestValidDPKGFieldName(t *testing.T) {
	tests := []struct {
		value string
		want  bool
	}{
		{value: "Package", want: true},
		{value: "X-Custom.Field_1+2", want: true},
		{value: "!", want: true},
		{value: "0", want: true},
		{value: "", want: false},
		{value: "#Comment", want: false},
		{value: "-Private", want: false},
		{value: "Bad Field", want: false},
		{value: "Bad\tField", want: false},
		{value: "Bad\x00Field", want: false},
		{value: "Sourcé", want: false},
		{value: "Source:", want: false},
		{value: "Field\x7f", want: false},
	}
	for _, test := range tests {
		if got := validDPKGFieldName(test.value); got != test.want {
			t.Errorf("validDPKGFieldName(%q)=%v, want %v", test.value, got, test.want)
		}
	}
}

func TestParseDPKGStatusRejectsInvalidFieldNames(t *testing.T) {
	tests := []struct {
		name  string
		field string
	}{
		{name: "empty", field: ": value"},
		{name: "leading hyphen", field: "-Private: value"},
		{name: "embedded space", field: "Sour ce: openssl (3)"},
		{name: "embedded tab", field: "Bad\tField: value"},
		{name: "unicode long s", field: "ſource: openssl (3)"},
		{name: "non ascii", field: "Sourcé: openssl (3)"},
	}
	healthy := "Package: healthy\nStatus: hold ok installed\nVersion: 9\n\n"
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			bad := "Package: libssl3\nStatus: install ok installed\nVersion: 3\n" + test.field + "\n"
			for _, input := range []string{healthy + bad, bad + "\n" + healthy} {
				packages, complete, err := parseDPKGStatus(strings.NewReader(input), 10)
				if err != nil {
					t.Fatal(err)
				}
				if complete || len(packages) != 1 || packages[0] != (Package{Name: "healthy", Version: "9"}) {
					t.Fatalf("complete=%v packages=%#v, want healthy fact and incomplete invalid-field census", complete, packages)
				}
			}
		})
	}
}

func TestParseDPKGStatusKeepsValidUnknownFieldsCompatible(t *testing.T) {
	status := `Package: openssl
Status: install ok installed
Version: 3
X-Custom.Field_1+2: opaque value
Description: supported package
 continuation: remains opaque
`
	packages, complete, err := parseDPKGStatus(strings.NewReader(status), 10)
	if err != nil {
		t.Fatal(err)
	}
	if !complete || len(packages) != 1 || packages[0] != (Package{Name: "openssl", Version: "3"}) {
		t.Fatalf("complete=%v packages=%#v, want valid unknown field compatibility", complete, packages)
	}
}

func TestParseDPKGStatusRejectsUnknownOnlyParagraph(t *testing.T) {
	unknown := "X-Custom: value\nDescription: extension metadata\n continuation body\n"
	healthy := "Package: openssl\nStatus: install ok installed\nVersion: 3\n"
	for _, input := range []string{unknown + "\n" + healthy, healthy + "\n\n" + unknown} {
		packages, complete, err := parseDPKGStatus(strings.NewReader(input), 10)
		if err != nil {
			t.Fatal(err)
		}
		if complete || len(packages) != 1 || packages[0] != (Package{Name: "openssl", Version: "3"}) {
			t.Fatalf("complete=%v packages=%#v, want healthy fact and incomplete unknown-only stanza", complete, packages)
		}
	}
}

func TestParseDPKGStatusIgnoresDuplicateIdentityInNonInstalledParagraph(t *testing.T) {
	status := `Package: removed
package: renamed
Status: deinstall ok config-files
Version: 1
version: 2
Source: old-source
source: new-source (2)

Package: openssl
Status: install ok installed
Version: 3
`
	packages, complete, err := parseDPKGStatus(strings.NewReader(status), 10)
	if err != nil {
		t.Fatal(err)
	}
	if !complete || len(packages) != 1 || packages[0] != (Package{Name: "openssl", Version: "3"}) {
		t.Fatalf("complete=%v packages=%#v, want duplicate identity in non-installed paragraph ignored", complete, packages)
	}
}

func TestParseDPKGStatusKeepsHealthyFactsWhenLaterInstalledIdentityIsInvalid(t *testing.T) {
	status := `Package: openssl
Status: install ok installed
Version: 3.0
Description: supported package
 continuation with colon: remains compatible
X-Sentinel-Test: ignored

Package: broken
Status: install ok installed
Source: broken (
`
	packages, complete, err := parseDPKGStatus(strings.NewReader(status), 10)
	if err != nil {
		t.Fatal(err)
	}
	if complete || len(packages) != 1 || packages[0] != (Package{Name: "openssl", Version: "3.0"}) {
		t.Fatalf("complete=%v packages=%#v, want one healthy positive fact and incomplete census", complete, packages)
	}
}

func TestParseDPKGStatusIgnoresNonInstalledParagraphWithoutDowngradingCompleteness(t *testing.T) {
	status := `Package: removed-package
Status: deinstall ok config-files

Package: openssl
Status: install ok installed
Version: 3.0
`
	packages, complete, err := parseDPKGStatus(strings.NewReader(status), 10)
	if err != nil {
		t.Fatal(err)
	}
	if !complete || len(packages) != 1 || packages[0] != (Package{Name: "openssl", Version: "3.0"}) {
		t.Fatalf("complete=%v packages=%#v, want complete healthy census", complete, packages)
	}
}

func TestCollectDPKGIdentityRepairEmitsFreshCompleteSnapshot(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "etc", "os-release"), "ID=debian\nVERSION_ID=12\n")
	statusPath := filepath.Join(root, "var", "lib", "dpkg", "status")
	mustWrite(t, statusPath, "Package: openssl\nStatus: install ok installed\n")

	c := New(Config{Root: root, MaxPackages: 10}, nil)
	var events []model.Event
	c.scan(context.Background(), func(event model.Event) error { events = append(events, event); return nil })
	if len(events) != 1 || events[0].Data["complete"] != false {
		t.Fatalf("events=%#v, want one incomplete snapshot", events)
	}

	mustWrite(t, statusPath, "package: libssl3\nstatus: install ok installed\nversion: 3.0-binary\nsource: openssl (3.0)\n")
	c.scan(context.Background(), func(event model.Event) error { events = append(events, event); return nil })
	if len(events) != 2 || events[1].Data["complete"] != true {
		t.Fatalf("events=%#v, want repaired complete snapshot", events)
	}
}

func TestCollectDPKGVersionRepairEmitsFreshCompleteSnapshot(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "etc", "os-release"), "ID=debian\nVERSION_ID=12\n")
	statusPath := filepath.Join(root, "var", "lib", "dpkg", "status")
	mustWrite(t, statusPath, "Package: openssl\nStatus: install ok installed\nVersion: 3_0\n")

	c := New(Config{Root: root, MaxPackages: 10}, nil)
	var events []model.Event
	c.scan(context.Background(), func(event model.Event) error { events = append(events, event); return nil })
	if len(events) != 1 || events[0].Data["complete"] != false {
		t.Fatalf("events=%#v, want one incomplete invalid-version snapshot", events)
	}

	mustWrite(t, statusPath, "Package: openssl\nStatus: install ok installed\nVersion: 1:3.0~rc1+git-2\n")
	c.scan(context.Background(), func(event model.Event) error { events = append(events, event); return nil })
	if len(events) != 2 || events[1].Data["complete"] != true {
		t.Fatalf("events=%#v, want repaired complete version snapshot", events)
	}
}

func TestCollectDPKGStatusRepairEmitsFreshCompleteSnapshot(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "etc", "os-release"), "ID=debian\nVERSION_ID=12\n")
	statusPath := filepath.Join(root, "var", "lib", "dpkg", "status")
	mustWrite(t, statusPath, "Package: openssl\nStatus: hold installed\nVersion: 3.0\n")

	c := New(Config{Root: root, MaxPackages: 10}, nil)
	var events []model.Event
	c.scan(context.Background(), func(event model.Event) error { events = append(events, event); return nil })
	if len(events) != 1 || events[0].Data["complete"] != false {
		t.Fatalf("events=%#v, want one incomplete malformed-status snapshot", events)
	}

	mustWrite(t, statusPath, "Package: openssl\nStatus: hold ok installed\nVersion: 3.0\n")
	c.scan(context.Background(), func(event model.Event) error { events = append(events, event); return nil })
	if len(events) != 2 || events[1].Data["complete"] != true {
		t.Fatalf("events=%#v, want repaired complete status snapshot", events)
	}
}

func TestCollectDPKGDuplicateIdentityRepairEmitsFreshCompleteSnapshot(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "etc", "os-release"), "ID=debian\nVERSION_ID=12\n")
	statusPath := filepath.Join(root, "var", "lib", "dpkg", "status")
	mustWrite(t, statusPath, "Package: openssl\nPackage: curl\nStatus: install ok installed\nVersion: 3.0\n")

	c := New(Config{Root: root, MaxPackages: 10}, nil)
	var events []model.Event
	c.scan(context.Background(), func(event model.Event) error { events = append(events, event); return nil })
	if len(events) != 1 || events[0].Data["complete"] != false {
		t.Fatalf("events=%#v, want one incomplete duplicate-identity snapshot", events)
	}

	mustWrite(t, statusPath, "Package: openssl\nStatus: install ok installed\nVersion: 3.0\n")
	c.scan(context.Background(), func(event model.Event) error { events = append(events, event); return nil })
	if len(events) != 2 || events[1].Data["complete"] != true {
		t.Fatalf("events=%#v, want repaired complete identity snapshot", events)
	}
}

func TestCollectDPKGPhysicalLineRepairEmitsFreshCompleteSnapshot(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "etc", "os-release"), "ID=debian\nVERSION_ID=12\n")
	statusPath := filepath.Join(root, "var", "lib", "dpkg", "status")
	mustWrite(t, statusPath, "Package: libssl3\nStatus: install ok installed\nVersion: 3.0-binary\nSource openssl (3.0)\n")

	c := New(Config{Root: root, MaxPackages: 10}, nil)
	var events []model.Event
	c.scan(context.Background(), func(event model.Event) error { events = append(events, event); return nil })
	if len(events) != 1 || events[0].Data["complete"] != false {
		t.Fatalf("events=%#v, want one incomplete malformed-line snapshot", events)
	}

	mustWrite(t, statusPath, "Package: libssl3\nStatus: install ok installed\nVersion: 3.0-binary\nSource: openssl (3.0)\n")
	c.scan(context.Background(), func(event model.Event) error { events = append(events, event); return nil })
	if len(events) != 2 || events[1].Data["complete"] != true {
		t.Fatalf("events=%#v, want repaired complete physical-line snapshot", events)
	}
}

func TestCollectDPKGUnknownOnlyRepairEmitsFreshCompleteSnapshot(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "etc", "os-release"), "ID=debian\nVERSION_ID=12\n")
	statusPath := filepath.Join(root, "var", "lib", "dpkg", "status")
	healthy := "Package: openssl\nStatus: install ok installed\nVersion: 3.0\n"
	mustWrite(t, statusPath, "X-Custom: orphan metadata\nDescription: no package identity\n\n"+healthy)

	c := New(Config{Root: root, MaxPackages: 10}, nil)
	var events []model.Event
	c.scan(context.Background(), func(event model.Event) error { events = append(events, event); return nil })
	if len(events) != 1 || events[0].Data["complete"] != false {
		t.Fatalf("events=%#v, want one incomplete unknown-only snapshot", events)
	}

	mustWrite(t, statusPath, healthy)
	c.scan(context.Background(), func(event model.Event) error { events = append(events, event); return nil })
	if len(events) != 2 || events[1].Data["complete"] != true {
		t.Fatalf("events=%#v, want repaired complete stanza snapshot", events)
	}
}

func TestCollectUbuntuSnapshotAndChangedOnlyEmission(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "etc", "os-release"), "ID=ubuntu\nVERSION_ID=\"22.04\"\n")
	mustWrite(t, filepath.Join(root, "var", "lib", "dpkg", "status"),
		"Package: curl\nStatus: install ok installed\nVersion: 7.81.0-1ubuntu1.20\n\n")

	c := New(Config{Root: root, MaxPackages: 10}, nil)
	var events []model.Event
	c.scan(context.Background(), func(event model.Event) error { events = append(events, event); return nil })
	c.scan(context.Background(), func(event model.Event) error { events = append(events, event); return nil })
	if len(events) != 1 {
		t.Fatalf("events = %d, want one changed-only snapshot", len(events))
	}
	e := events[0]
	if e.Type != model.EventVuln || e.Data["attack_type"] != "package_inventory" {
		t.Fatalf("event = %#v", e)
	}
	if e.Data["ecosystem"] != "Ubuntu:22.04:LTS" || e.Data["complete"] != true {
		t.Fatalf("data = %#v", e.Data)
	}
	if _, leaked := e.Entities["file"]; leaked {
		t.Fatalf("inventory event unexpectedly exposes a file entity: %#v", e.Entities)
	}
}

func TestCollectRPMFamilyThroughBoundedAdapter(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "etc", "os-release"), "ID=centos\nVERSION_ID=\"7\"\n")
	query := func(_ context.Context, max int) ([]Package, bool, error) {
		if max != 10 {
			t.Fatalf("max = %d, want 10", max)
		}
		return []Package{{Name: "openssl", Version: "1:1.0.2k-26.el7_9"}}, true, nil
	}
	snapshot, err := collect(context.Background(), root, 10, query)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Ecosystem != "SentinelEDR RPM:centos:7" || len(snapshot.Packages) != 1 || !snapshot.Complete {
		t.Fatalf("snapshot = %#v", snapshot)
	}
}

func TestParseRPMQueryUsesSourceNEVRAndFailsClosed(t *testing.T) {
	input := "openssl-libs\t1\t3.0.7\t27.el9_5.2\topenssl-3.0.7-27.el9_5.2.src.rpm\n" +
		"openssl\t1\t3.0.7\t27.el9_5.2\topenssl-3.0.7-27.el9_5.2.src.rpm\n" +
		"gpg-pubkey\t(none)\tfd431d51\t4ae0493b\t(none)\n" +
		"bad-epoch\tnot-a-number\t1\t1.el9\tbad-epoch-1-1.el9.src.rpm\n" +
		"overflow-epoch\t18446744073709551616\t1\t1.el9\toverflow-epoch-1-1.el9.src.rpm\n" +
		"bad-binary-version\t0\t1/0\t1.el9\t(none)\n" +
		"bad-binary-release\t0\t1\t1/el9\t(none)\n" +
		"bad-source-version\t0\t1\t1.el9\tbad-source-version-1/0-1.el9.src.rpm\n" +
		"bad/name\t0\t1\t1.el9\t(none)\n" +
		"valid-binary\t0\t1\t1.el9\tbad/source-1-1.el9.src.rpm\n" +
		"bad-source\t0\t1\t1.el9\tbad-source.rpm\n" +
		"malformed\trow\n"
	packages, complete, err := parseRPMQuery(strings.NewReader(input), 10)
	if err != nil {
		t.Fatal(err)
	}
	if complete {
		t.Fatal("malformed row must make snapshot incomplete")
	}
	if len(packages) != 2 || packages[1] != (Package{Name: "openssl", Version: "1:3.0.7-27.el9_5.2"}) {
		t.Fatalf("packages = %#v", packages)
	}
}

func TestParseRPMQueryInvalidNamePreservesHealthyFactsInEitherOrder(t *testing.T) {
	healthy := "openssl\t1\t3.0.7\t27.el9_5.2\topenssl-3.0.7-27.el9_5.2.src.rpm\n"
	for _, bad := range []string{
		"bad/name\t0\t1\t1.el9\t(none)\n",
		"valid-binary\t0\t1\t1.el9\tbad=source-1-1.el9.src.rpm\n",
	} {
		for _, input := range []string{healthy + bad, bad + healthy} {
			packages, complete, err := parseRPMQuery(strings.NewReader(input), 10)
			if err != nil {
				t.Fatal(err)
			}
			if complete || len(packages) != 1 || packages[0] != (Package{Name: "openssl", Version: "1:3.0.7-27.el9_5.2"}) {
				t.Fatalf("complete=%v packages=%#v, want healthy fact and incomplete invalid-name census", complete, packages)
			}
		}
	}
}

func TestParseRPMQueryInvalidEVRPreservesHealthyFactsInEitherOrder(t *testing.T) {
	healthy := "openssl\t1\t3.0.7\t27.el9_5.2\topenssl-3.0.7-27.el9_5.2.src.rpm\n"
	bad := "poison\t0\t1/0\t1.el9\t(none)\n"
	for _, input := range []string{healthy + bad, bad + healthy} {
		packages, complete, err := parseRPMQuery(strings.NewReader(input), 10)
		if err != nil {
			t.Fatal(err)
		}
		if complete || len(packages) != 1 || packages[0] != (Package{Name: "openssl", Version: "1:3.0.7-27.el9_5.2"}) {
			t.Fatalf("complete=%v packages=%#v, want healthy fact and incomplete invalid-EVR census", complete, packages)
		}
	}
}

func TestRPMOfficialEcosystemMapping(t *testing.T) {
	tests := []struct {
		fields map[string]string
		want   string
	}{
		{map[string]string{"ID": "rocky", "VERSION_ID": "9.5"}, "Rocky Linux:9"},
		{map[string]string{"ID": "almalinux", "VERSION_ID": "8.10"}, "AlmaLinux:8"},
		{map[string]string{"ID": "rhel", "VERSION_ID": "9.5", "CPE_NAME": "cpe:/o:redhat:enterprise_linux:9::baseos"}, "Red Hat:enterprise_linux:9::baseos"},
	}
	for _, test := range tests {
		if got := inventoryEcosystem(test.fields); got != test.want {
			t.Errorf("inventoryEcosystem(%v) = %q, want %q", test.fields, got, test.want)
		}
	}
}

func mustWrite(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}
