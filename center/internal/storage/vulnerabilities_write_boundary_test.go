package storage

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

const (
	testVulnerabilityOrgID    = "11111111-1111-4111-8111-111111111111"
	testVulnerabilityServerID = "22222222-2222-4222-8222-222222222222"
)

func validVulnerabilityFactInput() VulnerabilityFactInput {
	return VulnerabilityFactInput{
		Source: "osv", AdvisoryID: "OSV-1", CVE: "CVE-2026-1", Category: "system",
		Component: "openssl", Version: "3.0.1", FixedVersion: "3.0.2", Severity: "high",
		Summary: "issue", Aliases: []string{"CVE-2026-1"},
	}
}

func TestValidateVulnerabilityFactsBudgetAndCount(t *testing.T) {
	fact := validVulnerabilityFactInput()
	cost, valid := vulnerabilityFactInputCost("osv", fact)
	if !valid {
		t.Fatal("fixture must be valid")
	}
	if err := validateVulnerabilityFactsWithBudget(
		testVulnerabilityOrgID, testVulnerabilityServerID, "osv", []VulnerabilityFactInput{fact}, 1, cost,
	); err != nil {
		t.Fatalf("exact budget: %v", err)
	}
	if err := validateVulnerabilityFactsWithBudget(
		testVulnerabilityOrgID, testVulnerabilityServerID, "osv", []VulnerabilityFactInput{fact}, 1, cost-1,
	); !errors.Is(err, ErrInvalidVulnerabilityFacts) {
		t.Fatalf("budget -1: %v", err)
	}
	if err := validateVulnerabilityFactsWithBudget(
		testVulnerabilityOrgID, testVulnerabilityServerID, "osv", []VulnerabilityFactInput{fact, fact}, 1, cost*2,
	); !errors.Is(err, ErrInvalidVulnerabilityFacts) {
		t.Fatalf("count +1: %v", err)
	}
	tooMany := make([]VulnerabilityFactInput, MaxVulnerabilityFacts+1)
	if err := ValidateVulnerabilityFacts(testVulnerabilityOrgID, testVulnerabilityServerID, "osv", tooMany); !errors.Is(err, ErrInvalidVulnerabilityFacts) {
		t.Fatalf("production count +1: %v", err)
	}
	maximum := make([]VulnerabilityFactInput, MaxVulnerabilityFacts)
	for i := range maximum {
		maximum[i] = fact
		maximum[i].AdvisoryID = fmt.Sprintf("OSV-%05d", i)
	}
	if err := ValidateVulnerabilityFacts(testVulnerabilityOrgID, testVulnerabilityServerID, "osv", maximum); err != nil {
		t.Fatalf("production count exact: %v", err)
	}
}

func TestValidateVulnerabilityFactsRejectsDuplicateStableIdentity(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*VulnerabilityFactInput)
	}{
		{name: "identical", mutate: func(*VulnerabilityFactInput) {}},
		{name: "different mutable values", mutate: func(f *VulnerabilityFactInput) {
			f.Version = "9.9.9"
			f.FixedVersion = "10.0.0"
			f.Category = "web"
			f.Severity = "critical"
			f.Summary = "conflicting second value"
			f.SiteID = "33333333-3333-4333-8333-333333333333"
			f.SiteDocRootProof = "/www/example"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first := validVulnerabilityFactInput()
			second := first
			second.Aliases = append([]string(nil), first.Aliases...)
			tc.mutate(&second)
			if err := ValidateVulnerabilityFacts(
				testVulnerabilityOrgID, testVulnerabilityServerID, "osv",
				[]VulnerabilityFactInput{first, second},
			); !errors.Is(err, ErrInvalidVulnerabilityFacts) {
				t.Fatalf("err=%v", err)
			}
		})
	}

	first := validVulnerabilityFactInput()
	explicitSource := first
	first.Source = ""
	if err := ValidateVulnerabilityFacts(
		testVulnerabilityOrgID, testVulnerabilityServerID, "osv",
		[]VulnerabilityFactInput{first, explicitSource},
	); !errors.Is(err, ErrInvalidVulnerabilityFacts) {
		t.Fatalf("implicit/explicit outer source duplicate err=%v", err)
	}

	last := validVulnerabilityFactInput()
	distinct := last
	distinct.AdvisoryID = "OSV-2"
	if err := ValidateVulnerabilityFacts(
		testVulnerabilityOrgID, testVulnerabilityServerID, "osv",
		[]VulnerabilityFactInput{last, distinct, last},
	); !errors.Is(err, ErrInvalidVulnerabilityFacts) {
		t.Fatalf("duplicate last err=%v", err)
	}

	for _, tc := range []struct {
		name   string
		mutate func(*VulnerabilityFactInput)
	}{
		{name: "advisory", mutate: func(f *VulnerabilityFactInput) { f.AdvisoryID = "OSV-2" }},
		{name: "component", mutate: func(f *VulnerabilityFactInput) { f.Component = "libssl" }},
		{name: "instance", mutate: func(f *VulnerabilityFactInput) { f.InstanceKey = "/www/two" }},
	} {
		t.Run("different "+tc.name, func(t *testing.T) {
			first := validVulnerabilityFactInput()
			second := first
			tc.mutate(&second)
			if err := ValidateVulnerabilityFacts(
				testVulnerabilityOrgID, testVulnerabilityServerID, "osv",
				[]VulnerabilityFactInput{first, second},
			); err != nil {
				t.Fatalf("different stable identity rejected: %v", err)
			}
		})
	}
}

func TestValidateVulnerabilityFactsRejectsBadLastWithoutPrefix(t *testing.T) {
	valid := validVulnerabilityFactInput()
	invalid := valid
	invalid.Summary = strings.Repeat("x", MaxVulnerabilitySummaryBytes+1)
	if frozen, err := freezeVulnerabilityFacts(
		testVulnerabilityOrgID, testVulnerabilityServerID, "osv", []VulnerabilityFactInput{valid, invalid},
	); !errors.Is(err, ErrInvalidVulnerabilityFacts) || frozen != nil {
		t.Fatalf("frozen=%#v err=%v", frozen, err)
	}
}

func TestFreezeVulnerabilityFactsDefaultsAndDeepCopies(t *testing.T) {
	fact := validVulnerabilityFactInput()
	fact.Source = ""
	fact.Category = ""
	aliases := fact.Aliases
	frozen, err := freezeVulnerabilityFacts(
		testVulnerabilityOrgID, testVulnerabilityServerID, "osv", []VulnerabilityFactInput{fact},
	)
	if err != nil {
		t.Fatal(err)
	}
	aliases[0] = "mutated"
	if frozen[0].Source != "osv" || frozen[0].Category != "system" || frozen[0].Severity != "high" ||
		frozen[0].Aliases[0] != "CVE-2026-1" {
		t.Fatalf("frozen=%#v", frozen[0])
	}
}

func TestValidateVulnerabilityFactsFieldFailures(t *testing.T) {
	tests := map[string]func(*VulnerabilityFactInput){
		"source mismatch": func(f *VulnerabilityFactInput) { f.Source = "other" },
		"advisory over":   func(f *VulnerabilityFactInput) { f.AdvisoryID = strings.Repeat("a", MaxVulnerabilityAdvisoryBytes+1) },
		"invalid utf8":    func(f *VulnerabilityFactInput) { f.Summary = string([]byte{0xff}) },
		"newline":         func(f *VulnerabilityFactInput) { f.Component = "open\nssl" },
		"unknown category": func(f *VulnerabilityFactInput) {
			f.Category = "unknown"
		},
		"category whitespace": func(f *VulnerabilityFactInput) { f.Category = " system " },
		"unknown severity":    func(f *VulnerabilityFactInput) { f.Severity = "urgent" },
		"severity uppercase":  func(f *VulnerabilityFactInput) { f.Severity = "HIGH" },
		"too many aliases": func(f *VulnerabilityFactInput) {
			f.Aliases = make([]string, MaxVulnerabilityAliases+1)
		},
		"bad alias": func(f *VulnerabilityFactInput) { f.Aliases = []string{""} },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			fact := validVulnerabilityFactInput()
			mutate(&fact)
			if err := ValidateVulnerabilityFacts(
				testVulnerabilityOrgID, testVulnerabilityServerID, "osv", []VulnerabilityFactInput{fact},
			); !errors.Is(err, ErrInvalidVulnerabilityFacts) {
				t.Fatalf("err=%v", err)
			}
		})
	}
}

func TestVulnerabilityDetailEncodedSizeMatchesJSON(t *testing.T) {
	tests := []struct {
		summary string
		aliases []string
	}{
		{summary: "", aliases: nil},
		{summary: "<>&\t中文\u2028", aliases: []string{"a\\\"b", "emoji😀"}},
	}
	for _, tc := range tests {
		encoded, err := json.Marshal(map[string]any{"summary": tc.summary, "aliases": tc.aliases})
		if err != nil {
			t.Fatal(err)
		}
		if got := vulnerabilityDetailEncodedSize(tc.summary, tc.aliases); got != len(encoded) {
			t.Fatalf("got=%d want=%d json=%s", got, len(encoded), encoded)
		}
	}
}

func TestValidateVulnerabilityFactsRejectsEscapedDetailExpansion(t *testing.T) {
	fact := validVulnerabilityFactInput()
	fact.Summary = strings.Repeat("<", MaxVulnerabilitySummaryBytes)
	fact.Aliases = make([]string, MaxVulnerabilityAliases)
	for i := range fact.Aliases {
		fact.Aliases[i] = strings.Repeat("&", MaxVulnerabilityAliasBytes)
	}
	if rawCost := len(fact.Summary) + len(fact.Aliases)*MaxVulnerabilityAliasBytes; rawCost >= MaxVulnerabilityDetailJSONBytes {
		t.Fatalf("fixture raw cost=%d must only exceed after JSON escaping", rawCost)
	}
	if vulnerabilityDetailEncodedSize(fact.Summary, fact.Aliases) <= MaxVulnerabilityDetailJSONBytes {
		t.Fatal("fixture must exceed encoded detail budget")
	}
	if err := ValidateVulnerabilityFacts(
		testVulnerabilityOrgID, testVulnerabilityServerID, "osv", []VulnerabilityFactInput{fact},
	); !errors.Is(err, ErrInvalidVulnerabilityFacts) {
		t.Fatalf("err=%v", err)
	}
}

func TestValidateVulnerabilityFactsDetailExactAndPlusOne(t *testing.T) {
	fact := validVulnerabilityFactInput()
	fact.Summary = strings.Repeat("a", MaxVulnerabilitySummaryBytes)
	joined := []byte(strings.Repeat("a", MaxVulnerabilityAliases*MaxVulnerabilityAliasBytes))
	fact.Aliases = make([]string, MaxVulnerabilityAliases)
	fillAliases := func() {
		for i := range fact.Aliases {
			start := i * MaxVulnerabilityAliasBytes
			fact.Aliases[i] = string(joined[start : start+MaxVulnerabilityAliasBytes])
		}
	}
	fillAliases()
	need := MaxVulnerabilityDetailJSONBytes - vulnerabilityDetailEncodedSize(fact.Summary, fact.Aliases)
	if need <= 0 {
		t.Fatalf("fixture has no room: need=%d", need)
	}
	for i := 0; i < need/5; i++ {
		joined[i] = '<' // encoding/json expands one byte to six
	}
	for i := need / 5; i < need/5+need%5; i++ {
		joined[i] = '"' // one byte becomes a two-byte escape
	}
	fillAliases()
	if got := vulnerabilityDetailEncodedSize(fact.Summary, fact.Aliases); got != MaxVulnerabilityDetailJSONBytes {
		t.Fatalf("exact encoded detail=%d", got)
	}
	if err := ValidateVulnerabilityFacts(
		testVulnerabilityOrgID, testVulnerabilityServerID, "osv", []VulnerabilityFactInput{fact},
	); err != nil {
		t.Fatalf("exact detail rejected: %v", err)
	}
	joined[need/5+need%5] = '"'
	fillAliases()
	if got := vulnerabilityDetailEncodedSize(fact.Summary, fact.Aliases); got != MaxVulnerabilityDetailJSONBytes+1 {
		t.Fatalf("plus one encoded detail=%d", got)
	}
	if err := ValidateVulnerabilityFacts(
		testVulnerabilityOrgID, testVulnerabilityServerID, "osv", []VulnerabilityFactInput{fact},
	); !errors.Is(err, ErrInvalidVulnerabilityFacts) {
		t.Fatalf("plus one err=%v", err)
	}
}
