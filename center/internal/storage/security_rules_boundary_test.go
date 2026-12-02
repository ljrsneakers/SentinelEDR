package storage

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/rules"
)

func validSecurityRuleForBoundary() rules.Rule {
	now := time.Date(2026, 8, 17, 12, 0, 0, 0, time.UTC)
	return rules.Rule{
		ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Name: "SSH escalation",
		Category: "ssh", Conditions: rules.Conditions{
			Schema: rules.SchemaEventV1, MinSourceScore: 60,
			SourceSeverities: []string{"high"}, RequiredEntityKeys: []string{"ip"},
			DataEquals: map[string]string{"attack_type": "ssh_bruteforce"},
		},
		Score: 85, Severity: "high", Enabled: true, Version: 1,
		CreatedAt: now, UpdatedAt: now,
	}
}

func TestSecurityRuleBoundaryAcceptsCanonicalAndClones(t *testing.T) {
	item := validSecurityRuleForBoundary()
	if err := ValidateSecurityRule(item); err != nil {
		t.Fatal(err)
	}
	cloned := CloneSecurityRules([]rules.Rule{item})
	item.Conditions.SourceSeverities[0] = "low"
	item.Conditions.DataEquals["attack_type"] = "changed"
	if cloned[0].Conditions.SourceSeverities[0] != "high" ||
		cloned[0].Conditions.DataEquals["attack_type"] != "ssh_bruteforce" {
		t.Fatalf("clone retained mutable input: %#v", cloned[0].Conditions)
	}
}

func TestSecurityRuleBoundaryRejectsMalformedSuccess(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*rules.Rule)
	}{
		{"uppercase uuid", func(v *rules.Rule) { v.ID = strings.ToUpper(v.ID) }},
		{"untrimmed name", func(v *rules.Rule) { v.Name = " SSH escalation" }},
		{"name bytes", func(v *rules.Rule) { v.Name = strings.Repeat("界", rules.MaxNameRunes+1) }},
		{"category", func(v *rules.Rule) { v.Category = "SSH" }},
		{"unknown schema", func(v *rules.Rule) { v.Conditions.Schema = "event-v2" }},
		{"unordered set", func(v *rules.Rule) { v.Conditions.SourceSeverities = []string{"low", "high"} }},
		{"duplicate set", func(v *rules.Rule) { v.Conditions.RequiredEntityKeys = []string{"ip", "ip"} }},
		{"data value", func(v *rules.Rule) { v.Conditions.DataEquals["attack_type"] = strings.Repeat("x", 129) }},
		{"version", func(v *rules.Rule) { v.Version = 0 }},
		{"time order", func(v *rules.Rule) { v.UpdatedAt = v.CreatedAt.Add(-time.Second) }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			item := validSecurityRuleForBoundary()
			test.mutate(&item)
			if err := ValidateSecurityRule(item); !errors.Is(err, ErrInvalidSecurityRuleResult) {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func TestSecurityRuleBoundaryRejectsExcessRows(t *testing.T) {
	items := make([]rules.Rule, MaxSecurityRuleLimit+1)
	for i := range items {
		items[i] = validSecurityRuleForBoundary()
	}
	if err := ValidateSecurityRuleList(items, MaxSecurityRuleLimit); !errors.Is(err, ErrInvalidSecurityRuleResult) {
		t.Fatalf("management error=%v", err)
	}

	enabled := make([]rules.Rule, MaxEnabledSecurityRules+2)
	for i := range enabled {
		enabled[i] = validSecurityRuleForBoundary()
	}
	if err := ValidateEnabledSecurityRules(enabled); !errors.Is(err, ErrInvalidSecurityRuleResult) {
		t.Fatalf("worker error=%v", err)
	}
}

func TestSecurityRuleBoundaryRequiresUniqueCanonicalOrder(t *testing.T) {
	left := validSecurityRuleForBoundary()
	right := validSecurityRuleForBoundary()
	right.ID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	if err := ValidateSecurityRuleList([]rules.Rule{left, right}, 2); err != nil {
		t.Fatalf("canonical management order rejected: %v", err)
	}
	if err := ValidateEnabledSecurityRules([]rules.Rule{left, right}); err != nil {
		t.Fatalf("canonical runtime order rejected: %v", err)
	}

	tests := []struct {
		name       string
		management bool
		mutate     func(*rules.Rule, *rules.Rule)
	}{
		{name: "duplicate id", management: true, mutate: func(_, right *rules.Rule) { right.ID = left.ID }},
		{name: "enabled", management: true, mutate: func(left, _ *rules.Rule) { left.Enabled = false }},
		{name: "severity", management: true, mutate: func(left, right *rules.Rule) {
			left.Severity, right.Severity = "low", "high"
		}},
		{name: "score", management: true, mutate: func(left, right *rules.Rule) {
			left.Score, right.Score = 10, 90
		}},
		{name: "name C collation", management: true, mutate: func(left, right *rules.Rule) {
			left.Name, right.Name = "界", "ASCII"
		}},
		{name: "management id", management: true, mutate: func(left, right *rules.Rule) {
			left.ID, right.ID = right.ID, left.ID
		}},
		{name: "runtime severity", mutate: func(left, right *rules.Rule) {
			left.Severity, right.Severity = "low", "critical"
		}},
		{name: "runtime score", mutate: func(left, right *rules.Rule) {
			left.Score, right.Score = 10, 90
		}},
		{name: "runtime id", mutate: func(left, right *rules.Rule) {
			left.ID, right.ID = right.ID, left.ID
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			first := validSecurityRuleForBoundary()
			second := validSecurityRuleForBoundary()
			second.ID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
			test.mutate(&first, &second)
			var err error
			if test.management {
				err = ValidateSecurityRuleList([]rules.Rule{first, second}, 2)
			} else {
				err = ValidateEnabledSecurityRules([]rules.Rule{first, second})
			}
			if !errors.Is(err, ErrInvalidSecurityRuleResult) {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func TestClampSecurityRuleLimit(t *testing.T) {
	for input, want := range map[int]int{
		0: DefaultSecurityRuleLimit, -1: DefaultSecurityRuleLimit,
		25: 25, MaxSecurityRuleLimit + 1: MaxSecurityRuleLimit,
	} {
		if got := ClampSecurityRuleLimit(input); got != want {
			t.Fatalf("ClampSecurityRuleLimit(%d)=%d want %d", input, got, want)
		}
	}
}
