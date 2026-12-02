package storage

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func validFindingFact() ReportFindingFact {
	return ReportFindingFact{
		ID:        "finding-1",
		ServerID:  "server-1",
		Type:      "fim",
		Title:     "changed file",
		Severity:  "high",
		SourceIP:  "45.9.148.99",
		CreatedAt: time.Date(2026, 8, 17, 0, 0, 0, 0, time.UTC),
	}
}

func validChainFact() ReportChainFact {
	last := time.Date(2026, 8, 17, 0, 0, 0, 0, time.UTC)
	return ReportChainFact{
		ID: "chain-1", SrcIP: "45.9.148.99", Title: "attack chain", Stage: "execution",
		TotalScore: 80, Severity: "high", EventCount: 3, LastAt: &last, ActivityAt: last,
	}
}

func TestValidateReportFindingFactsBoundaries(t *testing.T) {
	exact := validFindingFact()
	exact.Title = strings.Repeat("x", MaxReportFactTitleBytes)
	if err := ValidateReportFindingFacts([]ReportFindingFact{exact}, 1); err != nil {
		t.Fatalf("exact title budget rejected: %v", err)
	}

	tests := []struct {
		name   string
		mutate func(*ReportFindingFact)
	}{
		{name: "missing id", mutate: func(f *ReportFindingFact) { f.ID = "" }},
		{name: "title over", mutate: func(f *ReportFindingFact) { f.Title = strings.Repeat("x", MaxReportFactTitleBytes+1) }},
		{name: "invalid utf8", mutate: func(f *ReportFindingFact) { f.Title = string([]byte{0xff}) }},
		{name: "missing server", mutate: func(f *ReportFindingFact) { f.ServerID = "" }},
		{name: "unknown type", mutate: func(f *ReportFindingFact) { f.Type = "unknown" }},
		{name: "unknown severity", mutate: func(f *ReportFindingFact) { f.Severity = "urgent" }},
		{name: "invalid ip", mutate: func(f *ReportFindingFact) { f.SourceIP = "not-an-ip" }},
		{name: "non canonical ip", mutate: func(f *ReportFindingFact) { f.SourceIP = "2001:0db8::1" }},
		{name: "zero time", mutate: func(f *ReportFindingFact) { f.CreatedAt = time.Time{} }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fact := validFindingFact()
			tc.mutate(&fact)
			if err := ValidateReportFindingFacts([]ReportFindingFact{fact}, 1); !errors.Is(err, ErrInvalidReportWindowFacts) {
				t.Fatalf("error=%v, want fixed invalid-window category", err)
			}
		})
	}

	tooMany := []ReportFindingFact{validFindingFact(), validFindingFact()}
	if err := ValidateReportFindingFacts(tooMany, 1); !errors.Is(err, ErrInvalidReportWindowFacts) {
		t.Fatalf("over-count error=%v", err)
	}
}

func TestValidateReportChainFactsBoundaries(t *testing.T) {
	exact := validChainFact()
	exact.Title = strings.Repeat("x", MaxReportFactTitleBytes)
	exact.Stage = strings.Repeat("a", MaxReportFactStageBytes)
	if err := ValidateReportChainFacts([]ReportChainFact{exact}, 1); err != nil {
		t.Fatalf("exact field budgets rejected: %v", err)
	}

	tests := []struct {
		name   string
		mutate func(*ReportChainFact)
	}{
		{name: "missing id", mutate: func(f *ReportChainFact) { f.ID = "" }},
		{name: "title over", mutate: func(f *ReportChainFact) { f.Title = strings.Repeat("x", MaxReportFactTitleBytes+1) }},
		{name: "stage over", mutate: func(f *ReportChainFact) { f.Stage = strings.Repeat("a", MaxReportFactStageBytes+1) }},
		{name: "unsafe stage", mutate: func(f *ReportChainFact) { f.Stage = "Execution Stage" }},
		{name: "invalid ip", mutate: func(f *ReportChainFact) { f.SrcIP = "300.1.1.1" }},
		{name: "negative score", mutate: func(f *ReportChainFact) { f.TotalScore = -1 }},
		{name: "negative event count", mutate: func(f *ReportChainFact) { f.EventCount = -1 }},
		{name: "unknown severity", mutate: func(f *ReportChainFact) { f.Severity = "urgent" }},
		{name: "invalid last time", mutate: func(f *ReportChainFact) { bad := time.Time{}; f.LastAt = &bad }},
		{name: "invalid activity time", mutate: func(f *ReportChainFact) { f.ActivityAt = time.Time{} }},
		{name: "last activity mismatch", mutate: func(f *ReportChainFact) { f.ActivityAt = f.ActivityAt.Add(time.Second) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fact := validChainFact()
			tc.mutate(&fact)
			if err := ValidateReportChainFacts([]ReportChainFact{fact}, 1); !errors.Is(err, ErrInvalidReportWindowFacts) {
				t.Fatalf("error=%v, want fixed invalid-window category", err)
			}
		})
	}
}

func TestValidateReportFactsStableOrder(t *testing.T) {
	base := time.Date(2026, 8, 17, 12, 0, 0, 0, time.UTC)
	finding := func(id string, at time.Time) ReportFindingFact {
		fact := validFindingFact()
		fact.ID = id
		fact.CreatedAt = at
		return fact
	}
	chain := func(id string, at time.Time) ReportChainFact {
		fact := validChainFact()
		fact.ID = id
		fact.LastAt = nil
		fact.ActivityAt = at
		return fact
	}
	newer := base.Add(time.Second)
	older := base.Add(-time.Second)

	for name, facts := range map[string][]ReportFindingFact{
		"finding time descending": {finding("finding-1", newer), finding("finding-2", older)},
		"finding id descending":   {finding("finding-2", base), finding("finding-1", base)},
	} {
		t.Run(name, func(t *testing.T) {
			if err := ValidateReportFindingFacts(facts, len(facts)); err != nil {
				t.Fatalf("valid order rejected: %v", err)
			}
		})
	}
	for name, facts := range map[string][]ReportChainFact{
		"chain time descending": {chain("chain-1", newer), chain("chain-2", older)},
		"chain id descending":   {chain("chain-2", base), chain("chain-1", base)},
	} {
		t.Run(name, func(t *testing.T) {
			if err := ValidateReportChainFacts(facts, len(facts)); err != nil {
				t.Fatalf("valid order rejected: %v", err)
			}
		})
	}

	invalidFindings := map[string][]ReportFindingFact{
		"finding time ascending": {finding("finding-2", older), finding("finding-1", newer)},
		"finding id ascending":   {finding("finding-1", base), finding("finding-2", base)},
		"finding duplicate":      {finding("finding-1", newer), finding("finding-1", older)},
	}
	for name, facts := range invalidFindings {
		t.Run(name, func(t *testing.T) {
			if err := ValidateReportFindingFacts(facts, len(facts)); !errors.Is(err, ErrInvalidReportWindowFacts) {
				t.Fatalf("error=%v, want fixed invalid-window category", err)
			}
		})
	}
	invalidChains := map[string][]ReportChainFact{
		"chain time ascending": {chain("chain-2", older), chain("chain-1", newer)},
		"chain id ascending":   {chain("chain-1", base), chain("chain-2", base)},
		"chain duplicate":      {chain("chain-1", newer), chain("chain-1", older)},
	}
	for name, facts := range invalidChains {
		t.Run(name, func(t *testing.T) {
			if err := ValidateReportChainFacts(facts, len(facts)); !errors.Is(err, ErrInvalidReportWindowFacts) {
				t.Fatalf("error=%v, want fixed invalid-window category", err)
			}
		})
	}
}

func TestValidateReportFactsCumulativeBudget(t *testing.T) {
	finding := validFindingFact()
	finding.Title = strings.Repeat("f", MaxReportFactTitleBytes)
	findings := make([]ReportFindingFact, 0, MaxReportScan)
	used := 0
	for used <= MaxReportWindowFactBatchBytes {
		finding.ID = fmt.Sprintf("finding-%05d", len(findings))
		finding.CreatedAt = finding.CreatedAt.Add(-time.Nanosecond)
		findings = append(findings, finding)
		cost, ok := reportFindingFactCost(finding)
		if !ok {
			t.Fatal("valid finding fixture rejected")
		}
		used += cost
	}
	if err := ValidateReportFindingFacts(findings, MaxReportScan); !errors.Is(err, ErrInvalidReportWindowFacts) {
		t.Fatalf("cumulative finding error=%v", err)
	}

	chain := validChainFact()
	chain.Title = strings.Repeat("c", MaxReportFactTitleBytes)
	chains := make([]ReportChainFact, 0, MaxReportScan)
	used = 0
	for used <= MaxReportWindowFactBatchBytes {
		chain.ID = fmt.Sprintf("chain-%05d", len(chains))
		chain.ActivityAt = chain.ActivityAt.Add(-time.Nanosecond)
		last := chain.ActivityAt
		chain.LastAt = &last
		chains = append(chains, chain)
		cost, ok := reportChainFactCost(chain)
		if !ok {
			t.Fatal("valid chain fixture rejected")
		}
		used += cost
	}
	if err := ValidateReportChainFacts(chains, MaxReportScan); !errors.Is(err, ErrInvalidReportWindowFacts) {
		t.Fatalf("cumulative chain error=%v", err)
	}
}
