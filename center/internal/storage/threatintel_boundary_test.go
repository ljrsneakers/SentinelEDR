package storage

import (
	"strings"
	"testing"
	"time"
)

func validThreatIntelResult() ThreatIntel {
	return ThreatIntel{
		IP:         "45.9.148.99",
		Score:      90,
		Categories: []string{"bruteforce", "scanner"},
		Sources:    map[string]int{"abuseipdb": 88, "otx": 92},
		Country:    "RU",
		ExpiresAt:  time.Date(2026, 8, 18, 12, 0, 0, 0, time.UTC),
	}
}

func TestValidateThreatIntel(t *testing.T) {
	if err := ValidateThreatIntel(validThreatIntelResult(), "45.9.148.99"); err != nil {
		t.Fatalf("valid result: %v", err)
	}
	if err := ValidateThreatIntel(ThreatIntel{IP: "2001:db8::1"}, "2001:0db8:0:0:0:0:0:1"); err != nil {
		t.Fatalf("canonical expected IPv6: %v", err)
	}

	tests := map[string]func(*ThreatIntel){
		"wrong ip":          func(v *ThreatIntel) { v.IP = "45.9.148.100" },
		"noncanonical ip":   func(v *ThreatIntel) { v.IP = "2001:0db8::1" },
		"negative score":    func(v *ThreatIntel) { v.Score = -1 },
		"score over":        func(v *ThreatIntel) { v.Score = 101 },
		"too many category": func(v *ThreatIntel) { v.Categories = make([]string, MaxThreatIntelCategories+1) },
		"long category":     func(v *ThreatIntel) { v.Categories = []string{strings.Repeat("a", MaxThreatIntelCategoryBytes+1)} },
		"bad category":      func(v *ThreatIntel) { v.Categories = []string{"bad/category"} },
		"duplicate category": func(v *ThreatIntel) {
			v.Categories = []string{"scanner", "scanner"}
		},
		"unsorted category": func(v *ThreatIntel) { v.Categories = []string{"scanner", "bruteforce"} },
		"too many sources": func(v *ThreatIntel) {
			v.Sources = make(map[string]int, MaxThreatIntelSources+1)
			for i := 0; i <= MaxThreatIntelSources; i++ {
				v.Sources["source"+strings.Repeat("x", i)] = 50
			}
		},
		"long source": func(v *ThreatIntel) {
			v.Sources = map[string]int{strings.Repeat("a", MaxThreatIntelSourceNameBytes+1): 50}
		},
		"bad source":   func(v *ThreatIntel) { v.Sources = map[string]int{"Bad Source": 50} },
		"source score": func(v *ThreatIntel) { v.Sources = map[string]int{"source": 101} },
		"country":      func(v *ThreatIntel) { v.Country = "ru" },
		"bad time": func(v *ThreatIntel) {
			v.ExpiresAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			item := validThreatIntelResult()
			mutate(&item)
			if err := ValidateThreatIntel(item, "45.9.148.99"); err != ErrInvalidThreatIntelResult {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func TestCloneThreatIntelDeepCopiesCollections(t *testing.T) {
	item := validThreatIntelResult()
	cloned := CloneThreatIntel(item)
	item.Categories[0] = "mutated"
	item.Sources["otx"] = 0
	if cloned.Categories[0] != "bruteforce" || cloned.Sources["otx"] != 92 {
		t.Fatalf("clone=%#v", cloned)
	}
}
