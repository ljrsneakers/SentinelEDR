package storage

import (
	"errors"
	"testing"
	"time"
)

func sampleInventorySnapshotEventEvidence() InventorySnapshotEventEvidence {
	return InventorySnapshotEventEvidence{
		EventID: "42", CreatedAt: time.Date(2026, 8, 24, 9, 0, 0, 0, time.UTC),
		Kind: InventorySnapshotKindPackage, Ecosystem: "Ubuntu:24.04:LTS", ItemCount: 842, Complete: true,
	}
}

func TestValidateInventorySnapshotEventEvidenceAcceptsProducerEnvelopes(t *testing.T) {
	base := sampleInventorySnapshotEventEvidence()
	cases := []InventorySnapshotEventEvidence{base}
	for _, ecosystem := range []string{"Debian:12", "AlmaLinux:9", "Rocky Linux:9", "Red Hat:enterprise_linux:9::baseos", "SentinelEDR RPM:centos_stream:9"} {
		v := base
		v.Ecosystem = ecosystem
		cases = append(cases, v)
	}
	for ecosystem, count := range map[string]int{
		"SentinelEDR CMS:wordpress-core": 128, "SentinelEDR CMS:wordpress-plugin": 4096,
		"SentinelEDR CMS:wordpress-theme": 12, "SentinelEDR CMS:eyoucms-core": 4,
		"SentinelEDR CMS:eyoucms-weapp": 32,
	} {
		v := base
		v.Kind, v.Ecosystem, v.ItemCount, v.Complete = InventorySnapshotKindCMS, ecosystem, count, false
		cases = append(cases, v)
	}
	for _, item := range cases {
		if err := ValidateInventorySnapshotEventEvidence(item); err != nil {
			t.Fatalf("item=%+v err=%v", item, err)
		}
	}
}

func TestValidateInventorySnapshotEventEvidenceRejectsUnsafeEnvelopes(t *testing.T) {
	base := sampleInventorySnapshotEventEvidence()
	cases := map[string]InventorySnapshotEventEvidence{
		"unknown kind": func() InventorySnapshotEventEvidence { v := base; v.Kind = "raw"; return v }(),
		"package cms eco": func() InventorySnapshotEventEvidence {
			v := base
			v.Ecosystem = "SentinelEDR CMS:wordpress-core"
			return v
		}(),
		"cms package eco": func() InventorySnapshotEventEvidence { v := base; v.Kind = "cms"; return v }(),
		"negative count":  func() InventorySnapshotEventEvidence { v := base; v.ItemCount = -1; return v }(),
		"package over":    func() InventorySnapshotEventEvidence { v := base; v.ItemCount = 10001; return v }(),
		"cms core over": func() InventorySnapshotEventEvidence {
			v := base
			v.Kind = "cms"
			v.Ecosystem = "SentinelEDR CMS:wordpress-core"
			v.ItemCount = 257
			return v
		}(),
		"control ecosystem": func() InventorySnapshotEventEvidence { v := base; v.Ecosystem = "Ubuntu:\nsecret"; return v }(),
		"version without digit": func() InventorySnapshotEventEvidence {
			v := base
			v.Ecosystem = "Ubuntu:._-"
			return v
		}(),
		"invented ecosystem": func() InventorySnapshotEventEvidence { v := base; v.Ecosystem = "Windows:11"; return v }(),
	}
	for name, item := range cases {
		t.Run(name, func(t *testing.T) {
			if !errors.Is(ValidateInventorySnapshotEventEvidence(item), ErrInvalidInventorySnapshotEventEvidence) {
				t.Fatalf("item=%+v", item)
			}
		})
	}
}
