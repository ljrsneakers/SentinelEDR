package storage

import (
	"errors"
	"testing"
	"time"
)

func sampleHoneypotModifiedEvidence() HoneypotEventEvidence {
	return HoneypotEventEvidence{
		EventID: "42", CreatedAt: time.Date(2026, 8, 23, 9, 0, 0, 0, time.UTC),
		Kind: HoneypotEventKindModified, Rule: "hp_decoy_modified", AttackType: "honeypot_write",
		DecoyKind: "credentials", FilePath: "/opt/security-agent/honeypot/.env",
		OldSizeBytes: hpPtr(int64(100)), NewSizeBytes: hpPtr(int64(120)),
		OldMTimeUnix: hpPtr(int64(1)), NewMTimeUnix: hpPtr(int64(2)),
		OldCTimeUnix: hpPtr(int64(1)), NewCTimeUnix: hpPtr(int64(2)),
		OldMode: hpPtr(uint32(384)), NewMode: hpPtr(uint32(420)), InodeChanged: hpPtr(true),
	}
}

func hpPtr[T any](value T) *T { return &value }

func TestValidateHoneypotEventEvidenceAcceptsAllVariants(t *testing.T) {
	created := sampleHoneypotModifiedEvidence().CreatedAt
	items := []HoneypotEventEvidence{
		{EventID: "1", CreatedAt: created, Kind: HoneypotEventKindBaseline, DecoyCount: hpPtr(0)},
		{EventID: "2", CreatedAt: created, Kind: HoneypotEventKindVisibilityDegraded,
			UnreadableDirectoryCount: hpPtr(1), CarriedForward: hpPtr(0)},
		{EventID: "3", CreatedAt: created, Kind: HoneypotEventKindRead, Rule: "hp_decoy_read",
			AttackType: "honeypot_read", DecoyKind: "backup", FilePath: "/opt/hp/a.bak",
			OldATimeUnix: hpPtr(int64(1)), NewATimeUnix: hpPtr(int64(2))},
		sampleHoneypotModifiedEvidence(),
		{EventID: "5", CreatedAt: created, Kind: HoneypotEventKindDeleted, Rule: "hp_decoy_deleted",
			AttackType: "honeypot_delete", DecoyKind: "db_dump", FilePath: "/opt/hp/db.sql",
			LastSizeBytes: hpPtr(int64(0)), LastMTimeUnix: hpPtr(int64(1))},
		{EventID: "6", CreatedAt: created, Kind: HoneypotEventKindIntruder, Rule: "hp_dir_intruder",
			AttackType: "honeypot_new", DecoyKind: "config", FilePath: "/opt/hp/shell.php",
			NewSizeBytes: hpPtr(int64(1)), NewMTimeUnix: hpPtr(int64(2))},
	}
	for _, item := range items {
		if err := ValidateHoneypotEventEvidence(item); err != nil {
			t.Fatalf("kind %s rejected: %v", item.Kind, err)
		}
	}
}

func TestValidateHoneypotEventEvidenceRejectsMixedOrUnsafeShapes(t *testing.T) {
	base := sampleHoneypotModifiedEvidence()
	for name, item := range map[string]HoneypotEventEvidence{
		"identity":      func() HoneypotEventEvidence { v := base; v.EventID = "01"; return v }(),
		"relative path": func() HoneypotEventEvidence { v := base; v.FilePath = "hp/.env"; return v }(),
		"rule mismatch": func() HoneypotEventEvidence { v := base; v.Rule = "hp_decoy_read"; return v }(),
		"kind mismatch": func() HoneypotEventEvidence { v := base; v.DecoyKind = "secret"; return v }(),
		"no delta": func() HoneypotEventEvidence {
			v := base
			v.NewSizeBytes, v.NewMTimeUnix, v.NewCTimeUnix, v.NewMode = v.OldSizeBytes, v.OldMTimeUnix, v.OldCTimeUnix, v.OldMode
			v.InodeChanged = hpPtr(false)
			return v
		}(),
		"mixed baseline": func() HoneypotEventEvidence { v := base; v.DecoyCount = hpPtr(1); return v }(),
		"read backwards": {EventID: "9", CreatedAt: base.CreatedAt, Kind: HoneypotEventKindRead,
			Rule: "hp_decoy_read", AttackType: "honeypot_read", DecoyKind: "config", FilePath: "/opt/hp/a",
			OldATimeUnix: hpPtr(int64(2)), NewATimeUnix: hpPtr(int64(1))},
	} {
		t.Run(name, func(t *testing.T) {
			if !errors.Is(ValidateHoneypotEventEvidence(item), ErrInvalidHoneypotEventEvidence) {
				t.Fatalf("item accepted: %+v", item)
			}
		})
	}
}
