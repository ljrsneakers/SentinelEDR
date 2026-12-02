package storage

import (
	"errors"
	"testing"
	"time"
)

func samplePersistenceEventEvidence() PersistenceEventEvidence {
	line := 7
	return PersistenceEventEvidence{EventID: "42", CreatedAt: time.Date(2026, 8, 23, 17, 0, 0, 0, time.UTC),
		Category: PersistenceCategorySchedule, Rule: "cron_command", AttackType: "cron_persistence",
		FilePath: "/etc/cron.d/security-update", LineNumber: &line, Signal: "download piped into a shell"}
}

func TestValidatePersistenceEventEvidenceAcceptsStrictVariants(t *testing.T) {
	count := int64(2)
	for name, item := range map[string]PersistenceEventEvidence{
		"schedule": samplePersistenceEventEvidence(),
		"account": {EventID: "42", CreatedAt: time.Date(2026, 8, 23, 17, 0, 0, 0, time.UTC),
			Category: PersistenceCategoryAccount, Rule: "rogue_uid0", AttackType: "rogue_account",
			FilePath: "/etc/passwd", Account: "service-root"},
		"preload": {EventID: "42", CreatedAt: time.Date(2026, 8, 23, 17, 0, 0, 0, time.UTC),
			Category: PersistenceCategoryPreload, Rule: "ld_so_preload", AttackType: "ld_preload",
			FilePath: "/etc/ld.so.preload", LibraryCount: &count},
	} {
		t.Run(name, func(t *testing.T) {
			if err := ValidatePersistenceEventEvidence(item); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestValidatePersistenceEventEvidenceRejectsMixedOrUnsafeShapes(t *testing.T) {
	base := samplePersistenceEventEvidence()
	for name, item := range map[string]PersistenceEventEvidence{
		"rule":        func() PersistenceEventEvidence { v := base; v.Rule = "future_rule"; return v }(),
		"category":    func() PersistenceEventEvidence { v := base; v.Category = PersistenceCategoryStartup; return v }(),
		"path":        func() PersistenceEventEvidence { v := base; v.FilePath = "/tmp/job"; return v }(),
		"line":        func() PersistenceEventEvidence { v := base; v.LineNumber = nil; return v }(),
		"signal":      func() PersistenceEventEvidence { v := base; v.Signal = "curl RAW_SECRET"; return v }(),
		"account_mix": func() PersistenceEventEvidence { v := base; v.Account = "root"; return v }(),
	} {
		t.Run(name, func(t *testing.T) {
			if !errors.Is(ValidatePersistenceEventEvidence(item), ErrInvalidPersistenceEventEvidence) {
				t.Fatalf("accepted %+v", item)
			}
		})
	}
}

func TestClonePersistenceEventEvidenceCopiesPointers(t *testing.T) {
	item := samplePersistenceEventEvidence()
	clone := ClonePersistenceEventEvidence(item)
	*clone.LineNumber = 99
	if *item.LineNumber == *clone.LineNumber {
		t.Fatal("clone shares line pointer")
	}
}
