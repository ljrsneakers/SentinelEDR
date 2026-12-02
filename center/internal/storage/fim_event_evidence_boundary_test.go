package storage

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func fimPtr[T any](value T) *T { return &value }

func sampleFIMChangeEvidence() FIMEventEvidence {
	return FIMEventEvidence{
		EventID: "42", CreatedAt: time.Date(2026, 8, 22, 9, 0, 0, 0, time.UTC),
		Kind: FIMEventKindChange, Operation: FIMOperationModified, FilePath: "/www/site/index.php",
		Hash: fimPtr(strings.Repeat("b", 64)), PreviousHash: fimPtr(strings.Repeat("a", 64)),
		HashSkipped: fimPtr(false), Sensitive: fimPtr(true), SizeBytes: fimPtr[int64](128),
		Mode: fimPtr[uint32](420), UID: fimPtr[uint32](1000), GID: fimPtr[uint32](1000),
		Inode: "18446744073709551615", MTimeUnix: fimPtr[int64](1_775_000_000),
	}
}

func TestValidateFIMEventEvidenceAcceptsBaselineAndChangeShapes(t *testing.T) {
	baseline := FIMEventEvidence{EventID: "42", CreatedAt: sampleFIMChangeEvidence().CreatedAt,
		Kind: FIMEventKindBaseline, FileCount: fimPtr(0)}
	if err := ValidateFIMEventEvidence(baseline); err != nil {
		t.Fatalf("baseline rejected: %v", err)
	}
	for _, operation := range []string{FIMOperationAdded, FIMOperationModified, FIMOperationDeleted} {
		item := sampleFIMChangeEvidence()
		item.Operation = operation
		if operation != FIMOperationModified {
			item.PreviousHash = nil
		}
		if err := ValidateFIMEventEvidence(item); err != nil {
			t.Fatalf("operation %q rejected: %v", operation, err)
		}
	}
	item := sampleFIMChangeEvidence()
	item.Hash, item.PreviousHash = fimPtr(""), fimPtr("")
	if err := ValidateFIMEventEvidence(item); err != nil {
		t.Fatalf("empty hashes rejected: %v", err)
	}
	item.HashSkipped = fimPtr(true)
	if err := ValidateFIMEventEvidence(item); err != nil {
		t.Fatalf("explicit skipped hash rejected: %v", err)
	}
}

func TestValidateFIMEventEvidenceRejectsMixedOrUnsafeShapes(t *testing.T) {
	base := sampleFIMChangeEvidence()
	for name, item := range map[string]FIMEventEvidence{
		"identity":      func() FIMEventEvidence { v := base; v.EventID = "01"; return v }(),
		"kind":          func() FIMEventEvidence { v := base; v.Kind = "webshell"; return v }(),
		"operation":     func() FIMEventEvidence { v := base; v.Operation = "created"; return v }(),
		"relative path": func() FIMEventEvidence { v := base; v.FilePath = "www/index.php"; return v }(),
		"unclean path":  func() FIMEventEvidence { v := base; v.FilePath = "/www/../etc/passwd"; return v }(),
		"control path":  func() FIMEventEvidence { v := base; v.FilePath = "/www/a\n.php"; return v }(),
		"oversized path": func() FIMEventEvidence {
			v := base
			v.FilePath = "/" + strings.Repeat("a", MaxFIMEventPathBytes)
			return v
		}(),
		"hash uppercase":    func() FIMEventEvidence { v := base; v.Hash = fimPtr(strings.Repeat("A", 64)); return v }(),
		"same hashes":       func() FIMEventEvidence { v := base; v.Hash = v.PreviousHash; return v }(),
		"skipped with hash": func() FIMEventEvidence { v := base; v.HashSkipped = fimPtr(true); return v }(),
		"missing numeric":   func() FIMEventEvidence { v := base; v.Mode = nil; return v }(),
		"bad inode":         func() FIMEventEvidence { v := base; v.Inode = "01"; return v }(),
		"added old hash": func() FIMEventEvidence {
			v := base
			v.Operation = FIMOperationAdded
			return v
		}(),
		"baseline change mix": func() FIMEventEvidence {
			v := base
			v.Kind, v.FileCount = FIMEventKindBaseline, fimPtr(1)
			return v
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			if !errors.Is(ValidateFIMEventEvidence(item), ErrInvalidFIMEventEvidence) {
				t.Fatalf("unsafe FIM evidence accepted: %+v", item)
			}
		})
	}
}
