package report

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/storage"
)

type generatorBoundaryStore struct {
	findings      []storage.ReportFindingFact
	chains        []storage.ReportChainFact
	stored        storage.StoredReport
	list          []storage.ReportMeta
	saveID        string
	requestStored storage.StoredReport
	requestErr    error

	findingCalls     int
	chainCalls       int
	saveCalls        int
	getCalls         int
	listCalls        int
	requestCalls     int
	gotRequestLookup storage.ReportRequestLookup
}

const generatorBoundaryReportID = "11111111-1111-1111-1111-111111111111"

func (s *generatorBoundaryStore) FindingsInWindow(context.Context, storage.ReportWindowQuery) ([]storage.ReportFindingFact, error) {
	s.findingCalls++
	return s.findings, nil
}

func (s *generatorBoundaryStore) ChainsInWindow(context.Context, storage.ReportWindowQuery) ([]storage.ReportChainFact, error) {
	s.chainCalls++
	return s.chains, nil
}

func (s *generatorBoundaryStore) SaveReport(_ context.Context, row storage.ReportRow) (storage.StoredReport, error) {
	s.saveCalls++
	if s.stored.ID != "" {
		return s.stored, nil
	}
	id := generatorBoundaryReportID
	if s.saveID != "" {
		id = s.saveID
	}
	from, to := row.PeriodFrom, row.PeriodTo
	return storage.StoredReport{ReportMeta: storage.ReportMeta{
		ID: id, ServerID: row.ServerID, Kind: row.Kind, Format: row.Format,
		PeriodFrom: &from, PeriodTo: &to, CreatedAt: to,
	}, Content: row.Content, Inserted: true}, nil
}

func (s *generatorBoundaryStore) ListReports(context.Context, storage.ReportListQuery) ([]storage.ReportMeta, error) {
	s.listCalls++
	return s.list, nil
}

func (s *generatorBoundaryStore) GetReport(context.Context, string, string) (storage.StoredReport, error) {
	s.getCalls++
	return s.stored, nil
}

func (s *generatorBoundaryStore) GetReportByRequest(_ context.Context, lookup storage.ReportRequestLookup) (storage.StoredReport, error) {
	s.requestCalls++
	s.gotRequestLookup = lookup
	if s.requestErr != nil {
		return storage.StoredReport{}, s.requestErr
	}
	if s.requestStored.ID != "" {
		return s.requestStored, nil
	}
	return storage.StoredReport{}, storage.ErrNotFound
}

func validGeneratorFinding(now time.Time) storage.ReportFindingFact {
	return storage.ReportFindingFact{
		ID: "finding-1", ServerID: "server-1", Type: "fim", Title: "changed file", Severity: "high",
		SourceIP: "45.9.148.99", CreatedAt: now,
	}
}

func validGeneratorChain(now time.Time) storage.ReportChainFact {
	return storage.ReportChainFact{
		ID: "chain-1", SrcIP: "45.9.148.99", Title: "attack", Stage: "execution",
		TotalScore: 80, Severity: "high", EventCount: 1, LastAt: &now, ActivityAt: now,
	}
}

func validGenerateRequest() GenerateRequest {
	return GenerateRequest{OrgID: "org-1", GenerationSource: storage.ReportGenerationScheduled}
}

func validManualGenerateRequest() GenerateRequest {
	return GenerateRequest{
		OrgID:            "44444444-4444-4444-8444-444444444444",
		ActorUserID:      "55555555-5555-4555-8555-555555555555",
		GenerationSource: storage.ReportGenerationManual,
		RequestID:        "66666666-6666-4666-8666-666666666666",
	}
}

func TestGeneratorManualRequestReplaySkipsWindowAIAndSave(t *testing.T) {
	now := time.Date(2026, 8, 24, 1, 0, 0, 0, time.UTC)
	from, to := now.Add(-time.Hour), now
	store := &generatorBoundaryStore{requestStored: storage.StoredReport{
		ReportMeta: storage.ReportMeta{ID: generatorBoundaryReportID,
			Kind: storage.ReportKindSecuritySummary, Format: storage.ReportFormatHTML,
			PeriodFrom: &from, PeriodTo: &to, CreatedAt: now},
		Content: "winner",
	}}
	got, err := NewGenerator(store, nil, nil).Generate(context.Background(), validManualGenerateRequest())
	if err != nil || got.ID != generatorBoundaryReportID || got.Inserted {
		t.Fatalf("Generate replay=%+v err=%v", got, err)
	}
	if store.requestCalls != 1 || store.findingCalls != 0 || store.chainCalls != 0 || store.saveCalls != 0 {
		t.Fatalf("calls request/findings/chains/save=%d/%d/%d/%d, replay crossed expensive boundary",
			store.requestCalls, store.findingCalls, store.chainCalls, store.saveCalls)
	}
	if len(store.gotRequestLookup.Fingerprint) != 64 {
		t.Fatalf("fingerprint len=%d, want 64", len(store.gotRequestLookup.Fingerprint))
	}
}

func TestReportRequestFingerprintNormalizesEquivalentTimesAndBindsActor(t *testing.T) {
	a := validManualGenerateRequest()
	a.Window = Window{From: time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC),
		To: time.Date(2026, 8, 2, 0, 0, 0, 0, time.UTC)}
	b := a
	b.Window = Window{From: a.Window.From.In(time.FixedZone("plus8", 8*60*60)),
		To: a.Window.To.In(time.FixedZone("plus8", 8*60*60))}
	pa, err := prepareGenerateRequest(a)
	if err != nil {
		t.Fatal(err)
	}
	pb, err := prepareGenerateRequest(b)
	if err != nil {
		t.Fatal(err)
	}
	if pa.fingerprint != pb.fingerprint {
		t.Fatal("equivalent instants produced different request fingerprints")
	}
	b.ActorUserID = "77777777-7777-4777-8777-777777777777"
	pb, err = prepareGenerateRequest(b)
	if err != nil {
		t.Fatal(err)
	}
	if pa.fingerprint == pb.fingerprint {
		t.Fatal("actor identity was not bound into request fingerprint")
	}
}

func TestGeneratorManualRequestConflictStopsBeforeWindowRead(t *testing.T) {
	store := &generatorBoundaryStore{requestErr: storage.ErrReportRequestConflict}
	_, err := NewGenerator(store, nil, nil).Generate(context.Background(), validManualGenerateRequest())
	if !errors.Is(err, storage.ErrReportRequestConflict) || store.requestCalls != 1 || store.findingCalls != 0 {
		t.Fatalf("err=%v request/findings=%d/%d, conflict crossed boundary",
			err, store.requestCalls, store.findingCalls)
	}
}

func TestGeneratorRejectsInvalidFindingSuccessBeforeFurtherWork(t *testing.T) {
	now := time.Date(2026, 8, 17, 12, 0, 0, 0, time.UTC)
	bad := validGeneratorFinding(now)
	bad.Title = strings.Repeat("secret-window-title", storage.MaxReportFactTitleBytes)
	store := &generatorBoundaryStore{
		findings: []storage.ReportFindingFact{bad},
		chains:   []storage.ReportChainFact{validGeneratorChain(now)},
	}
	gen := NewGenerator(store, nil, nil)
	gen.now = func() time.Time { return now }

	_, err := gen.Generate(context.Background(), validGenerateRequest())
	if !errors.Is(err, storage.ErrInvalidReportWindowFacts) {
		t.Fatalf("Generate error=%v, want fixed invalid-window category", err)
	}
	if store.findingCalls != 1 || store.chainCalls != 0 || store.saveCalls != 0 || store.getCalls != 0 {
		t.Fatalf("calls findings/chains/save/get=%d/%d/%d/%d, invalid finding crossed boundary",
			store.findingCalls, store.chainCalls, store.saveCalls, store.getCalls)
	}
}

func TestGeneratorRejectsInvalidChainSuccessBeforeSave(t *testing.T) {
	now := time.Date(2026, 8, 17, 12, 0, 0, 0, time.UTC)
	bad := validGeneratorChain(now)
	bad.Stage = "secret invalid stage"
	store := &generatorBoundaryStore{
		findings: []storage.ReportFindingFact{validGeneratorFinding(now)},
		chains:   []storage.ReportChainFact{bad},
	}
	gen := NewGenerator(store, nil, nil)
	gen.now = func() time.Time { return now }

	_, err := gen.Generate(context.Background(), validGenerateRequest())
	if !errors.Is(err, storage.ErrInvalidReportWindowFacts) {
		t.Fatalf("Generate error=%v, want fixed invalid-window category", err)
	}
	if store.findingCalls != 1 || store.chainCalls != 1 || store.saveCalls != 0 || store.getCalls != 0 {
		t.Fatalf("calls findings/chains/save/get=%d/%d/%d/%d, invalid chain crossed boundary",
			store.findingCalls, store.chainCalls, store.saveCalls, store.getCalls)
	}
}

func TestGeneratorRejectsUnstableWindowFactSuccess(t *testing.T) {
	now := time.Date(2026, 8, 17, 12, 0, 0, 0, time.UTC)
	t.Run("duplicate finding before chains", func(t *testing.T) {
		first := validGeneratorFinding(now)
		second := validGeneratorFinding(now.Add(-time.Second))
		second.ID = first.ID
		store := &generatorBoundaryStore{
			findings: []storage.ReportFindingFact{first, second},
			chains:   []storage.ReportChainFact{validGeneratorChain(now)},
		}
		gen := NewGenerator(store, nil, nil)
		gen.now = func() time.Time { return now }

		_, err := gen.Generate(context.Background(), validGenerateRequest())
		if !errors.Is(err, storage.ErrInvalidReportWindowFacts) || store.chainCalls != 0 || store.saveCalls != 0 {
			t.Fatalf("error=%v chains/save=%d/%d, duplicate finding crossed boundary",
				err, store.chainCalls, store.saveCalls)
		}
	})

	t.Run("unordered chain before save", func(t *testing.T) {
		first := validGeneratorChain(now)
		second := validGeneratorChain(now)
		second.ID = "chain-2"
		store := &generatorBoundaryStore{
			findings: []storage.ReportFindingFact{validGeneratorFinding(now)},
			chains:   []storage.ReportChainFact{first, second},
		}
		gen := NewGenerator(store, nil, nil)
		gen.now = func() time.Time { return now }

		_, err := gen.Generate(context.Background(), validGenerateRequest())
		if !errors.Is(err, storage.ErrInvalidReportWindowFacts) || store.saveCalls != 0 || store.getCalls != 0 {
			t.Fatalf("error=%v save/get=%d/%d, unordered chain crossed boundary",
				err, store.saveCalls, store.getCalls)
		}
	})
}

func TestGeneratorAcceptsBoundedWindowFacts(t *testing.T) {
	now := time.Date(2026, 8, 17, 12, 0, 0, 0, time.UTC)
	store := &generatorBoundaryStore{
		findings: []storage.ReportFindingFact{validGeneratorFinding(now)},
		chains:   []storage.ReportChainFact{validGeneratorChain(now)},
		stored: storage.StoredReport{
			ReportMeta: storage.ReportMeta{
				ID: generatorBoundaryReportID, Kind: KindSecuritySummary,
				Format: string(FormatHTML), CreatedAt: now,
			},
			Content: "<html>bounded</html>",
		},
	}
	gen := NewGenerator(store, nil, nil)
	gen.now = func() time.Time { return now }

	got, err := gen.Generate(context.Background(), validGenerateRequest())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if got.ID != generatorBoundaryReportID || store.saveCalls != 1 || store.getCalls != 0 {
		t.Fatalf("got=%+v save/get=%d/%d", got, store.saveCalls, store.getCalls)
	}
}

func TestGeneratorRejectsInvalidMetadataSuccess(t *testing.T) {
	now := time.Date(2026, 8, 17, 12, 0, 0, 0, time.UTC)
	t.Run("save id", func(t *testing.T) {
		store := &generatorBoundaryStore{
			findings: []storage.ReportFindingFact{validGeneratorFinding(now)},
			chains:   []storage.ReportChainFact{validGeneratorChain(now)},
			saveID:   "secret-invalid-id",
		}
		gen := NewGenerator(store, nil, nil)
		gen.now = func() time.Time { return now }
		_, err := gen.Generate(context.Background(), validGenerateRequest())
		if !errors.Is(err, storage.ErrInvalidReportMetadata) || store.getCalls != 0 {
			t.Fatalf("error=%v getCalls=%d, want fixed failure before reload", err, store.getCalls)
		}
	})

	t.Run("list", func(t *testing.T) {
		store := &generatorBoundaryStore{list: []storage.ReportMeta{{
			ID: "secret-invalid-id", Kind: storage.ReportKindSecuritySummary, Format: storage.ReportFormatHTML,
		}}}
		gen := NewGenerator(store, nil, nil)
		got, err := gen.List(context.Background(), storage.ReportListQuery{Limit: 1})
		if !errors.Is(err, storage.ErrInvalidReportMetadata) || got != nil || store.listCalls != 1 {
			t.Fatalf("got=%v error=%v listCalls=%d", got, err, store.listCalls)
		}
	})

	t.Run("list order", func(t *testing.T) {
		store := &generatorBoundaryStore{list: []storage.ReportMeta{
			{ID: "11111111-1111-1111-1111-111111111111", Kind: storage.ReportKindSecuritySummary, Format: storage.ReportFormatHTML, CreatedAt: now},
			{ID: "22222222-2222-2222-2222-222222222222", Kind: storage.ReportKindSecuritySummary, Format: storage.ReportFormatHTML, CreatedAt: now},
		}}
		gen := NewGenerator(store, nil, nil)
		got, err := gen.List(context.Background(), storage.ReportListQuery{Limit: 2})
		if !errors.Is(err, storage.ErrInvalidReportMetadata) || got != nil || store.listCalls != 1 {
			t.Fatalf("got=%v error=%v listCalls=%d", got, err, store.listCalls)
		}
	})

	t.Run("invalid cursor before store", func(t *testing.T) {
		store := &generatorBoundaryStore{}
		gen := NewGenerator(store, nil, nil)
		got, err := gen.List(context.Background(), storage.ReportListQuery{Before: now})
		if !errors.Is(err, storage.ErrInvalidReportMetadata) || got != nil || store.listCalls != 0 {
			t.Fatalf("got=%v error=%v listCalls=%d", got, err, store.listCalls)
		}
	})
}
