package storage

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pashagolub/pgxmock/v4"
)

const (
	testEnrollmentToken  = "0123456789abcdefghijklmnopqrstuvwxyzABCDE_f"
	testEnrollmentOrg    = "10000000-0000-4000-8000-000000000001"
	testEnrollmentServer = "20000000-0000-4000-8000-000000000001"
	testEnrollmentAgent  = "30000000-0000-4000-8000-000000000001"
)

func TestSeedEnrollmentTokensStoresOnlyUniqueHashes(t *testing.T) {
	mock, pg := newMock(t)
	hashA := enrollmentTokenHash("token-a")
	hashB := enrollmentTokenHash("token-b")

	mock.ExpectExec("INSERT INTO organizations").
		WithArgs(DefaultOrgID).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectExec("INSERT INTO api_tokens").
		WithArgs(DefaultOrgID, "enroll-env-"+hashA[:12], hashA).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectExec("INSERT INTO api_tokens").
		WithArgs(DefaultOrgID, "enroll-env-"+hashB[:12], hashB).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))

	if err := pg.SeedEnrollmentTokens(context.Background(), []string{
		"token-a", " ", " token-a ", "token-b",
	}); err != nil {
		t.Fatalf("SeedEnrollmentTokens: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestRedeemEnrollmentTokenAtomicSuccess(t *testing.T) {
	mock, pg := newMock(t)
	hash := enrollmentTokenHash("one-time-secret")
	mock.ExpectQuery("UPDATE api_tokens").
		WithArgs(hash).
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow("token-id"))

	ok, err := pg.RedeemEnrollmentToken(context.Background(), " one-time-secret ")
	if err != nil || !ok {
		t.Fatalf("RedeemEnrollmentToken = (%v,%v), want (true,nil)", ok, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestRedeemEnrollmentTokenUsedOrUnknown(t *testing.T) {
	mock, pg := newMock(t)
	mock.ExpectQuery("UPDATE api_tokens").
		WithArgs(enrollmentTokenHash("used")).
		WillReturnError(pgx.ErrNoRows)

	ok, err := pg.RedeemEnrollmentToken(context.Background(), "used")
	if err != nil || ok {
		t.Fatalf("RedeemEnrollmentToken = (%v,%v), want (false,nil)", ok, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestRedeemEnrollmentTokenBackendError(t *testing.T) {
	mock, pg := newMock(t)
	dbErr := errors.New("db unavailable")
	mock.ExpectQuery("UPDATE api_tokens").
		WithArgs(enrollmentTokenHash("secret")).
		WillReturnError(dbErr)

	ok, err := pg.RedeemEnrollmentToken(context.Background(), "secret")
	if ok || !errors.Is(err, dbErr) {
		t.Fatalf("RedeemEnrollmentToken = (%v,%v), want wrapped backend error", ok, err)
	}
}

func TestRedeemEnrollmentTokenEmptySkipsDatabase(t *testing.T) {
	mock, pg := newMock(t)
	ok, err := pg.RedeemEnrollmentToken(context.Background(), "  ")
	if err != nil || ok {
		t.Fatalf("RedeemEnrollmentToken empty = (%v,%v), want (false,nil)", ok, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unexpected database call: %v", err)
	}
}

func TestNormalizeEnrollmentHostname(t *testing.T) {
	for input, want := range map[string]string{
		" WEB-01.Example.COM ": "web-01.example.com",
		"a":                    "a",
	} {
		if got, ok := NormalizeEnrollmentHostname(input); !ok || got != want {
			t.Fatalf("NormalizeEnrollmentHostname(%q)=(%q,%v), want %q", input, got, ok, want)
		}
	}
	for _, input := range []string{"", "-web", "web-", "web..one", "web_one", "web.", string(make([]byte, 254))} {
		if _, ok := NormalizeEnrollmentHostname(input); ok {
			t.Fatalf("NormalizeEnrollmentHostname accepted %q", input)
		}
	}
}

func TestSeedEnrollmentTargetsCreatesBoundServerAndDigest(t *testing.T) {
	mock, pg := newMock(t)
	expiresAt := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	hash := enrollmentTokenHash(testEnrollmentToken)
	mock.ExpectBegin()
	mock.ExpectQuery("SELECT EXISTS.*organizations").WithArgs(testEnrollmentOrg).
		WillReturnRows(pgxmock.NewRows([]string{"exists"}).AddRow(true))
	mock.ExpectQuery("INSERT INTO servers").WithArgs(testEnrollmentOrg, "web-01").
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow(testEnrollmentServer))
	mock.ExpectExec("INSERT INTO api_tokens").
		WithArgs(testEnrollmentOrg, "host-install-"+hash[:12], hash, expiresAt,
			"web-01", testEnrollmentServer, "amd64").
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectCommit()

	err := pg.SeedEnrollmentTargets(context.Background(), []EnrollmentTargetSeed{{
		Token: testEnrollmentToken, OrgID: testEnrollmentOrg, Hostname: "WEB-01",
		Architecture: "amd64", ExpiresAt: expiresAt,
	}})
	if err != nil {
		t.Fatalf("SeedEnrollmentTargets: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestClaimEnrollmentTokenFreshAndExactReplay(t *testing.T) {
	keyFingerprint := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	hash := enrollmentTokenHash(testEnrollmentToken)

	t.Run("fresh", func(t *testing.T) {
		mock, pg := newMock(t)
		mock.ExpectBegin()
		mock.ExpectQuery("FROM api_tokens.*FOR UPDATE").WithArgs(hash).
			WillReturnRows(pgxmock.NewRows([]string{"org", "host", "target", "agent", "server", "key", "active", "scope"}).
				AddRow(testEnrollmentOrg, "web-01", testEnrollmentServer, "", "", "", true, true))
		mock.ExpectQuery("SELECT EXISTS.*FROM servers").
			WithArgs(testEnrollmentServer, testEnrollmentOrg, "web-01").
			WillReturnRows(pgxmock.NewRows([]string{"exists"}).AddRow(true))
		mock.ExpectExec("UPDATE api_tokens SET revoked_at").
			WithArgs(hash, testEnrollmentAgent, testEnrollmentServer, keyFingerprint).
			WillReturnResult(pgxmock.NewResult("UPDATE", 1))
		mock.ExpectCommit()
		grant, ok, err := pg.ClaimEnrollmentToken(context.Background(), testEnrollmentToken,
			"WEB-01", testEnrollmentAgent, keyFingerprint)
		if err != nil || !ok || grant.AgentID != testEnrollmentAgent || grant.ServerID != testEnrollmentServer || grant.Replayed {
			t.Fatalf("ClaimEnrollmentToken=(%+v,%v,%v)", grant, ok, err)
		}
	})

	t.Run("exact replay", func(t *testing.T) {
		mock, pg := newMock(t)
		mock.ExpectBegin()
		mock.ExpectQuery("FROM api_tokens.*FOR UPDATE").WithArgs(hash).
			WillReturnRows(pgxmock.NewRows([]string{"org", "host", "target", "agent", "server", "key", "active", "scope"}).
				AddRow(testEnrollmentOrg, "web-01", testEnrollmentServer, testEnrollmentAgent,
					testEnrollmentServer, keyFingerprint, false, true))
		mock.ExpectQuery("SELECT hostname FROM servers").WithArgs(testEnrollmentServer, testEnrollmentOrg).
			WillReturnRows(pgxmock.NewRows([]string{"hostname"}).AddRow("web-01"))
		mock.ExpectCommit()
		grant, ok, err := pg.ClaimEnrollmentToken(context.Background(), testEnrollmentToken,
			"web-01", "30000000-0000-4000-8000-000000000099", keyFingerprint)
		if err != nil || !ok || !grant.Replayed || grant.AgentID != testEnrollmentAgent {
			t.Fatalf("ClaimEnrollmentToken replay=(%+v,%v,%v)", grant, ok, err)
		}
	})
}
