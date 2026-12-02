package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/sentineledr/center/internal/storage"
)

const (
	testAdminOrgID  = "f1450000-0000-4000-8000-000000000001"
	testAdminUserID = "f1450000-0000-4000-8000-000000000002"
	testAdminHash   = "$argon2id$v=19$m=65536,t=1,p=4$" +
		"AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)

type fakeAdminStore struct {
	upsert        func(context.Context, storage.UpsertUserInput) (string, error)
	reset         func(context.Context, storage.ResetUserMFAInput) (storage.UserMFAResetResult, error)
	status        func(context.Context) (storage.MFAKeyRetirementStatus, error)
	refreshStatus func(context.Context) (storage.RefreshKeyRetirementStatus, error)
	close         func()
}

func (f *fakeAdminStore) GlobalRefreshKeyRetirementStatus(ctx context.Context) (
	storage.RefreshKeyRetirementStatus, error,
) {
	if f.refreshStatus == nil {
		return storage.RefreshKeyRetirementStatus{}, errors.New("unexpected refresh key status")
	}
	return f.refreshStatus(ctx)
}

func (f *fakeAdminStore) UpsertUser(ctx context.Context, input storage.UpsertUserInput) (string, error) {
	if f.upsert == nil {
		return "", errors.New("unexpected upsert")
	}
	return f.upsert(ctx, input)
}

func (f *fakeAdminStore) ResetUserMFA(ctx context.Context, input storage.ResetUserMFAInput) (
	storage.UserMFAResetResult, error,
) {
	if f.reset == nil {
		return storage.UserMFAResetResult{}, errors.New("unexpected MFA reset")
	}
	return f.reset(ctx, input)
}

func (f *fakeAdminStore) GlobalMFAKeyRetirementStatus(ctx context.Context) (
	storage.MFAKeyRetirementStatus, error,
) {
	if f.status == nil {
		return storage.MFAKeyRetirementStatus{}, errors.New("unexpected MFA key status")
	}
	return f.status(ctx)
}

func (f *fakeAdminStore) Close() {
	if f.close != nil {
		f.close()
	}
}

func adminTestLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func adminTestEnv(overrides map[string]string) func(string) string {
	values := map[string]string{
		"ADMIN_PASSWORD":           "correct horse battery staple",
		"DATABASE_URL":             "postgres://admin:secret@db:5432/sentineledr?sslmode=disable",
		"POSTGRES_ALLOW_PLAINTEXT": "1",
	}
	for key, value := range overrides {
		values[key] = value
	}
	return func(key string) string { return values[key] }
}

func successfulAdminDependencies(t *testing.T, inspect func(storage.UpsertUserInput)) adminDependencies {
	t.Helper()
	return adminDependencies{
		hashPassword: func(string) (string, error) { return testAdminHash, nil },
		openStore: func(context.Context, string, *slog.Logger, storage.PostgresDialConfig) (adminStore, error) {
			return &fakeAdminStore{upsert: func(_ context.Context, input storage.UpsertUserInput) (string, error) {
				if inspect != nil {
					inspect(input)
				}
				return testAdminUserID, nil
			}}, nil
		},
	}
}

func TestRunAdminBootstrapFreezesInput(t *testing.T) {
	var got storage.UpsertUserInput
	result, err := run(context.Background(), []string{
		"-username", " admin ", "-role", " OWNER ", "-org", strings.ToUpper(testAdminOrgID), "-reactivate",
	}, adminTestEnv(nil), adminTestLogger(), successfulAdminDependencies(t, func(input storage.UpsertUserInput) {
		got = input
	}))
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if result.ID != testAdminUserID || result.Role != "owner" || !result.ReactivationApproved ||
		result.Operation != adminOperationBootstrap {
		t.Fatalf("result=%+v", result)
	}
	if got.OrgID != testAdminOrgID || got.Username != "admin" || got.Role != "owner" ||
		got.PasswordHash != testAdminHash || !got.Reactivate {
		t.Fatalf("upsert input=%+v", got)
	}
}

func TestRunAdminMFAResetDoesNotReadPasswordOrHash(t *testing.T) {
	var got storage.ResetUserMFAInput
	getenv := func(key string) string {
		if key == "ADMIN_PASSWORD" {
			panic("password environment must not be read")
		}
		return adminTestEnv(nil)(key)
	}
	deps := adminDependencies{
		hashPassword: func(string) (string, error) { panic("hasher must not be called") },
		openStore: func(context.Context, string, *slog.Logger, storage.PostgresDialConfig) (adminStore, error) {
			return &fakeAdminStore{reset: func(_ context.Context, input storage.ResetUserMFAInput) (
				storage.UserMFAResetResult, error,
			) {
				got = input
				return storage.UserMFAResetResult{ID: testAdminUserID, AuthVersion: 9, Changed: true}, nil
			}}, nil
		},
	}
	result, err := run(context.Background(), []string{
		"-reset-mfa", "-approve-mfa-reset", "-username", " admin ",
		"-org", strings.ToUpper(testAdminOrgID),
	}, getenv, adminTestLogger(), deps)
	if err != nil {
		t.Fatalf("run reset: %v", err)
	}
	if got.OrgID != testAdminOrgID || got.Username != "admin" || !got.Approved {
		t.Fatalf("reset input=%+v", got)
	}
	if result.ID != testAdminUserID || result.Operation != adminOperationMFAReset ||
		result.AuthVersion != 9 || !result.Changed || result.Role != "" {
		t.Fatalf("reset result=%+v", result)
	}
}

func TestRunAdminMFAKeyStatusIsGlobalReadOnlyAndDoesNotReadPassword(t *testing.T) {
	getenv := func(key string) string {
		if key == "ADMIN_PASSWORD" {
			panic("password environment must not be read")
		}
		return adminTestEnv(nil)(key)
	}
	deps := adminDependencies{
		hashPassword: func(string) (string, error) { panic("hasher must not be called") },
		openStore: func(context.Context, string, *slog.Logger, storage.PostgresDialConfig) (adminStore, error) {
			return &fakeAdminStore{status: func(context.Context) (storage.MFAKeyRetirementStatus, error) {
				return storage.MFAKeyRetirementStatus{Phase: storage.MFAKeyRetirementActivePrevious,
					PreviousTOTP: 0, PreviousRecoverySets: 0}, nil
			}}, nil
		},
	}
	result, err := run(context.Background(), []string{"-mfa-key-status"}, getenv, adminTestLogger(), deps)
	if err != nil {
		t.Fatalf("run status: %v", err)
	}
	if result.Operation != adminOperationMFAStatus || result.MFAPhase != "active_previous" ||
		result.PreviousTOTP != 0 || result.PreviousRecoverySets != 0 || !result.RetirementReady ||
		result.ID != "" || result.Role != "" {
		t.Fatalf("status result=%+v", result)
	}
}

func TestRunAdminMFAKeyStatusRequiresIsolatedMode(t *testing.T) {
	for _, args := range [][]string{
		{"-mfa-key-status", "-username", "admin"},
		{"-mfa-key-status", "-org", testAdminOrgID},
		{"-mfa-key-status", "-role", "owner"},
		{"-mfa-key-status", "-reactivate"},
		{"-mfa-key-status", "-reset-mfa", "-approve-mfa-reset"},
		{"-mfa-key-status", "-refresh-key-status"},
	} {
		openCalls := 0
		deps := adminDependencies{openStore: func(context.Context, string, *slog.Logger,
			storage.PostgresDialConfig,
		) (adminStore, error) {
			openCalls++
			return nil, errors.New("must not open")
		}}
		if _, err := run(context.Background(), args, adminTestEnv(nil), adminTestLogger(), deps); !errors.Is(err, errAdminBootstrapFailed) {
			t.Fatalf("args=%v error=%v", args, err)
		}
		if openCalls != 0 {
			t.Fatalf("args=%v opened store", args)
		}
	}
}

func TestRunAdminRefreshKeyStatusIsGlobalReadOnlyAndDoesNotReadPassword(t *testing.T) {
	getenv := func(key string) string {
		if key == "ADMIN_PASSWORD" {
			panic("password environment must not be read")
		}
		return adminTestEnv(nil)(key)
	}
	deps := adminDependencies{
		hashPassword: func(string) (string, error) { panic("hasher must not be called") },
		openStore: func(context.Context, string, *slog.Logger, storage.PostgresDialConfig) (adminStore, error) {
			return &fakeAdminStore{refreshStatus: func(context.Context) (storage.RefreshKeyRetirementStatus, error) {
				return storage.RefreshKeyRetirementStatus{Phase: storage.RefreshKeyRetirementActivePrevious}, nil
			}}, nil
		},
	}
	result, err := run(context.Background(), []string{"-refresh-key-status"}, getenv, adminTestLogger(), deps)
	if err != nil {
		t.Fatalf("run refresh status: %v", err)
	}
	if result.Operation != adminOperationRefreshStatus || result.RefreshPhase != "active_previous" ||
		result.PreviousLiveFamilies != 0 || result.UnknownLiveFamilies != 0 || !result.RetirementReady ||
		result.ID != "" || result.Role != "" {
		t.Fatalf("refresh status result=%+v", result)
	}
}

func TestRunAdminRefreshKeyStatusRequiresIsolatedMode(t *testing.T) {
	for _, args := range [][]string{
		{"-refresh-key-status", "-username", "admin"},
		{"-refresh-key-status", "-org", testAdminOrgID},
		{"-refresh-key-status", "-role", "owner"},
		{"-refresh-key-status", "-reactivate"},
		{"-refresh-key-status", "-reset-mfa", "-approve-mfa-reset"},
	} {
		openCalls := 0
		deps := adminDependencies{openStore: func(context.Context, string, *slog.Logger,
			storage.PostgresDialConfig,
		) (adminStore, error) {
			openCalls++
			return nil, errors.New("must not open")
		}}
		if _, err := run(context.Background(), args, adminTestEnv(nil), adminTestLogger(), deps); !errors.Is(err, errAdminBootstrapFailed) {
			t.Fatalf("args=%v error=%v", args, err)
		}
		if openCalls != 0 {
			t.Fatalf("args=%v opened store", args)
		}
	}
}

func TestRunAdminRefreshKeyStatusSynthesizesBadDependencyResults(t *testing.T) {
	secret := "refresh-key-status-secret-sentinel"
	for _, tc := range []struct {
		name   string
		status storage.RefreshKeyRetirementStatus
		err    error
		panic  bool
	}{
		{name: "error", err: errors.New(secret)},
		{name: "panic", panic: true},
		{name: "invalid phase", status: storage.RefreshKeyRetirementStatus{}},
		{name: "negative count", status: storage.RefreshKeyRetirementStatus{Phase: storage.RefreshKeyRetirementActivePrevious, UnknownLiveFamilies: -1}},
		{name: "prepared with previous", status: storage.RefreshKeyRetirementStatus{Phase: storage.RefreshKeyRetirementPrepared, PreviousLiveFamilies: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deps := adminDependencies{openStore: func(context.Context, string, *slog.Logger,
				storage.PostgresDialConfig,
			) (adminStore, error) {
				return &fakeAdminStore{refreshStatus: func(context.Context) (storage.RefreshKeyRetirementStatus, error) {
					if tc.panic {
						panic(secret)
					}
					return tc.status, tc.err
				}}, nil
			}}
			_, err := run(context.Background(), []string{"-refresh-key-status"}, adminTestEnv(nil), adminTestLogger(), deps)
			if !errors.Is(err, errAdminBootstrapFailed) || strings.Contains(err.Error(), secret) {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func TestRunAdminMFAKeyStatusSynthesizesBadDependencyResults(t *testing.T) {
	secret := "mfa-key-status-secret-sentinel"
	for _, tc := range []struct {
		name   string
		status storage.MFAKeyRetirementStatus
		err    error
		panic  bool
	}{
		{name: "error", err: errors.New(secret)},
		{name: "panic", panic: true},
		{name: "invalid phase", status: storage.MFAKeyRetirementStatus{}},
		{name: "negative count", status: storage.MFAKeyRetirementStatus{Phase: storage.MFAKeyRetirementActivePrevious, PreviousTOTP: -1}},
		{name: "prepared with count", status: storage.MFAKeyRetirementStatus{Phase: storage.MFAKeyRetirementPrepared, PreviousTOTP: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deps := adminDependencies{openStore: func(context.Context, string, *slog.Logger,
				storage.PostgresDialConfig,
			) (adminStore, error) {
				return &fakeAdminStore{status: func(context.Context) (storage.MFAKeyRetirementStatus, error) {
					if tc.panic {
						panic(secret)
					}
					return tc.status, tc.err
				}}, nil
			}}
			_, err := run(context.Background(), []string{"-mfa-key-status"}, adminTestEnv(nil), adminTestLogger(), deps)
			if !errors.Is(err, errAdminBootstrapFailed) || strings.Contains(err.Error(), secret) {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func TestRunAdminMFAResetRequiresExplicitIsolatedMode(t *testing.T) {
	tests := [][]string{
		{"-reset-mfa", "-username", "admin"},
		{"-approve-mfa-reset", "-username", "admin"},
		{"-reset-mfa", "-approve-mfa-reset", "-username", "admin", "-role", "owner"},
		{"-reset-mfa", "-approve-mfa-reset", "-username", "admin", "-reactivate"},
	}
	for _, args := range tests {
		openCalls := 0
		deps := adminDependencies{openStore: func(context.Context, string, *slog.Logger,
			storage.PostgresDialConfig,
		) (adminStore, error) {
			openCalls++
			return nil, errors.New("must not open")
		}}
		if _, err := run(context.Background(), args, adminTestEnv(nil), adminTestLogger(), deps); !errors.Is(err, errAdminBootstrapFailed) {
			t.Fatalf("args=%v error=%v", args, err)
		}
		if openCalls != 0 {
			t.Fatalf("args=%v opened store", args)
		}
	}
}

func TestRunAdminMFAResetSynthesizesDependencyFailure(t *testing.T) {
	secret := "mfa-reset-secret-sentinel"
	tests := []struct {
		name  string
		reset func(context.Context, storage.ResetUserMFAInput) (storage.UserMFAResetResult, error)
	}{
		{name: "error", reset: func(context.Context, storage.ResetUserMFAInput) (storage.UserMFAResetResult, error) {
			return storage.UserMFAResetResult{}, errors.New(secret)
		}},
		{name: "panic", reset: func(context.Context, storage.ResetUserMFAInput) (storage.UserMFAResetResult, error) {
			panic(secret)
		}},
		{name: "bad id", reset: func(context.Context, storage.ResetUserMFAInput) (storage.UserMFAResetResult, error) {
			return storage.UserMFAResetResult{ID: "user-1", AuthVersion: 2, Changed: true}, nil
		}},
		{name: "bad version", reset: func(context.Context, storage.ResetUserMFAInput) (storage.UserMFAResetResult, error) {
			return storage.UserMFAResetResult{ID: testAdminUserID, AuthVersion: 0, Changed: true}, nil
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			deps := adminDependencies{openStore: func(context.Context, string, *slog.Logger,
				storage.PostgresDialConfig,
			) (adminStore, error) {
				return &fakeAdminStore{reset: tt.reset}, nil
			}}
			_, err := run(context.Background(), []string{
				"-reset-mfa", "-approve-mfa-reset", "-username", "admin",
			}, adminTestEnv(nil), adminTestLogger(), deps)
			if !errors.Is(err, errAdminBootstrapFailed) || strings.Contains(err.Error(), secret) {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func TestParseAdminRequestLoginCarrierBoundary(t *testing.T) {
	base := adminRequest{Username: "admin", OrgID: testAdminOrgID, Role: "owner"}
	base.Password = ""
	encodedEmpty := adminCarrierBytes(t, base)
	exactPasswordBytes := storage.MaxLoginRequestBytes - encodedEmpty
	if exactPasswordBytes < minPasswordLen {
		t.Fatalf("unexpected carrier overhead: %d", encodedEmpty)
	}
	base.Password = strings.Repeat("p", exactPasswordBytes)
	if got := adminCarrierBytes(t, base); got != storage.MaxLoginRequestBytes || !validAdminLoginCarrier(base) {
		t.Fatalf("exact carrier=(%d,%v)", got, validAdminLoginCarrier(base))
	}
	base.Password += "p"
	if validAdminLoginCarrier(base) {
		t.Fatal("carrier max+1 must be rejected")
	}
}

func adminCarrierBytes(t *testing.T, request adminRequest) int {
	t.Helper()
	// 使用同一标准 JSON 字段外形，但独立计算 ASCII 边界，不依赖被测函数的布尔结果。
	body := `{"username":"` + request.Username + `","password":"` + request.Password +
		`","org":"` + request.OrgID + `"}`
	return len(body)
}

func TestRunAdminBootstrapRejectsCanceledContextAndGetenvPanic(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := run(ctx, []string{"-username", "admin"}, adminTestEnv(nil), adminTestLogger(),
		successfulAdminDependencies(t, nil)); !errors.Is(err, errAdminBootstrapFailed) {
		t.Fatalf("canceled context error=%v", err)
	}
	panicEnv := func(string) string { panic("environment-secret") }
	if _, err := run(context.Background(), []string{"-username", "admin"}, panicEnv, adminTestLogger(),
		successfulAdminDependencies(t, nil)); !errors.Is(err, errAdminBootstrapFailed) ||
		strings.Contains(err.Error(), "environment-secret") {
		t.Fatalf("getenv panic error=%v", err)
	}
}

func TestRunAdminBootstrapRejectsInvalidInputBeforeDependencies(t *testing.T) {
	secret := "command-line-password-secret"
	tests := []struct {
		name string
		args []string
		env  map[string]string
	}{
		{name: "plaintext flag", args: []string{"-username", "admin", "-password", secret}},
		{name: "missing username", args: nil},
		{name: "oversized username", args: []string{"-username", strings.Repeat("u", storage.MaxLoginUsernameBytes+1)}},
		{name: "invalid utf8 username", args: []string{"-username", string([]byte{0xff})}},
		{name: "short password", args: []string{"-username", "admin"}, env: map[string]string{"ADMIN_PASSWORD": "short"}},
		{name: "oversized password", args: []string{"-username", "admin"}, env: map[string]string{"ADMIN_PASSWORD": strings.Repeat("p", storage.MaxLoginRequestBytes+1)}},
		{name: "invalid utf8 password", args: []string{"-username", "admin"}, env: map[string]string{"ADMIN_PASSWORD": string([]byte{0xff, 0xfe, 0xfd, 0xfc, 0xfb, 0xfa, 0xf9, 0xf8})}},
		{name: "combined carrier overflow", args: []string{"-username", strings.Repeat("u", storage.MaxLoginUsernameBytes)}, env: map[string]string{"ADMIN_PASSWORD": "12345678"}},
		{name: "nonstandard org", args: []string{"-username", "admin", "-org", "{" + testAdminOrgID + "}"}},
		{name: "unknown role", args: []string{"-username", "admin", "-role", "root"}},
		{name: "positional argument", args: []string{"-username", "admin", "extra"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hashCalls, openCalls := 0, 0
			deps := adminDependencies{
				hashPassword: func(string) (string, error) { hashCalls++; return testAdminHash, nil },
				openStore: func(context.Context, string, *slog.Logger, storage.PostgresDialConfig) (adminStore, error) {
					openCalls++
					return nil, errors.New("must not open")
				},
			}
			_, err := run(context.Background(), tt.args, adminTestEnv(tt.env), adminTestLogger(), deps)
			if !errors.Is(err, errAdminBootstrapFailed) || err.Error() != errAdminBootstrapFailed.Error() {
				t.Fatalf("error=%v", err)
			}
			if strings.Contains(err.Error(), secret) {
				t.Fatal("fixed error leaked command-line password")
			}
			if hashCalls != 0 || openCalls != 0 {
				t.Fatalf("dependency calls=(hash:%d open:%d)", hashCalls, openCalls)
			}
		})
	}
}

func TestRunAdminBootstrapSynthesizesDependencyFailures(t *testing.T) {
	secret := "dependency-secret-sentinel"
	tests := []struct {
		name string
		deps adminDependencies
	}{
		{name: "hash error", deps: adminDependencies{
			hashPassword: func(string) (string, error) { return "", errors.New(secret) },
			openStore:    successfulAdminDependencies(t, nil).openStore,
		}},
		{name: "hash panic", deps: adminDependencies{
			hashPassword: func(string) (string, error) { panic(secret) },
			openStore:    successfulAdminDependencies(t, nil).openStore,
		}},
		{name: "invalid hash success", deps: adminDependencies{
			hashPassword: func(string) (string, error) { return "not-a-phc", nil },
			openStore:    successfulAdminDependencies(t, nil).openStore,
		}},
		{name: "open error", deps: adminDependencies{
			hashPassword: func(string) (string, error) { return testAdminHash, nil },
			openStore: func(context.Context, string, *slog.Logger, storage.PostgresDialConfig) (adminStore, error) {
				return nil, errors.New(secret)
			},
		}},
		{name: "open panic", deps: adminDependencies{
			hashPassword: func(string) (string, error) { return testAdminHash, nil },
			openStore: func(context.Context, string, *slog.Logger, storage.PostgresDialConfig) (adminStore, error) {
				panic(secret)
			},
		}},
		{name: "upsert error", deps: adminDependencies{
			hashPassword: func(string) (string, error) { return testAdminHash, nil },
			openStore: func(context.Context, string, *slog.Logger, storage.PostgresDialConfig) (adminStore, error) {
				return &fakeAdminStore{upsert: func(context.Context, storage.UpsertUserInput) (string, error) {
					return "", errors.New(secret)
				}}, nil
			},
		}},
		{name: "upsert panic", deps: adminDependencies{
			hashPassword: func(string) (string, error) { return testAdminHash, nil },
			openStore: func(context.Context, string, *slog.Logger, storage.PostgresDialConfig) (adminStore, error) {
				return &fakeAdminStore{upsert: func(context.Context, storage.UpsertUserInput) (string, error) {
					panic(secret)
				}}, nil
			},
		}},
		{name: "bad id success", deps: adminDependencies{
			hashPassword: func(string) (string, error) { return testAdminHash, nil },
			openStore: func(context.Context, string, *slog.Logger, storage.PostgresDialConfig) (adminStore, error) {
				return &fakeAdminStore{upsert: func(context.Context, storage.UpsertUserInput) (string, error) {
					return "user-1", nil
				}}, nil
			},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := run(context.Background(), []string{"-username", "admin"}, adminTestEnv(nil), adminTestLogger(), tt.deps)
			if !errors.Is(err, errAdminBootstrapFailed) || strings.Contains(err.Error(), secret) {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func TestRunAdminBootstrapIgnoresClosePanicAfterSuccess(t *testing.T) {
	deps := successfulAdminDependencies(t, nil)
	deps.openStore = func(context.Context, string, *slog.Logger, storage.PostgresDialConfig) (adminStore, error) {
		return &fakeAdminStore{
			upsert: func(context.Context, storage.UpsertUserInput) (string, error) { return testAdminUserID, nil },
			close:  func() { panic("close-secret") },
		}, nil
	}
	result, err := run(context.Background(), []string{"-username", "admin"}, adminTestEnv(nil), adminTestLogger(), deps)
	if err != nil || result.ID != testAdminUserID {
		t.Fatalf("run=(%+v,%v)", result, err)
	}
}

type panicAdminLogHandler struct{}

func (panicAdminLogHandler) Enabled(context.Context, slog.Level) bool { return true }
func (panicAdminLogHandler) Handle(context.Context, slog.Record) error {
	panic("logger-secret")
}
func (h panicAdminLogHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h panicAdminLogHandler) WithGroup(string) slog.Handler      { return h }

func TestSafeAdminLogRecoversHandlerPanic(t *testing.T) {
	safeAdminLog(slog.New(panicAdminLogHandler{}), slog.LevelInfo, "admin account ready", "id", testAdminUserID)
}
