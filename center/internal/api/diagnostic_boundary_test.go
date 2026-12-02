package api

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sentineledr/center/internal/storage"
)

const apiErrorSecret = "postgres-password=api-runtime-secret"

type trackedAPIError struct {
	calls atomic.Int32
}

func (e *trackedAPIError) Error() string {
	e.calls.Add(1)
	return apiErrorSecret
}

type panickingSlogHandler struct{}

func (panickingSlogHandler) Enabled(context.Context, slog.Level) bool {
	panic("diagnostic handler secret")
}

func (panickingSlogHandler) Handle(context.Context, slog.Record) error {
	panic("diagnostic handler secret")
}

func (h panickingSlogHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h panickingSlogHandler) WithGroup(string) slog.Handler      { return h }

func serveAPIRuntimeFailure(method, target, body string, register func(*http.ServeMux)) *httptest.ResponseRecorder {
	mux := http.NewServeMux()
	register(mux)
	if method == http.MethodPost && target == "/api/v1/reports" && body == "" {
		body = withReportRequestID(`{}`)
	}
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func TestAPIRuntimeDependencyErrorsNeverRenderError(t *testing.T) {
	const ruleID = "11111111-1111-1111-1111-111111111111"
	loggerFor := func(logs *bytes.Buffer) *slog.Logger {
		return slog.New(slog.NewTextHandler(logs, nil))
	}

	tests := []struct {
		name string
		run  func(*slog.Logger, error) *httptest.ResponseRecorder
	}{
		{"findings list", func(log *slog.Logger, err error) *httptest.ResponseRecorder {
			return serveAPIRuntimeFailure(http.MethodGet, "/api/v1/findings", "", func(mux *http.ServeMux) {
				NewFindingsHandler(&fakeReader{err: err}, log).Register(mux)
			})
		}},
		{"chains list", func(log *slog.Logger, err error) *httptest.ResponseRecorder {
			return serveAPIRuntimeFailure(http.MethodGet, "/api/v1/chains", "", func(mux *http.ServeMux) {
				NewChainsHandler(&fakeChainReader{listErr: err}, log).Register(mux)
			})
		}},
		{"chains get", func(log *slog.Logger, err error) *httptest.ResponseRecorder {
			return serveAPIRuntimeFailure(http.MethodGet, "/api/v1/chains/"+chainAPITestID, "", func(mux *http.ServeMux) {
				NewChainsHandler(&fakeChainReader{getErr: err}, log).Register(mux)
			})
		}},
		{"commands list", func(log *slog.Logger, err error) *httptest.ResponseRecorder {
			return serveAPIRuntimeFailure(http.MethodGet, "/api/v1/commands", "", func(mux *http.ServeMux) {
				NewCommandsHandler(&fakeCommandStore{}, log).WithReader(&fakeCommandReader{retErr: err}).RegisterRead(mux)
			})
		}},
		{"commands enqueue", func(log *slog.Logger, err error) *httptest.ResponseRecorder {
			body := `{"agent_id":"` + commandAgentID + `","action":"block_ip","ip":"` + routableIP + `"}`
			return serveAPIRuntimeFailure(http.MethodPost, "/api/v1/commands", body, func(mux *http.ServeMux) {
				NewCommandsHandler(&fakeCommandStore{retErr: err}, log).Register(mux)
			})
		}},
		{"recordings list", func(log *slog.Logger, err error) *httptest.ResponseRecorder {
			return serveAPIRuntimeFailure(http.MethodGet, "/api/v1/recordings", "", func(mux *http.ServeMux) {
				NewRecordingsHandler(&fakeRecordingStore{listErr: err}, log).Register(mux)
			})
		}},
		{"recordings get", func(log *slog.Logger, err error) *httptest.ResponseRecorder {
			return serveAPIRuntimeFailure(http.MethodGet, "/api/v1/recordings/"+apiRecordingID, "", func(mux *http.ServeMux) {
				NewRecordingsHandler(&fakeRecordingStore{getErr: err}, log).Register(mux)
			})
		}},
		{"recordings replay", func(log *slog.Logger, err error) *httptest.ResponseRecorder {
			return serveAPIRuntimeFailure(http.MethodGet, "/api/v1/recordings/"+apiRecordingID+"/replay", "", func(mux *http.ServeMux) {
				NewRecordingsHandler(&fakeRecordingStore{getErr: err}, log).Register(mux)
			})
		}},
		{"reports generate", func(log *slog.Logger, err error) *httptest.ResponseRecorder {
			return serveAPIRuntimeFailure(http.MethodPost, "/api/v1/reports", "", func(mux *http.ServeMux) {
				newPermissiveReportsHandler(&fakeReportService{genErr: err}, log).Register(mux)
			})
		}},
		{"reports list", func(log *slog.Logger, err error) *httptest.ResponseRecorder {
			return serveAPIRuntimeFailure(http.MethodGet, "/api/v1/reports", "", func(mux *http.ServeMux) {
				newPermissiveReportsHandler(&fakeReportService{listErr: err}, log).Register(mux)
			})
		}},
		{"reports get", func(log *slog.Logger, err error) *httptest.ResponseRecorder {
			return serveAPIRuntimeFailure(http.MethodGet, "/api/v1/reports/"+apiTestReportID1, "", func(mux *http.ServeMux) {
				newPermissiveReportsHandler(&fakeReportService{getErr: err}, log).Register(mux)
			})
		}},
		{"reports raw", func(log *slog.Logger, err error) *httptest.ResponseRecorder {
			return serveAPIRuntimeFailure(http.MethodGet, "/api/v1/reports/"+apiTestReportID1+"/raw", "", func(mux *http.ServeMux) {
				newPermissiveReportsHandler(&fakeReportService{getErr: err}, log).Register(mux)
			})
		}},
		{"servers list", func(log *slog.Logger, err error) *httptest.ResponseRecorder {
			return serveAPIRuntimeFailure(http.MethodGet, "/api/v1/servers", "", func(mux *http.ServeMux) {
				NewServersHandler(&fakeAssetStore{listErr: err}, log).Register(mux)
			})
		}},
		{"agents list", func(log *slog.Logger, err error) *httptest.ResponseRecorder {
			return serveAPIRuntimeFailure(http.MethodGet, "/api/v1/agents", "", func(mux *http.ServeMux) {
				NewServersHandler(&fakeAssetStore{listErr: err}, log).Register(mux)
			})
		}},
		{"servers get", func(log *slog.Logger, err error) *httptest.ResponseRecorder {
			return serveAPIRuntimeFailure(http.MethodGet, "/api/v1/servers/11111111-1111-4111-8111-111111111111", "", func(mux *http.ServeMux) {
				NewServersHandler(&fakeAssetStore{getErr: err}, log).Register(mux)
			})
		}},
		{"vulnerabilities list", func(log *slog.Logger, err error) *httptest.ResponseRecorder {
			return serveAPIRuntimeFailure(http.MethodGet, "/api/v1/vulnerabilities", "", func(mux *http.ServeMux) {
				NewVulnerabilitiesHandler(&fakeVulnerabilityReader{err: err}, log).Register(mux)
			})
		}},
		{"threat intel get", func(log *slog.Logger, err error) *httptest.ResponseRecorder {
			return serveAPIRuntimeFailure(http.MethodGet, "/api/v1/threat-intel/45.9.148.99", "", func(mux *http.ServeMux) {
				NewThreatIntelHandler(&fakeIntelReader{getErr: err}, log).Register(mux)
			})
		}},
		{"security rules list", func(log *slog.Logger, err error) *httptest.ResponseRecorder {
			return serveAPIRuntimeFailure(http.MethodGet, "/api/v1/rules", "", func(mux *http.ServeMux) {
				NewSecurityRulesHandler(&fakeSecurityRuleStore{listErr: err}, log).RegisterRead(mux)
			})
		}},
		{"security rules create", func(log *slog.Logger, err error) *httptest.ResponseRecorder {
			return serveAPIRuntimeFailure(http.MethodPost, "/api/v1/rules", securityRuleJSON(""), func(mux *http.ServeMux) {
				NewSecurityRulesHandler(&fakeSecurityRuleStore{createErr: err}, log).RegisterWrite(mux)
			})
		}},
		{"security rules update", func(log *slog.Logger, err error) *httptest.ResponseRecorder {
			return serveAPIRuntimeFailure(http.MethodPut, "/api/v1/rules/"+ruleID, securityRuleJSON(`,"version":1`), func(mux *http.ServeMux) {
				NewSecurityRulesHandler(&fakeSecurityRuleStore{updateErr: err}, log).RegisterWrite(mux)
			})
		}},
		{"alert policies list", func(log *slog.Logger, err error) *httptest.ResponseRecorder {
			return serveAPIRuntimeFailure(http.MethodGet, "/api/v1/alert-channels", "", func(mux *http.ServeMux) {
				NewAlertChannelsHandler(&fakeAlertPolicyStore{listErr: err}, log).RegisterRead(mux)
			})
		}},
		{"alert policies upsert", func(log *slog.Logger, err error) *httptest.ResponseRecorder {
			body := `{"name":"ops","min_severity":"high","enabled":true,"expected_version":0}`
			return serveAPIRuntimeFailure(http.MethodPut, "/api/v1/alert-channels/telegram", body, func(mux *http.ServeMux) {
				NewAlertChannelsHandler(&fakeAlertPolicyStore{upsertErr: err}, log).RegisterWrite(mux)
			})
		}},
		{"login lookup", func(log *slog.Logger, err error) *httptest.ResponseRecorder {
			return serveAPIRuntimeFailure(http.MethodPost, "/api/v1/auth/login", `{"username":"alice","password":"password"}`, func(mux *http.ServeMux) {
				withPermissiveLoginRate(NewLoginHandler(&fakeAccountReader{err: err}, newTestIssuer(t), log)).Register(mux)
			})
		}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var logs bytes.Buffer
			injected := &trackedAPIError{}
			rec := test.run(loggerFor(&logs), injected)
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
			}
			if calls := injected.calls.Load(); calls != 0 {
				t.Fatalf("error Error method called %d times", calls)
			}
			if strings.Contains(logs.String(), apiErrorSecret) || strings.Contains(rec.Body.String(), apiErrorSecret) {
				t.Fatal("runtime dependency error leaked")
			}
			if !strings.Contains(logs.String(), "api dependency failed") {
				t.Fatalf("missing synthetic diagnostic: %q", logs.String())
			}
		})
	}
}

func TestAPIRuntimeDependencyPanicsBecomeStableFailures(t *testing.T) {
	const (
		panicSecret = "postgres-panic=api-runtime-secret"
		ruleID      = "11111111-1111-1111-1111-111111111111"
	)
	tests := []struct {
		name string
		run  func(*slog.Logger) (*httptest.ResponseRecorder, int)
	}{
		{"findings list", func(log *slog.Logger) (*httptest.ResponseRecorder, int) {
			store := &fakeReader{panicValue: panicSecret}
			rec := serveAPIRuntimeFailure(http.MethodGet, "/api/v1/findings", "", func(mux *http.ServeMux) {
				NewFindingsHandler(store, log).Register(mux)
			})
			return rec, store.calls
		}},
		{"chains list", func(log *slog.Logger) (*httptest.ResponseRecorder, int) {
			store := &fakeChainReader{panicValue: panicSecret}
			rec := serveAPIRuntimeFailure(http.MethodGet, "/api/v1/chains", "", func(mux *http.ServeMux) {
				NewChainsHandler(store, log).Register(mux)
			})
			return rec, store.listCalls
		}},
		{"chains get", func(log *slog.Logger) (*httptest.ResponseRecorder, int) {
			store := &fakeChainReader{panicValue: panicSecret}
			rec := serveAPIRuntimeFailure(http.MethodGet, "/api/v1/chains/"+chainAPITestID, "", func(mux *http.ServeMux) {
				NewChainsHandler(store, log).Register(mux)
			})
			return rec, store.getCalls
		}},
		{"commands list", func(log *slog.Logger) (*httptest.ResponseRecorder, int) {
			reader := &fakeCommandReader{panicValue: panicSecret}
			rec := serveAPIRuntimeFailure(http.MethodGet, "/api/v1/commands", "", func(mux *http.ServeMux) {
				NewCommandsHandler(&fakeCommandStore{}, log).WithReader(reader).RegisterRead(mux)
			})
			return rec, reader.calls
		}},
		{"commands enqueue", func(log *slog.Logger) (*httptest.ResponseRecorder, int) {
			store := &fakeCommandStore{panicValue: panicSecret}
			body := `{"agent_id":"` + commandAgentID + `","action":"block_ip","ip":"` + routableIP + `"}`
			rec := serveAPIRuntimeFailure(http.MethodPost, "/api/v1/commands", body, func(mux *http.ServeMux) {
				NewCommandsHandler(store, log).Register(mux)
			})
			return rec, store.calls
		}},
		{"recordings list", func(log *slog.Logger) (*httptest.ResponseRecorder, int) {
			store := &fakeRecordingStore{panicValue: panicSecret}
			rec := serveAPIRuntimeFailure(http.MethodGet, "/api/v1/recordings", "", func(mux *http.ServeMux) {
				NewRecordingsHandler(store, log).Register(mux)
			})
			return rec, store.listCalls
		}},
		{"recordings get", func(log *slog.Logger) (*httptest.ResponseRecorder, int) {
			store := &fakeRecordingStore{panicValue: panicSecret}
			rec := serveAPIRuntimeFailure(http.MethodGet, "/api/v1/recordings/"+apiRecordingID, "", func(mux *http.ServeMux) {
				NewRecordingsHandler(store, log).Register(mux)
			})
			return rec, store.getCalls
		}},
		{"recordings replay", func(log *slog.Logger) (*httptest.ResponseRecorder, int) {
			store := &fakeRecordingStore{panicValue: panicSecret}
			rec := serveAPIRuntimeFailure(http.MethodGet, "/api/v1/recordings/"+apiRecordingID+"/replay", "", func(mux *http.ServeMux) {
				NewRecordingsHandler(store, log).Register(mux)
			})
			return rec, store.getCalls
		}},
		{"reports generate", func(log *slog.Logger) (*httptest.ResponseRecorder, int) {
			svc := &fakeReportService{panicValue: panicSecret}
			rec := serveAPIRuntimeFailure(http.MethodPost, "/api/v1/reports", "", func(mux *http.ServeMux) {
				newPermissiveReportsHandler(svc, log).Register(mux)
			})
			return rec, svc.genCalls
		}},
		{"reports list", func(log *slog.Logger) (*httptest.ResponseRecorder, int) {
			svc := &fakeReportService{panicValue: panicSecret}
			rec := serveAPIRuntimeFailure(http.MethodGet, "/api/v1/reports", "", func(mux *http.ServeMux) {
				newPermissiveReportsHandler(svc, log).Register(mux)
			})
			return rec, svc.listCalls
		}},
		{"reports get", func(log *slog.Logger) (*httptest.ResponseRecorder, int) {
			svc := &fakeReportService{panicValue: panicSecret}
			rec := serveAPIRuntimeFailure(http.MethodGet, "/api/v1/reports/"+apiTestReportID1, "", func(mux *http.ServeMux) {
				newPermissiveReportsHandler(svc, log).Register(mux)
			})
			return rec, svc.getCalls
		}},
		{"reports raw", func(log *slog.Logger) (*httptest.ResponseRecorder, int) {
			svc := &fakeReportService{panicValue: panicSecret}
			rec := serveAPIRuntimeFailure(http.MethodGet, "/api/v1/reports/"+apiTestReportID1+"/raw", "", func(mux *http.ServeMux) {
				newPermissiveReportsHandler(svc, log).Register(mux)
			})
			return rec, svc.getCalls
		}},
		{"servers list", func(log *slog.Logger) (*httptest.ResponseRecorder, int) {
			store := &fakeAssetStore{panicValue: panicSecret}
			rec := serveAPIRuntimeFailure(http.MethodGet, "/api/v1/servers", "", func(mux *http.ServeMux) {
				NewServersHandler(store, log).Register(mux)
			})
			return rec, store.listCalls
		}},
		{"agents list", func(log *slog.Logger) (*httptest.ResponseRecorder, int) {
			store := &fakeAssetStore{panicValue: panicSecret}
			rec := serveAPIRuntimeFailure(http.MethodGet, "/api/v1/agents", "", func(mux *http.ServeMux) {
				NewServersHandler(store, log).Register(mux)
			})
			return rec, store.listCalls
		}},
		{"servers get", func(log *slog.Logger) (*httptest.ResponseRecorder, int) {
			store := &fakeAssetStore{panicValue: panicSecret}
			rec := serveAPIRuntimeFailure(http.MethodGet, "/api/v1/servers/11111111-1111-4111-8111-111111111111", "", func(mux *http.ServeMux) {
				NewServersHandler(store, log).Register(mux)
			})
			return rec, store.getCalls
		}},
		{"vulnerabilities list", func(log *slog.Logger) (*httptest.ResponseRecorder, int) {
			store := &fakeVulnerabilityReader{panicValue: panicSecret}
			rec := serveAPIRuntimeFailure(http.MethodGet, "/api/v1/vulnerabilities", "", func(mux *http.ServeMux) {
				NewVulnerabilitiesHandler(store, log).Register(mux)
			})
			return rec, store.calls
		}},
		{"threat intel get", func(log *slog.Logger) (*httptest.ResponseRecorder, int) {
			store := &fakeIntelReader{panicValue: panicSecret}
			rec := serveAPIRuntimeFailure(http.MethodGet, "/api/v1/threat-intel/45.9.148.99", "", func(mux *http.ServeMux) {
				NewThreatIntelHandler(store, log).Register(mux)
			})
			return rec, store.calls
		}},
		{"security rules list", func(log *slog.Logger) (*httptest.ResponseRecorder, int) {
			store := &fakeSecurityRuleStore{panicValue: panicSecret}
			rec := serveAPIRuntimeFailure(http.MethodGet, "/api/v1/rules", "", func(mux *http.ServeMux) {
				NewSecurityRulesHandler(store, log).RegisterRead(mux)
			})
			return rec, store.listCalls
		}},
		{"security rules create", func(log *slog.Logger) (*httptest.ResponseRecorder, int) {
			store := &fakeSecurityRuleStore{panicValue: panicSecret}
			rec := serveAPIRuntimeFailure(http.MethodPost, "/api/v1/rules", securityRuleJSON(""), func(mux *http.ServeMux) {
				NewSecurityRulesHandler(store, log).RegisterWrite(mux)
			})
			return rec, store.createCalls
		}},
		{"security rules update", func(log *slog.Logger) (*httptest.ResponseRecorder, int) {
			store := &fakeSecurityRuleStore{panicValue: panicSecret}
			rec := serveAPIRuntimeFailure(http.MethodPut, "/api/v1/rules/"+ruleID, securityRuleJSON(`,"version":1`), func(mux *http.ServeMux) {
				NewSecurityRulesHandler(store, log).RegisterWrite(mux)
			})
			return rec, store.updateCalls
		}},
		{"alert policies list", func(log *slog.Logger) (*httptest.ResponseRecorder, int) {
			store := &fakeAlertPolicyStore{panicValue: panicSecret}
			rec := serveAPIRuntimeFailure(http.MethodGet, "/api/v1/alert-channels", "", func(mux *http.ServeMux) {
				NewAlertChannelsHandler(store, log).RegisterRead(mux)
			})
			return rec, store.listCalls
		}},
		{"alert policies upsert", func(log *slog.Logger) (*httptest.ResponseRecorder, int) {
			store := &fakeAlertPolicyStore{panicValue: panicSecret}
			body := `{"name":"ops","min_severity":"high","enabled":true,"expected_version":0}`
			rec := serveAPIRuntimeFailure(http.MethodPut, "/api/v1/alert-channels/telegram", body, func(mux *http.ServeMux) {
				NewAlertChannelsHandler(store, log).RegisterWrite(mux)
			})
			return rec, store.upsertCalls
		}},
		{"login lookup", func(log *slog.Logger) (*httptest.ResponseRecorder, int) {
			store := &fakeAccountReader{panicValue: panicSecret}
			rec := serveAPIRuntimeFailure(http.MethodPost, "/api/v1/auth/login", `{"username":"alice","password":"password"}`, func(mux *http.ServeMux) {
				withPermissiveLoginRate(NewLoginHandler(store, newTestIssuer(t), log)).Register(mux)
			})
			return rec, store.calls
		}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var logs bytes.Buffer
			rec, calls := test.run(slog.New(slog.NewTextHandler(&logs, nil)))
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
			}
			if calls != 1 {
				t.Fatalf("dependency calls = %d, want 1", calls)
			}
			if strings.Contains(logs.String(), panicSecret) || strings.Contains(rec.Body.String(), panicSecret) || strings.Contains(logs.String(), "goroutine") {
				t.Fatal("panic value or stack leaked")
			}
			if !strings.Contains(logs.String(), "api dependency failed") {
				t.Fatalf("missing synthetic diagnostic: %q", logs.String())
			}
		})
	}
}

func TestAPIDependencyPanicDoesNotPoisonNextRequest(t *testing.T) {
	store := &fakeReader{panicValue: "first request secret"}
	var logs bytes.Buffer
	handler := NewFindingsHandler(store, slog.New(slog.NewTextHandler(&logs, nil)))
	mux := http.NewServeMux()
	handler.Register(mux)

	first := do(t, mux, "/api/v1/findings")
	if first.Code != http.StatusInternalServerError {
		t.Fatalf("first status = %d", first.Code)
	}
	store.panicValue = nil
	second := do(t, mux, "/api/v1/findings")
	if second.Code != http.StatusOK || store.calls != 2 {
		t.Fatalf("second status = %d, calls = %d", second.Code, store.calls)
	}
	if strings.Contains(logs.String(), "first request secret") {
		t.Fatal("panic value leaked")
	}
}

type panickingIsError struct{}

func (panickingIsError) Error() string { return "must not be logged" }
func (panickingIsError) Is(error) bool { panic("error classification secret") }

func TestAPIErrorClassificationContainsPanic(t *testing.T) {
	if isAPIError(panickingIsError{}, storage.ErrNotFound) {
		t.Fatal("panicking error classifier must not match")
	}
}

func TestAPIDependencyBoundariesClearSuccessValuesAfterPanic(t *testing.T) {
	value, err := callAPIDependency(func() (string, error) {
		panic("single-value secret")
	})
	if value != "" || !isAPIError(err, errAPIDependencyPanic) {
		t.Fatalf("single result = %q, err = %v", value, err)
	}
	first, second, err := callAPIDependency2(func() (string, int, error) {
		panic("two-value secret")
	})
	if first != "" || second != 0 || !isAPIError(err, errAPIDependencyPanic) {
		t.Fatalf("double result = %q/%d, err = %v", first, second, err)
	}
}

func TestAPIFailureDiagnosticContainsLoggerPanic(t *testing.T) {
	logAPIFailure(slog.New(panickingSlogHandler{}), apiFailureListFindings)
}

func TestAPIFailureCategoriesAreUniqueAndBounded(t *testing.T) {
	categories := []apiFailureCategory{
		apiFailureListAlertPolicies, apiFailureUpsertAlertPolicy, apiFailureCreateAlertChannelTest,
		apiFailureGetAlertChannelTest, apiFailureListAlertDeliveryHistory, apiFailureLookupUser,
		apiFailureIssueToken, apiFailureListChains, apiFailureGetChain, apiFailureListCommands,
		apiFailureEnqueueCommand, apiFailureListFindings, apiFailureGetFinding, apiFailureGetFindingWorkload,
		apiFailureListRecordings,
		apiFailureGetRecording, apiFailureGetRecordingReplay, apiFailureGenerateReport,
		apiFailureListReports, apiFailureGetReport, apiFailureGetReportRaw,
		apiFailureListSecurityRules, apiFailureCreateSecurityRule, apiFailureUpdateSecurityRule,
		apiFailureListServers, apiFailureListAgents, apiFailureGetAgent, apiFailureRevokeAgent, apiFailureGetServer,
		apiFailureListSites, apiFailureGetSite, apiFailureListEvents, apiFailureGetEvent,
		apiFailureGetSSHEventEvidence, apiFailureGetProcessEventEvidence, apiFailureGetNetworkEventEvidence,
		apiFailureGetFIMEventEvidence, apiFailureGetHoneypotEventEvidence, apiFailureGetWebShellEventEvidence,
		apiFailureGetWebLogEventEvidence, apiFailureGetPersistenceEventEvidence, apiFailureGetSSHResidencyEventEvidence,
		apiFailureGetCMSCoreIntegrityEventEvidence,
		apiFailureGetCMSDBAuditEventEvidence,
		apiFailureGetWordPressIntegrityEventEvidence,
		apiFailureGetEyouCMSIntegrityEventEvidence,
		apiFailureGetSecurityBaselineEventEvidence,
		apiFailureGetSiteIsolationEventEvidence,
		apiFailureGetPrivilegeSurfaceEventEvidence,
		apiFailureGetInventorySnapshotEventEvidence,
		apiFailureListAuditActivities,
		apiFailureGetThreatIntel, apiFailureListVulnerabilities,
		apiFailureListNotifications, apiFailureGetNotificationUnreadCount, apiFailureMarkNotificationRead,
		apiFailureMarkNotificationsReadThrough,
		apiFailureGetNotificationPreferences, apiFailureUpdateNotificationPreferences,
		apiFailureTestAIConnection,
	}
	seen := make(map[apiFailureCategory]struct{}, len(categories))
	for _, category := range categories {
		if category == "" || len(category) > 64 {
			t.Fatalf("invalid category %q", category)
		}
		for _, char := range category {
			if (char < 'a' || char > 'z') && char != '_' {
				t.Fatalf("category %q contains unsafe character", category)
			}
		}
		if _, duplicate := seen[category]; duplicate {
			t.Fatalf("duplicate category %q", category)
		}
		seen[category] = struct{}{}
	}
}

var _ storage.FindingReader = (*fakeReader)(nil)
