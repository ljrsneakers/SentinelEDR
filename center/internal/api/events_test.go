package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/storage"
)

type fakeEventAssetReader struct {
	items                 []storage.EventAsset
	item                  storage.EventAsset
	sshItem               storage.SSHEventEvidence
	processItem           storage.ProcessEventEvidence
	networkItem           storage.NetworkEventEvidence
	fimItem               storage.FIMEventEvidence
	honeypotItem          storage.HoneypotEventEvidence
	webshellItem          storage.WebShellEventEvidence
	weblogItem            storage.WebLogEventEvidence
	persistItem           storage.PersistenceEventEvidence
	sshResidencyItem      storage.SSHResidencyEventEvidence
	cmsCoreItem           storage.CMSCoreIntegrityEventEvidence
	cmsDBAuditItem        storage.CMSDBAuditEventEvidence
	wordpressItem         storage.WordPressIntegrityEventEvidence
	eyouCMSItem           storage.EyouCMSIntegrityEventEvidence
	securityBaselineItem  storage.SecurityBaselineEventEvidence
	siteIsolationItem     storage.SiteIsolationEventEvidence
	privilegeSurfaceItem  storage.PrivilegeSurfaceEventEvidence
	inventorySnapshotItem storage.InventorySnapshotEventEvidence
	err                   error
	panicWith             any
	query                 storage.EventAssetQuery
	orgID                 string
	id                    string
	at                    time.Time
	calls                 int
}

func (f *fakeEventAssetReader) ListEventAssets(_ context.Context, q storage.EventAssetQuery) ([]storage.EventAsset, error) {
	f.calls++
	f.query = q
	if f.panicWith != nil {
		panic(f.panicWith)
	}
	return f.items, f.err
}

func (f *fakeEventAssetReader) GetEventAsset(_ context.Context, orgID, id string, at time.Time) (storage.EventAsset, error) {
	f.calls++
	f.orgID, f.id, f.at = orgID, id, at
	if f.panicWith != nil {
		panic(f.panicWith)
	}
	return f.item, f.err
}

func (f *fakeEventAssetReader) GetSSHEventEvidence(_ context.Context, orgID, id string, at time.Time) (storage.SSHEventEvidence, error) {
	f.calls++
	f.orgID, f.id, f.at = orgID, id, at
	if f.panicWith != nil {
		panic(f.panicWith)
	}
	return f.sshItem, f.err
}

func (f *fakeEventAssetReader) GetProcessEventEvidence(_ context.Context, orgID, id string, at time.Time) (storage.ProcessEventEvidence, error) {
	f.calls++
	f.orgID, f.id, f.at = orgID, id, at
	if f.panicWith != nil {
		panic(f.panicWith)
	}
	return f.processItem, f.err
}

func (f *fakeEventAssetReader) GetNetworkEventEvidence(_ context.Context, orgID, id string, at time.Time) (storage.NetworkEventEvidence, error) {
	f.calls++
	f.orgID, f.id, f.at = orgID, id, at
	if f.panicWith != nil {
		panic(f.panicWith)
	}
	return f.networkItem, f.err
}

func (f *fakeEventAssetReader) GetFIMEventEvidence(_ context.Context, orgID, id string, at time.Time) (storage.FIMEventEvidence, error) {
	f.calls++
	f.orgID, f.id, f.at = orgID, id, at
	if f.panicWith != nil {
		panic(f.panicWith)
	}
	return f.fimItem, f.err
}

func (f *fakeEventAssetReader) GetHoneypotEventEvidence(_ context.Context, orgID, id string, at time.Time) (storage.HoneypotEventEvidence, error) {
	f.calls++
	f.orgID, f.id, f.at = orgID, id, at
	if f.panicWith != nil {
		panic(f.panicWith)
	}
	return f.honeypotItem, f.err
}

func (f *fakeEventAssetReader) GetWebShellEventEvidence(_ context.Context, orgID, id string, at time.Time) (storage.WebShellEventEvidence, error) {
	f.calls++
	f.orgID, f.id, f.at = orgID, id, at
	if f.panicWith != nil {
		panic(f.panicWith)
	}
	return f.webshellItem, f.err
}

func (f *fakeEventAssetReader) GetWebLogEventEvidence(_ context.Context, orgID, id string, at time.Time) (storage.WebLogEventEvidence, error) {
	f.calls++
	f.orgID, f.id, f.at = orgID, id, at
	if f.panicWith != nil {
		panic(f.panicWith)
	}
	return f.weblogItem, f.err
}

func (f *fakeEventAssetReader) GetPersistenceEventEvidence(_ context.Context, orgID, id string, at time.Time) (storage.PersistenceEventEvidence, error) {
	f.calls++
	f.orgID, f.id, f.at = orgID, id, at
	if f.panicWith != nil {
		panic(f.panicWith)
	}
	return f.persistItem, f.err
}

func (f *fakeEventAssetReader) GetSSHResidencyEventEvidence(_ context.Context, orgID, id string, at time.Time) (storage.SSHResidencyEventEvidence, error) {
	f.calls++
	f.orgID, f.id, f.at = orgID, id, at
	if f.panicWith != nil {
		panic(f.panicWith)
	}
	return f.sshResidencyItem, f.err
}

func (f *fakeEventAssetReader) GetCMSCoreIntegrityEventEvidence(_ context.Context, orgID, id string, at time.Time) (storage.CMSCoreIntegrityEventEvidence, error) {
	f.calls++
	f.orgID, f.id, f.at = orgID, id, at
	if f.panicWith != nil {
		panic(f.panicWith)
	}
	return f.cmsCoreItem, f.err
}

func (f *fakeEventAssetReader) GetCMSDBAuditEventEvidence(_ context.Context, orgID, id string, at time.Time) (storage.CMSDBAuditEventEvidence, error) {
	f.calls++
	f.orgID, f.id, f.at = orgID, id, at
	if f.panicWith != nil {
		panic(f.panicWith)
	}
	return f.cmsDBAuditItem, f.err
}

func (f *fakeEventAssetReader) GetWordPressIntegrityEventEvidence(_ context.Context, orgID, id string, at time.Time) (storage.WordPressIntegrityEventEvidence, error) {
	f.calls++
	f.orgID, f.id, f.at = orgID, id, at
	if f.panicWith != nil {
		panic(f.panicWith)
	}
	return f.wordpressItem, f.err
}

func (f *fakeEventAssetReader) GetEyouCMSIntegrityEventEvidence(_ context.Context, orgID, id string, at time.Time) (storage.EyouCMSIntegrityEventEvidence, error) {
	f.calls++
	f.orgID, f.id, f.at = orgID, id, at
	if f.panicWith != nil {
		panic(f.panicWith)
	}
	return f.eyouCMSItem, f.err
}

func (f *fakeEventAssetReader) GetSecurityBaselineEventEvidence(_ context.Context, orgID, id string, at time.Time) (storage.SecurityBaselineEventEvidence, error) {
	f.calls++
	f.orgID, f.id, f.at = orgID, id, at
	if f.panicWith != nil {
		panic(f.panicWith)
	}
	return f.securityBaselineItem, f.err
}

func (f *fakeEventAssetReader) GetSiteIsolationEventEvidence(_ context.Context, orgID, id string, at time.Time) (storage.SiteIsolationEventEvidence, error) {
	f.calls++
	f.orgID, f.id, f.at = orgID, id, at
	if f.panicWith != nil {
		panic(f.panicWith)
	}
	return f.siteIsolationItem, f.err
}

func (f *fakeEventAssetReader) GetPrivilegeSurfaceEventEvidence(_ context.Context, orgID, id string, at time.Time) (storage.PrivilegeSurfaceEventEvidence, error) {
	f.calls++
	f.orgID, f.id, f.at = orgID, id, at
	if f.panicWith != nil {
		panic(f.panicWith)
	}
	return f.privilegeSurfaceItem, f.err
}

func (f *fakeEventAssetReader) GetInventorySnapshotEventEvidence(_ context.Context, orgID, id string, at time.Time) (storage.InventorySnapshotEventEvidence, error) {
	f.calls++
	f.orgID, f.id, f.at = orgID, id, at
	if f.panicWith != nil {
		panic(f.panicWith)
	}
	return f.inventorySnapshotItem, f.err
}

func apiSampleEvent() storage.EventAsset {
	return storage.EventAsset{ID: "42", ServerID: apiServerID, Hostname: "web-01",
		SiteID: apiSiteID, SiteDomain: "example.com", Type: "process", Severity: "high",
		Score: 88, Title: "可疑进程", CreatedAt: time.Date(2026, 8, 22, 9, 0, 0, 0, time.UTC)}
}

func newEventsMux(store *fakeEventAssetReader) *http.ServeMux {
	mux := http.NewServeMux()
	NewEventsHandler(store, discardLogger()).Register(mux)
	return mux
}

func TestEventsListHappyPathFiltersCursorAndNoStore(t *testing.T) {
	item := apiSampleEvent()
	store := &fakeEventAssetReader{items: []storage.EventAsset{item}}
	url := "/api/v1/events?server_id=" + apiServerID + "&site_id=" + apiSiteID +
		"&type=process&from=2026-08-22T08:00:00Z&until=2026-08-22T10:00:00Z" +
		"&limit=1&before=2026-08-22T10:00:00Z&before_id=50"
	rec := do(t, newEventsMux(store), url)
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" ||
		rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("status=%d headers=%v body=%s", rec.Code, rec.Header(), rec.Body.String())
	}
	if store.query.OrgID != storage.DefaultOrgID || store.query.ServerID != apiServerID ||
		store.query.SiteID != apiSiteID || store.query.Type != "process" || store.query.BeforeID != "50" {
		t.Fatalf("query=%+v", store.query)
	}
	var response eventListResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Count != 1 || response.NextBeforeID != "42" || response.Items[0].Title != item.Title {
		t.Fatalf("response=%+v", response)
	}
}

func TestEventsRejectInvalidQueriesBeforeStore(t *testing.T) {
	for _, url := range []string{
		"/api/v1/events?server_id=nope",
		"/api/v1/events?site_id=nope",
		"/api/v1/events?type=future",
		"/api/v1/events?from=nope",
		"/api/v1/events?from=2026-08-22T10:00:00Z&until=2026-08-22T09:00:00Z",
		"/api/v1/events?before=2026-08-22T10:00:00Z",
		"/api/v1/events?before=2026-08-22T10:00:00Z&before_id=01",
		"/api/v1/events?limit=1&limit=2",
		"/api/v1/events/42",
		"/api/v1/events/01?at=2026-08-22T09:00:00Z",
	} {
		store := &fakeEventAssetReader{}
		rec := do(t, newEventsMux(store), url)
		if rec.Code != http.StatusBadRequest || store.calls != 0 {
			t.Fatalf("url=%s status=%d calls=%d", url, rec.Code, store.calls)
		}
	}
}

func TestEventDetailRequiresCompositeIdentityAndScopesOrganization(t *testing.T) {
	item := apiSampleEvent()
	store := &fakeEventAssetReader{item: item}
	rec := do(t, newEventsMux(store), "/api/v1/events/42?at=2026-08-22T09:00:00Z")
	if rec.Code != http.StatusOK || store.orgID != storage.DefaultOrgID || store.id != "42" ||
		!store.at.Equal(item.CreatedAt) {
		t.Fatalf("status=%d org=%q id=%q at=%s", rec.Code, store.orgID, store.id, store.at)
	}
	store.err = storage.ErrNotFound
	rec = do(t, newEventsMux(store), "/api/v1/events/42?at=2026-08-22T09:00:00Z")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestEventsRejectInvalidDependencyAndSyntheticFailures(t *testing.T) {
	bad := apiSampleEvent()
	bad.Title = "unsafe\ncontrol"
	for _, store := range []*fakeEventAssetReader{
		{items: []storage.EventAsset{bad}},
		{panicWith: "secret-response"},
		{err: errors.New("postgres://secret")},
	} {
		rec := do(t, newEventsMux(store), "/api/v1/events")
		if rec.Code != http.StatusInternalServerError || rec.Body.String() != "{\"error\":\"internal error\"}\n" {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
}

func TestSSHEventEvidenceStrictUnionCompositeIdentityAndNoStore(t *testing.T) {
	created := time.Date(2026, 8, 22, 9, 0, 0, 0, time.UTC)
	invalid := false
	store := &fakeEventAssetReader{sshItem: storage.SSHEventEvidence{
		EventID: "42", CreatedAt: created, Kind: storage.SSHEventKindBruteForce,
		SourceIP: "10.0.0.8", FailCount: 10, WindowSeconds: 300,
		InvalidUser: &invalid, Recommendation: storage.SSHRecommendationBlockIP,
	}}
	rec := do(t, newEventsMux(store), "/api/v1/events/42/ssh?at=2026-08-22T09:00:00Z")
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" ||
		rec.Header().Get("X-Content-Type-Options") != "nosniff" || store.orgID != storage.DefaultOrgID ||
		store.id != "42" || !store.at.Equal(created) {
		t.Fatalf("status=%d headers=%v store=%+v body=%s", rec.Code, rec.Header(), store, rec.Body.String())
	}
	if body := rec.Body.String(); strings.Contains(body, "message") || strings.Contains(body, "trace_key") ||
		strings.Contains(body, "username") || !strings.Contains(body, `"invalid_user":false`) {
		t.Fatalf("unexpected body=%s", body)
	}
}

func TestSSHEventEvidenceRejectsInvalidInputAndDependencyBeforeDisclosure(t *testing.T) {
	for _, url := range []string{
		"/api/v1/events/01/ssh?at=2026-08-22T09:00:00Z",
		"/api/v1/events/42/ssh",
		"/api/v1/events/42/ssh?at=bad",
		"/api/v1/events/42/ssh?at=2026-08-22T09:00:00Z&at=2026-08-22T09:00:00Z",
	} {
		store := &fakeEventAssetReader{}
		rec := do(t, newEventsMux(store), url)
		if rec.Code != http.StatusBadRequest || store.calls != 0 {
			t.Fatalf("url=%s status=%d calls=%d", url, rec.Code, store.calls)
		}
	}
	created := time.Date(2026, 8, 22, 9, 0, 0, 0, time.UTC)
	for _, store := range []*fakeEventAssetReader{
		{sshItem: storage.SSHEventEvidence{EventID: "42", CreatedAt: created,
			Kind: storage.SSHEventKindAcceptedLogin, SourceIP: "45.9.148.99", Method: "secret-method", SourcePort: 22}},
		{panicWith: "raw-auth-log-secret"},
		{err: errors.New("postgres://secret")},
	} {
		rec := do(t, newEventsMux(store), "/api/v1/events/42/ssh?at=2026-08-22T09:00:00Z")
		if rec.Code != http.StatusInternalServerError || rec.Body.String() != "{\"error\":\"internal error\"}\n" ||
			strings.Contains(rec.Body.String(), "secret") {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
	store := &fakeEventAssetReader{err: storage.ErrNotFound}
	rec := do(t, newEventsMux(store), "/api/v1/events/42/ssh?at=2026-08-22T09:00:00Z")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestProcessEventEvidenceCompositeIdentityNoStoreAndNoRawProjection(t *testing.T) {
	created := time.Date(2026, 8, 22, 9, 0, 0, 0, time.UTC)
	store := &fakeEventAssetReader{processItem: storage.ProcessEventEvidence{
		EventID: "42", CreatedAt: created, Rule: storage.ProcessRuleReverseShell,
		AttackType: "reverse_shell", ProcessName: "bash", PID: 4242, PPID: 7,
		ParentProcessName: "sshd", UID: 1000, ExecutablePath: "/usr/bin/bash",
		State: "S", HasCmdline: true, RSSKB: "4096",
		Evidence: "reverse-shell command pattern matched",
	}}
	rec := do(t, newEventsMux(store), "/api/v1/events/42/process?at=2026-08-22T09:00:00Z")
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" ||
		rec.Header().Get("X-Content-Type-Options") != "nosniff" || store.orgID != storage.DefaultOrgID ||
		store.id != "42" || !store.at.Equal(created) {
		t.Fatalf("status=%d headers=%v store=%+v body=%s", rec.Code, rec.Header(), store, rec.Body.String())
	}
	body := rec.Body.String()
	for _, marker := range []string{"message", "entities", "detail", "trace_key", "agent_seq", "recording_v1", `"cmdline":`} {
		if strings.Contains(body, marker) {
			t.Fatalf("body exposed %q: %s", marker, body)
		}
	}
	if !strings.Contains(body, `"has_cmdline":true`) || !strings.Contains(body, `"executable_deleted":false`) {
		t.Fatalf("typed flags missing: %s", body)
	}
}

func TestProcessEventEvidenceRejectsInputDependencyAndBadSuccessValue(t *testing.T) {
	for _, url := range []string{
		"/api/v1/events/01/process?at=2026-08-22T09:00:00Z",
		"/api/v1/events/42/process",
		"/api/v1/events/42/process?at=bad",
		"/api/v1/events/42/process?at=2026-08-22T09:00:00Z&at=2026-08-22T09:00:00Z",
	} {
		store := &fakeEventAssetReader{}
		rec := do(t, newEventsMux(store), url)
		if rec.Code != http.StatusBadRequest || store.calls != 0 {
			t.Fatalf("url=%s status=%d calls=%d", url, rec.Code, store.calls)
		}
	}
	created := time.Date(2026, 8, 22, 9, 0, 0, 0, time.UTC)
	for _, store := range []*fakeEventAssetReader{
		{processItem: storage.ProcessEventEvidence{EventID: "42", CreatedAt: created,
			Rule: storage.ProcessRuleMiner, AttackType: "reverse_shell", PID: 7, PPID: 1,
			State: "R", Evidence: "raw PROCESS_SECRET argv"}},
		{panicWith: "PROCESS_RAW_SECRET"},
		{err: errors.New("postgres://process-secret")},
	} {
		rec := do(t, newEventsMux(store), "/api/v1/events/42/process?at=2026-08-22T09:00:00Z")
		if rec.Code != http.StatusInternalServerError || rec.Body.String() != "{\"error\":\"internal error\"}\n" ||
			strings.Contains(rec.Body.String(), "SECRET") {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
	store := &fakeEventAssetReader{err: storage.ErrNotFound}
	rec := do(t, newEventsMux(store), "/api/v1/events/42/process?at=2026-08-22T09:00:00Z")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestNetworkEventEvidenceCompositeIdentityNoStoreAndNoRawProjection(t *testing.T) {
	created := time.Date(2026, 8, 22, 9, 0, 0, 0, time.UTC)
	store := &fakeEventAssetReader{networkItem: storage.NetworkEventEvidence{
		EventID: "42", CreatedAt: created, Kind: storage.NetworkEventKindOutbound,
		Rule: storage.NetworkRuleReverseShellConn, AttackType: "reverse_shell", Protocol: "tcp6",
		LocalIP: "2001:db8::10", LocalPort: 43120, RemoteIP: "2001:db8::20", RemotePort: 4444,
		State: "ESTABLISHED", UID: 1000, PID: 4242, ProcessName: "bash",
		ExecutablePath: "/usr/bin/bash", Evidence: "shell/interpreter has an established outbound socket",
	}}
	rec := do(t, newEventsMux(store), "/api/v1/events/42/network?at=2026-08-22T09:00:00Z")
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" ||
		rec.Header().Get("X-Content-Type-Options") != "nosniff" || store.orgID != storage.DefaultOrgID ||
		store.id != "42" || !store.at.Equal(created) {
		t.Fatalf("status=%d headers=%v store=%+v body=%s", rec.Code, rec.Header(), store, rec.Body.String())
	}
	body := rec.Body.String()
	for _, marker := range []string{"message", "entities", "detail", "trace_key", "agent_seq", "packet", "payload", "cmdline"} {
		if strings.Contains(body, marker) {
			t.Fatalf("body exposed %q: %s", marker, body)
		}
	}
	if !strings.Contains(body, `"remote_ip":"2001:db8::20"`) || !strings.Contains(body, `"state":"ESTABLISHED"`) {
		t.Fatalf("typed network fields missing: %s", body)
	}

	store.networkItem = storage.NetworkEventEvidence{
		EventID: "42", CreatedAt: created, Kind: storage.NetworkEventKindListener,
		Rule: storage.NetworkRuleBackdoorListener, AttackType: "backdoor", Protocol: "tcp",
		LocalIP: "0.0.0.0", LocalPort: 31337, State: "LISTEN", UID: 0, PID: 77,
		ProcessName: "bash", ExecutablePath: "/bin/bash", Evidence: "shell-like process owns a listening socket",
	}
	rec = do(t, newEventsMux(store), "/api/v1/events/42/network?at=2026-08-22T09:00:00Z")
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "remote_ip") ||
		strings.Contains(rec.Body.String(), "remote_port") {
		t.Fatalf("listener leaked placeholder endpoint: status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestNetworkEventEvidenceRejectsInputDependencyAndBadSuccessValue(t *testing.T) {
	for _, url := range []string{
		"/api/v1/events/01/network?at=2026-08-22T09:00:00Z",
		"/api/v1/events/42/network",
		"/api/v1/events/42/network?at=bad",
		"/api/v1/events/42/network?at=2026-08-22T09:00:00Z&at=2026-08-22T09:00:00Z",
	} {
		store := &fakeEventAssetReader{}
		rec := do(t, newEventsMux(store), url)
		if rec.Code != http.StatusBadRequest || store.calls != 0 {
			t.Fatalf("url=%s status=%d calls=%d", url, rec.Code, store.calls)
		}
	}
	created := time.Date(2026, 8, 22, 9, 0, 0, 0, time.UTC)
	for _, store := range []*fakeEventAssetReader{
		{networkItem: storage.NetworkEventEvidence{EventID: "42", CreatedAt: created,
			Kind: storage.NetworkEventKindOutbound, Rule: storage.NetworkRuleC2Port,
			AttackType: "backdoor", Protocol: "tcp", LocalIP: "10.0.0.8", LocalPort: 43120,
			RemoteIP: "45.9.148.99", RemotePort: 4444, State: "ESTABLISHED",
			Evidence: "RAW_NETWORK_SECRET"}},
		{panicWith: "RAW_NETWORK_SECRET"},
		{err: errors.New("postgres://network-secret")},
	} {
		rec := do(t, newEventsMux(store), "/api/v1/events/42/network?at=2026-08-22T09:00:00Z")
		if rec.Code != http.StatusInternalServerError || rec.Body.String() != "{\"error\":\"internal error\"}\n" ||
			strings.Contains(rec.Body.String(), "SECRET") {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
	store := &fakeEventAssetReader{err: storage.ErrNotFound}
	rec := do(t, newEventsMux(store), "/api/v1/events/42/network?at=2026-08-22T09:00:00Z")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestFIMEventEvidenceStrictUnionFullIdentityAndNoRawProjection(t *testing.T) {
	created := time.Date(2026, 8, 22, 9, 0, 0, 0, time.UTC)
	count := 0
	store := &fakeEventAssetReader{fimItem: storage.FIMEventEvidence{
		EventID: "42", CreatedAt: created, Kind: storage.FIMEventKindBaseline, FileCount: &count,
	}}
	rec := do(t, newEventsMux(store), "/api/v1/events/42/fim?at=2026-08-22T09:00:00Z")
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" ||
		rec.Header().Get("X-Content-Type-Options") != "nosniff" || store.orgID != storage.DefaultOrgID ||
		store.id != "42" || !store.at.Equal(created) {
		t.Fatalf("status=%d headers=%v store=%+v body=%s", rec.Code, rec.Header(), store, rec.Body.String())
	}
	body := rec.Body.String()
	for _, marker := range []string{"message", "entities", "detail", "trace_key", "agent_seq", "paths", "content"} {
		if strings.Contains(body, marker) {
			t.Fatalf("unsafe marker %q in body=%s", marker, body)
		}
	}
	if !strings.Contains(body, `"file_count":0`) {
		t.Fatalf("baseline zero count missing from body=%s", body)
	}
}

func TestFIMEventEvidenceRejectsInputDependencyAndBadSuccessValue(t *testing.T) {
	for _, url := range []string{
		"/api/v1/events/01/fim?at=2026-08-22T09:00:00Z",
		"/api/v1/events/42/fim",
		"/api/v1/events/42/fim?at=bad",
		"/api/v1/events/42/fim?at=2026-08-22T09:00:00Z&at=2026-08-22T09:00:00Z",
	} {
		store := &fakeEventAssetReader{}
		rec := do(t, newEventsMux(store), url)
		if rec.Code != http.StatusBadRequest || store.calls != 0 {
			t.Fatalf("url=%s status=%d calls=%d", url, rec.Code, store.calls)
		}
	}
	created := time.Date(2026, 8, 22, 9, 0, 0, 0, time.UTC)
	for _, store := range []*fakeEventAssetReader{
		{fimItem: storage.FIMEventEvidence{EventID: "42", CreatedAt: created, Kind: "raw-content"}},
		{panicWith: "fim-file-content-secret"},
		{err: errors.New("postgres://fim-secret")},
	} {
		rec := do(t, newEventsMux(store), "/api/v1/events/42/fim?at=2026-08-22T09:00:00Z")
		if rec.Code != http.StatusInternalServerError || rec.Body.String() != "{\"error\":\"internal error\"}\n" ||
			strings.Contains(rec.Body.String(), "secret") {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
	store := &fakeEventAssetReader{err: storage.ErrNotFound}
	rec := do(t, newEventsMux(store), "/api/v1/events/42/fim?at=2026-08-22T09:00:00Z")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestHoneypotEventEvidenceStrictUnionFullIdentityAndNoRawProjection(t *testing.T) {
	created := time.Date(2026, 8, 23, 9, 0, 0, 0, time.UTC)
	count := 0
	store := &fakeEventAssetReader{honeypotItem: storage.HoneypotEventEvidence{
		EventID: "42", CreatedAt: created, Kind: storage.HoneypotEventKindBaseline, DecoyCount: &count,
	}}
	rec := do(t, newEventsMux(store), "/api/v1/events/42/honeypot?at=2026-08-23T09:00:00Z")
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" ||
		store.orgID != storage.DefaultOrgID || store.id != "42" || !store.at.Equal(created) {
		t.Fatalf("status=%d headers=%v store=%+v body=%s", rec.Code, rec.Header(), store, rec.Body.String())
	}
	body := rec.Body.String()
	for _, marker := range []string{"message", "entities", "detail", "trace_key", "agent_seq", "dirs", "evidence", "content"} {
		if strings.Contains(body, marker) {
			t.Fatalf("unsafe marker %q in body=%s", marker, body)
		}
	}
	if !strings.Contains(body, `"decoy_count":0`) {
		t.Fatalf("baseline zero count missing from body=%s", body)
	}
}

func TestHoneypotEventEvidenceRejectsInputDependencyAndBadSuccessValue(t *testing.T) {
	for _, url := range []string{
		"/api/v1/events/01/honeypot?at=2026-08-23T09:00:00Z",
		"/api/v1/events/42/honeypot",
		"/api/v1/events/42/honeypot?at=bad",
	} {
		store := &fakeEventAssetReader{}
		rec := do(t, newEventsMux(store), url)
		if rec.Code != http.StatusBadRequest || store.calls != 0 {
			t.Fatalf("url=%s status=%d calls=%d", url, rec.Code, store.calls)
		}
	}
	created := time.Date(2026, 8, 23, 9, 0, 0, 0, time.UTC)
	for _, store := range []*fakeEventAssetReader{
		{honeypotItem: storage.HoneypotEventEvidence{EventID: "42", CreatedAt: created, Kind: "raw-content"}},
		{panicWith: "decoy-body-secret"},
		{err: errors.New("postgres://honeypot-secret")},
	} {
		rec := do(t, newEventsMux(store), "/api/v1/events/42/honeypot?at=2026-08-23T09:00:00Z")
		if rec.Code != http.StatusInternalServerError || rec.Body.String() != "{\"error\":\"internal error\"}\n" ||
			strings.Contains(rec.Body.String(), "secret") {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
	store := &fakeEventAssetReader{err: storage.ErrNotFound}
	rec := do(t, newEventsMux(store), "/api/v1/events/42/honeypot?at=2026-08-23T09:00:00Z")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestWebShellEventEvidenceStrictUnionFullIdentityAndNoRawProjection(t *testing.T) {
	created := time.Date(2026, 8, 23, 15, 0, 0, 0, time.UTC)
	store := &fakeEventAssetReader{webshellItem: storage.WebShellEventEvidence{
		EventID: "42", CreatedAt: created, Kind: storage.WebShellEventKindSignature,
		AttackType: "php_webshell", FilePath: "/var/www/html/shell.php",
		RuleIDs: []string{"eval_user_input", "eval_call"}, Obfuscated: true,
		DecodedLayers: 1, ScannedBytes: 2048, MatchCount: 2,
	}}
	rec := do(t, newEventsMux(store), "/api/v1/events/42/webshell?at=2026-08-23T15:00:00Z")
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" ||
		rec.Header().Get("X-Content-Type-Options") != "nosniff" ||
		store.orgID != storage.DefaultOrgID || store.id != "42" || !store.at.Equal(created) {
		t.Fatalf("status=%d headers=%v store=%+v body=%s", rec.Code, rec.Header(), store, rec.Body.String())
	}
	body := rec.Body.String()
	for _, marker := range []string{"message", "entities", "detail", "trace_key", "agent_seq", "evidence", "php_source", "payload"} {
		if strings.Contains(body, marker) {
			t.Fatalf("unsafe marker %q in body=%s", marker, body)
		}
	}
	if !strings.Contains(body, `"rule_ids":["eval_user_input","eval_call"]`) ||
		!strings.Contains(body, `"file_path":"/var/www/html/shell.php"`) {
		t.Fatalf("typed webshell fields missing from body=%s", body)
	}

	store.webshellItem = storage.WebShellEventEvidence{
		EventID: "42", CreatedAt: created, Kind: storage.WebShellEventKindObfuscationOnly,
		AttackType: "php_webshell", FilePath: "/var/www/html/packed.php", RuleIDs: []string{},
		Obfuscated: true, DecodedLayers: 2, ScannedBytes: 4096, MatchCount: 0,
	}
	rec = do(t, newEventsMux(store), "/api/v1/events/42/webshell?at=2026-08-23T15:00:00Z")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"kind":"obfuscation_only"`) ||
		!strings.Contains(rec.Body.String(), `"rule_ids":[]`) {
		t.Fatalf("obfuscation-only response invalid: status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestWebShellEventEvidenceRejectsInputDependencyAndBadSuccessValue(t *testing.T) {
	for _, url := range []string{
		"/api/v1/events/01/webshell?at=2026-08-23T15:00:00Z",
		"/api/v1/events/42/webshell",
		"/api/v1/events/42/webshell?at=bad",
		"/api/v1/events/42/webshell?at=2026-08-23T15:00:00Z&at=2026-08-23T15:00:00Z",
	} {
		store := &fakeEventAssetReader{}
		rec := do(t, newEventsMux(store), url)
		if rec.Code != http.StatusBadRequest || store.calls != 0 {
			t.Fatalf("url=%s status=%d calls=%d", url, rec.Code, store.calls)
		}
	}
	created := time.Date(2026, 8, 23, 15, 0, 0, 0, time.UTC)
	for _, store := range []*fakeEventAssetReader{
		{webshellItem: storage.WebShellEventEvidence{EventID: "42", CreatedAt: created,
			Kind: storage.WebShellEventKindSignature, AttackType: "php_webshell",
			FilePath: "/var/www/html/shell.php", RuleIDs: []string{"future_rule"},
			ScannedBytes: 2048, MatchCount: 1}},
		{panicWith: "php-source-secret"},
		{err: errors.New("postgres://webshell-secret")},
	} {
		rec := do(t, newEventsMux(store), "/api/v1/events/42/webshell?at=2026-08-23T15:00:00Z")
		if rec.Code != http.StatusInternalServerError || rec.Body.String() != "{\"error\":\"internal error\"}\n" ||
			strings.Contains(rec.Body.String(), "secret") {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
	store := &fakeEventAssetReader{err: storage.ErrNotFound}
	rec := do(t, newEventsMux(store), "/api/v1/events/42/webshell?at=2026-08-23T15:00:00Z")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestWebLogEventEvidenceFullIdentityAndNoRequestProjection(t *testing.T) {
	created := time.Date(2026, 8, 23, 16, 0, 0, 0, time.UTC)
	logTime := created.Add(-time.Second)
	store := &fakeEventAssetReader{weblogItem: storage.WebLogEventEvidence{EventID: "42", CreatedAt: created,
		AttackType: "rce", Matched: []string{"rce", "lfi"}, SourceIP: "45.9.148.99",
		Method: "GET", Status: 200, ResponseBytes: 512, LogTime: &logTime}}
	rec := do(t, newEventsMux(store), "/api/v1/events/42/weblog?at=2026-08-23T16:00:00Z")
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" ||
		store.orgID != storage.DefaultOrgID || !store.at.Equal(created) {
		t.Fatalf("status=%d store=%+v body=%s", rec.Code, store, rec.Body.String())
	}
	body := rec.Body.String()
	for _, marker := range []string{"query", "referer", "user_agent", "url", "message", "detail", "trace_key", "agent_seq", "RAW_SECRET"} {
		if strings.Contains(body, marker) {
			t.Fatalf("exposed %q: %s", marker, body)
		}
	}
	if !strings.Contains(body, `"matched":["rce","lfi"]`) || !strings.Contains(body, `"source_ip":"45.9.148.99"`) {
		t.Fatalf("typed fields missing: %s", body)
	}
}

func TestWebLogEventEvidenceRejectsInputDependencyAndBadSuccessValue(t *testing.T) {
	for _, url := range []string{"/api/v1/events/01/weblog?at=2026-08-23T16:00:00Z", "/api/v1/events/42/weblog", "/api/v1/events/42/weblog?at=bad"} {
		store := &fakeEventAssetReader{}
		rec := do(t, newEventsMux(store), url)
		if rec.Code != http.StatusBadRequest || store.calls != 0 {
			t.Fatalf("url=%s status=%d calls=%d", url, rec.Code, store.calls)
		}
	}
	created := time.Date(2026, 8, 23, 16, 0, 0, 0, time.UTC)
	for _, store := range []*fakeEventAssetReader{
		{weblogItem: storage.WebLogEventEvidence{EventID: "42", CreatedAt: created, AttackType: "rce", Matched: []string{"lfi", "rce"}, SourceIP: "45.9.148.99", Method: "GET", Status: 200}},
		{panicWith: "raw-query-secret"}, {err: errors.New("postgres://weblog-secret")},
	} {
		rec := do(t, newEventsMux(store), "/api/v1/events/42/weblog?at=2026-08-23T16:00:00Z")
		if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "secret") {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
	store := &fakeEventAssetReader{err: storage.ErrNotFound}
	if rec := do(t, newEventsMux(store), "/api/v1/events/42/weblog?at=2026-08-23T16:00:00Z"); rec.Code != http.StatusNotFound {
		t.Fatalf("status=%d", rec.Code)
	}
}

func TestPersistenceEventEvidenceFullIdentityAndNoCommandProjection(t *testing.T) {
	created := time.Date(2026, 8, 23, 17, 0, 0, 0, time.UTC)
	line := 9
	store := &fakeEventAssetReader{persistItem: storage.PersistenceEventEvidence{
		EventID: "42", CreatedAt: created, Category: "schedule", Rule: "cron_command",
		AttackType: "cron_persistence", FilePath: "/etc/cron.d/update", LineNumber: &line,
		Signal: "download piped into a shell"}}
	rec := do(t, newEventsMux(store), "/api/v1/events/42/persistence?at=2026-08-23T17:00:00Z")
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" ||
		store.orgID != storage.DefaultOrgID || !store.at.Equal(created) {
		t.Fatalf("status=%d store=%+v body=%s", rec.Code, store, rec.Body.String())
	}
	body := rec.Body.String()
	for _, marker := range []string{"target", "evidence", "message", "entities", "detail", "trace_key", "agent_seq", "RAW_SECRET", "curl http"} {
		if strings.Contains(body, marker) {
			t.Fatalf("exposed %q: %s", marker, body)
		}
	}
	if !strings.Contains(body, `"rule":"cron_command"`) || !strings.Contains(body, `"line_number":9`) {
		t.Fatalf("typed fields missing: %s", body)
	}
}

func TestPersistenceEventEvidenceRejectsInputDependencyAndBadSuccessValue(t *testing.T) {
	for _, url := range []string{"/api/v1/events/01/persistence?at=2026-08-23T17:00:00Z", "/api/v1/events/42/persistence", "/api/v1/events/42/persistence?at=bad"} {
		store := &fakeEventAssetReader{}
		rec := do(t, newEventsMux(store), url)
		if rec.Code != http.StatusBadRequest || store.calls != 0 {
			t.Fatalf("url=%s status=%d calls=%d", url, rec.Code, store.calls)
		}
	}
	created := time.Date(2026, 8, 23, 17, 0, 0, 0, time.UTC)
	for _, store := range []*fakeEventAssetReader{
		{persistItem: storage.PersistenceEventEvidence{EventID: "42", CreatedAt: created,
			Category: "schedule", Rule: "cron_command", AttackType: "cron_persistence",
			FilePath: "/tmp/secret", Signal: "curl RAW_SECRET"}},
		{panicWith: "raw-command-secret"}, {err: errors.New("postgres://persistence-secret")},
	} {
		rec := do(t, newEventsMux(store), "/api/v1/events/42/persistence?at=2026-08-23T17:00:00Z")
		if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "secret") {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
	store := &fakeEventAssetReader{err: storage.ErrNotFound}
	if rec := do(t, newEventsMux(store), "/api/v1/events/42/persistence?at=2026-08-23T17:00:00Z"); rec.Code != http.StatusNotFound {
		t.Fatalf("status=%d", rec.Code)
	}
}

func TestSSHResidencyEventEvidenceFullIdentityAndNoKeyBodyProjection(t *testing.T) {
	created := time.Date(2026, 8, 24, 1, 0, 0, 0, time.UTC)
	store := &fakeEventAssetReader{sshResidencyItem: storage.SSHResidencyEventEvidence{
		EventID: "42", CreatedAt: created, Category: "sshkey", Rule: "ssh_forced_command_shell",
		AttackType: "ssh_forced_command", Technique: "T1098.004", FilePath: "/root/.ssh/authorized_keys",
		Account: "root", KeyType: "ssh-ed25519", Fingerprint: "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGH123456789"}}
	rec := do(t, newEventsMux(store), "/api/v1/events/42/ssh-residency?at=2026-08-24T01:00:00Z")
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" ||
		store.orgID != storage.DefaultOrgID || !store.at.Equal(created) {
		t.Fatalf("status=%d store=%+v body=%s", rec.Code, store, rec.Body.String())
	}
	body := rec.Body.String()
	for _, marker := range []string{"target", "evidence", "message", "entities", "detail", "trace_key", "agent_seq", "RAW_KEY", "command="} {
		if strings.Contains(body, marker) {
			t.Fatalf("exposed %q: %s", marker, body)
		}
	}
	if !strings.Contains(body, `"rule":"ssh_forced_command_shell"`) || !strings.Contains(body, `"key_type":"ssh-ed25519"`) {
		t.Fatalf("typed fields missing: %s", body)
	}
}

func TestSSHResidencyEventEvidenceRejectsInputDependencyAndBadSuccessValue(t *testing.T) {
	for _, url := range []string{"/api/v1/events/01/ssh-residency?at=2026-08-24T01:00:00Z", "/api/v1/events/42/ssh-residency", "/api/v1/events/42/ssh-residency?at=bad"} {
		store := &fakeEventAssetReader{}
		rec := do(t, newEventsMux(store), url)
		if rec.Code != http.StatusBadRequest || store.calls != 0 {
			t.Fatalf("url=%s status=%d calls=%d", url, rec.Code, store.calls)
		}
	}
	created := time.Date(2026, 8, 24, 1, 0, 0, 0, time.UTC)
	for _, store := range []*fakeEventAssetReader{
		{sshResidencyItem: storage.SSHResidencyEventEvidence{EventID: "42", CreatedAt: created,
			Category: "sshkey", Rule: "ssh_forced_command_shell", AttackType: "ssh_forced_command", Technique: "T1098.004",
			FilePath: "/root/.ssh/authorized_keys", Account: "root", KeyType: "ssh-ed25519", Fingerprint: "RAW_KEY_BLOB"}},
		{panicWith: "raw-key-secret"}, {err: errors.New("postgres://ssh-residency-secret")},
	} {
		rec := do(t, newEventsMux(store), "/api/v1/events/42/ssh-residency?at=2026-08-24T01:00:00Z")
		if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "secret") {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
	store := &fakeEventAssetReader{err: storage.ErrNotFound}
	if rec := do(t, newEventsMux(store), "/api/v1/events/42/ssh-residency?at=2026-08-24T01:00:00Z"); rec.Code != http.StatusNotFound {
		t.Fatalf("status=%d", rec.Code)
	}
}

func TestCMSCoreIntegrityEventEvidenceFullIdentityAndNoDigestProjection(t *testing.T) {
	created := time.Date(2026, 8, 24, 2, 0, 0, 0, time.UTC)
	store := &fakeEventAssetReader{cmsCoreItem: storage.CMSCoreIntegrityEventEvidence{
		EventID: "42", CreatedAt: created, Product: "wordpress", Version: "6.8.1", Issue: "modified",
		Rule: "core_checksum_modified", Category: "core", AttackType: "core_integrity",
		ChecksumSchema: "sentineledr-core-checksum-v1", FilePath: "/srv/site/wp-includes/version.php", Truncated: true,
	}}
	rec := do(t, newEventsMux(store), "/api/v1/events/42/cms-core?at=2026-08-24T02:00:00Z")
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" ||
		store.orgID != storage.DefaultOrgID || !store.at.Equal(created) {
		t.Fatalf("status=%d store=%+v body=%s", rec.Code, store, rec.Body.String())
	}
	body := rec.Body.String()
	for _, marker := range []string{"message", "detail", "evidence", "entities", "trace_key", "agent_seq", "expected_sha256", "actual_sha256", "RAW_MANIFEST"} {
		if strings.Contains(body, marker) {
			t.Fatalf("exposed %q: %s", marker, body)
		}
	}
	if !strings.Contains(body, `"issue":"modified"`) || !strings.Contains(body, `"truncated":true`) {
		t.Fatalf("typed fields missing: %s", body)
	}
}

func TestCMSCoreIntegrityEventEvidenceRejectsInputDependencyAndBadSuccessValue(t *testing.T) {
	for _, url := range []string{"/api/v1/events/01/cms-core?at=2026-08-24T02:00:00Z", "/api/v1/events/42/cms-core", "/api/v1/events/42/cms-core?at=bad"} {
		store := &fakeEventAssetReader{}
		rec := do(t, newEventsMux(store), url)
		if rec.Code != http.StatusBadRequest || store.calls != 0 {
			t.Fatalf("url=%s status=%d calls=%d", url, rec.Code, store.calls)
		}
	}
	created := time.Date(2026, 8, 24, 2, 0, 0, 0, time.UTC)
	for _, store := range []*fakeEventAssetReader{
		{cmsCoreItem: storage.CMSCoreIntegrityEventEvidence{EventID: "42", CreatedAt: created,
			Product: "wordpress", Version: "../../RAW_MANIFEST", Issue: "modified", Rule: "core_checksum_modified",
			Category: "core", AttackType: "core_integrity", ChecksumSchema: "sentineledr-core-checksum-v1", FilePath: "/srv/site/wp-includes/version.php"}},
		{panicWith: "manifest-secret"}, {err: errors.New("postgres://cms-core-secret")},
	} {
		rec := do(t, newEventsMux(store), "/api/v1/events/42/cms-core?at=2026-08-24T02:00:00Z")
		if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "secret") {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
	store := &fakeEventAssetReader{err: storage.ErrNotFound}
	if rec := do(t, newEventsMux(store), "/api/v1/events/42/cms-core?at=2026-08-24T02:00:00Z"); rec.Code != http.StatusNotFound {
		t.Fatalf("status=%d", rec.Code)
	}
}

func TestCMSDBAuditEventEvidenceFullIdentityAndNoCredentialProjection(t *testing.T) {
	created := time.Date(2026, 8, 24, 3, 0, 0, 0, time.UTC)
	enabled := true
	store := &fakeEventAssetReader{cmsDBAuditItem: storage.CMSDBAuditEventEvidence{
		EventID: "42", CreatedAt: created, Kind: "account", CMS: "wordpress", Classification: "observed",
		AttackType: "cms_db_account_inventory", SiteRoot: "/srv/site", MatchesExpectedSet: false,
		Account: "owner", Role: "administrator", Enabled: &enabled,
	}}
	rec := do(t, newEventsMux(store), "/api/v1/events/42/cms-db-audit?at=2026-08-24T03:00:00Z")
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" ||
		store.orgID != storage.DefaultOrgID || !store.at.Equal(created) {
		t.Fatalf("status=%d store=%+v body=%s", rec.Code, store, rec.Body.String())
	}
	body := rec.Body.String()
	for _, marker := range []string{"message", "detail", "entities", "trace_key", "agent_seq", "account_id",
		"password", "user_pass", "database", "socket", "option_value", "meta_value", "RAW_EXPECTED_SET"} {
		if strings.Contains(body, marker) {
			t.Fatalf("exposed %q: %s", marker, body)
		}
	}
	if !strings.Contains(body, `"classification":"observed"`) || !strings.Contains(body, `"matches_expected_set":false`) {
		t.Fatalf("typed fields missing: %s", body)
	}
}

func TestCMSDBAuditEventEvidenceRejectsInputDependencyAndBadSuccessValue(t *testing.T) {
	for _, url := range []string{"/api/v1/events/01/cms-db-audit?at=2026-08-24T03:00:00Z", "/api/v1/events/42/cms-db-audit", "/api/v1/events/42/cms-db-audit?at=bad"} {
		store := &fakeEventAssetReader{}
		rec := do(t, newEventsMux(store), url)
		if rec.Code != http.StatusBadRequest || store.calls != 0 {
			t.Fatalf("url=%s status=%d calls=%d", url, rec.Code, store.calls)
		}
	}
	created := time.Date(2026, 8, 24, 3, 0, 0, 0, time.UTC)
	for _, store := range []*fakeEventAssetReader{
		{cmsDBAuditItem: storage.CMSDBAuditEventEvidence{EventID: "42", CreatedAt: created,
			Kind: "active_plugin", CMS: "wordpress", Classification: "observed", AttackType: "cms_active_plugin_inventory",
			SiteRoot: "/srv/site", Plugin: "../RAW_OPTION_VALUE"}},
		{panicWith: "database-password-secret"}, {err: errors.New("mysql://cms-db-secret")},
	} {
		rec := do(t, newEventsMux(store), "/api/v1/events/42/cms-db-audit?at=2026-08-24T03:00:00Z")
		if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "secret") {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
	store := &fakeEventAssetReader{err: storage.ErrNotFound}
	if rec := do(t, newEventsMux(store), "/api/v1/events/42/cms-db-audit?at=2026-08-24T03:00:00Z"); rec.Code != http.StatusNotFound {
		t.Fatalf("status=%d", rec.Code)
	}
}

func TestWordPressIntegrityEventEvidenceFullIdentityAndNoContentProjection(t *testing.T) {
	created := time.Date(2026, 8, 24, 4, 0, 0, 0, time.UTC)
	store := &fakeEventAssetReader{wordpressItem: storage.WordPressIntegrityEventEvidence{
		EventID: "42", CreatedAt: created, Category: "content", Rule: "uploads_php", AttackType: "webshell",
		SiteRoot: "/srv/wp", WordPressVersion: "6.8.2", ArtifactPath: "/srv/wp/wp-content/uploads/shell.php",
		Basis: "location",
	}}
	rec := do(t, newEventsMux(store), "/api/v1/events/42/wordpress-integrity?at=2026-08-24T04:00:00Z")
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" ||
		store.orgID != storage.DefaultOrgID || !store.at.Equal(created) {
		t.Fatalf("status=%d store=%+v body=%s", rec.Code, store, rec.Body.String())
	}
	body := rec.Body.String()
	for _, marker := range []string{"message", "detail", "evidence", "entities", "trace_key", "agent_seq",
		"password", "DB_PASSWORD", "AUTH_KEY", "php_source", "RAW_CONFIG"} {
		if strings.Contains(body, marker) {
			t.Fatalf("exposed %q: %s", marker, body)
		}
	}
	if !strings.Contains(body, `"rule":"uploads_php"`) || !strings.Contains(body, `"basis":"location"`) {
		t.Fatalf("typed fields missing: %s", body)
	}
}

func TestWordPressIntegrityEventEvidenceRejectsInputDependencyAndBadSuccessValue(t *testing.T) {
	for _, url := range []string{
		"/api/v1/events/01/wordpress-integrity?at=2026-08-24T04:00:00Z",
		"/api/v1/events/42/wordpress-integrity",
		"/api/v1/events/42/wordpress-integrity?at=bad",
		"/api/v1/events/42/wordpress-integrity?at=2026-08-24T04:00:00Z&at=2026-08-24T04:00:00Z",
	} {
		store := &fakeEventAssetReader{}
		rec := do(t, newEventsMux(store), url)
		if rec.Code != http.StatusBadRequest || store.calls != 0 {
			t.Fatalf("url=%s status=%d calls=%d", url, rec.Code, store.calls)
		}
	}
	created := time.Date(2026, 8, 24, 4, 0, 0, 0, time.UTC)
	for _, store := range []*fakeEventAssetReader{
		{wordpressItem: storage.WordPressIntegrityEventEvidence{EventID: "42", CreatedAt: created,
			Category: "config", Rule: "config_backup_exposed", AttackType: "config_exposure",
			SiteRoot: "/srv/wp", ArtifactPath: "/etc/RAW_PASSWORD"}},
		{panicWith: "wordpress-config-password-secret"}, {err: errors.New("postgres://wordpress-secret")},
	} {
		rec := do(t, newEventsMux(store), "/api/v1/events/42/wordpress-integrity?at=2026-08-24T04:00:00Z")
		if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "secret") {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
	store := &fakeEventAssetReader{err: storage.ErrNotFound}
	if rec := do(t, newEventsMux(store), "/api/v1/events/42/wordpress-integrity?at=2026-08-24T04:00:00Z"); rec.Code != http.StatusNotFound {
		t.Fatalf("status=%d", rec.Code)
	}
}

func TestEyouCMSIntegrityEventEvidenceFullIdentityAndNoSourceProjection(t *testing.T) {
	created := time.Date(2026, 8, 24, 5, 0, 0, 0, time.UTC)
	traceEnabled := false
	store := &fakeEventAssetReader{eyouCMSItem: storage.EyouCMSIntegrityEventEvidence{
		EventID: "42", CreatedAt: created, Category: "config", Rule: "ey_debug_enabled", AttackType: "config_exposure",
		SiteRoot: "/srv/eyou", EyouCMSVersion: "1.6.7", ArtifactPath: "/srv/eyou/application/config.php",
		AppTraceEnabled: &traceEnabled,
	}}
	rec := do(t, newEventsMux(store), "/api/v1/events/42/eyoucms-integrity?at=2026-08-24T05:00:00Z")
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" ||
		store.orgID != storage.DefaultOrgID || !store.at.Equal(created) {
		t.Fatalf("status=%d store=%+v body=%s", rec.Code, store, rec.Body.String())
	}
	body := rec.Body.String()
	for _, marker := range []string{"message", "detail", "evidence", "entities", "trace_key", "agent_seq",
		"password", "hostname", "database", "php_source", "RAW_DUMP"} {
		if strings.Contains(body, marker) {
			t.Fatalf("exposed %q: %s", marker, body)
		}
	}
	if !strings.Contains(body, `"rule":"ey_debug_enabled"`) || !strings.Contains(body, `"app_trace_enabled":false`) {
		t.Fatalf("typed fields missing: %s", body)
	}
}

func TestEyouCMSIntegrityEventEvidenceRejectsInputDependencyAndBadSuccessValue(t *testing.T) {
	for _, url := range []string{
		"/api/v1/events/01/eyoucms-integrity?at=2026-08-24T05:00:00Z",
		"/api/v1/events/42/eyoucms-integrity",
		"/api/v1/events/42/eyoucms-integrity?at=bad",
		"/api/v1/events/42/eyoucms-integrity?at=2026-08-24T05:00:00Z&at=2026-08-24T05:00:00Z",
	} {
		store := &fakeEventAssetReader{}
		rec := do(t, newEventsMux(store), url)
		if rec.Code != http.StatusBadRequest || store.calls != 0 {
			t.Fatalf("url=%s status=%d calls=%d", url, rec.Code, store.calls)
		}
	}
	created := time.Date(2026, 8, 24, 5, 0, 0, 0, time.UTC)
	for _, store := range []*fakeEventAssetReader{
		{eyouCMSItem: storage.EyouCMSIntegrityEventEvidence{EventID: "42", CreatedAt: created,
			Category: "config", Rule: "ey_config_backup_exposed", AttackType: "config_exposure",
			SiteRoot: "/srv/eyou", ArtifactPath: "/etc/RAW_PASSWORD"}},
		{panicWith: "eyoucms-database-password-secret"}, {err: errors.New("postgres://eyoucms-secret")},
	} {
		rec := do(t, newEventsMux(store), "/api/v1/events/42/eyoucms-integrity?at=2026-08-24T05:00:00Z")
		if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "secret") {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
	store := &fakeEventAssetReader{err: storage.ErrNotFound}
	if rec := do(t, newEventsMux(store), "/api/v1/events/42/eyoucms-integrity?at=2026-08-24T05:00:00Z"); rec.Code != http.StatusNotFound {
		t.Fatalf("status=%d", rec.Code)
	}
}

func TestSecurityBaselineEventEvidenceFullIdentityAndNoSourceProjection(t *testing.T) {
	created := time.Date(2026, 8, 24, 6, 0, 0, 0, time.UTC)
	store := &fakeEventAssetReader{securityBaselineItem: storage.SecurityBaselineEventEvidence{
		EventID: "42", CreatedAt: created, Category: "perms", Rule: "shadow_world_accessible",
		AttackType: "misconfig", Service: "filesystem", TargetPath: "/etc/shadow", Mode: "0644",
	}}
	rec := do(t, newEventsMux(store), "/api/v1/events/42/security-baseline?at=2026-08-24T06:00:00Z")
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" ||
		store.orgID != storage.DefaultOrgID || !store.at.Equal(created) {
		t.Fatalf("status=%d store=%+v body=%s", rec.Code, store, rec.Body.String())
	}
	body := rec.Body.String()
	for _, marker := range []string{"message", "detail", "evidence", "entities", "trace_key", "agent_seq",
		"password", "requirepass", "credential", "hash", "directive", "RAW_SECRET"} {
		if strings.Contains(body, marker) {
			t.Fatalf("exposed %q: %s", marker, body)
		}
	}
	for _, marker := range []string{`"rule":"shadow_world_accessible"`, `"target_path":"/etc/shadow"`, `"mode":"0644"`} {
		if !strings.Contains(body, marker) {
			t.Fatalf("typed field %s missing: %s", marker, body)
		}
	}
}

func TestSecurityBaselineEventEvidenceRejectsInputDependencyAndBadSuccessValue(t *testing.T) {
	for _, url := range []string{
		"/api/v1/events/01/security-baseline?at=2026-08-24T06:00:00Z",
		"/api/v1/events/42/security-baseline",
		"/api/v1/events/42/security-baseline?at=bad",
		"/api/v1/events/42/security-baseline?at=2026-08-24T06:00:00Z&at=2026-08-24T06:00:00Z",
	} {
		store := &fakeEventAssetReader{}
		rec := do(t, newEventsMux(store), url)
		if rec.Code != http.StatusBadRequest || store.calls != 0 {
			t.Fatalf("url=%s status=%d calls=%d", url, rec.Code, store.calls)
		}
	}
	created := time.Date(2026, 8, 24, 6, 0, 0, 0, time.UTC)
	for _, store := range []*fakeEventAssetReader{
		{securityBaselineItem: storage.SecurityBaselineEventEvidence{EventID: "42", CreatedAt: created,
			Category: "datastore", Rule: "redis_weak_password", AttackType: "misconfig",
			Service: "redis", TargetPath: "/etc/RAW_SECRET", Mode: "0644"}},
		{panicWith: "redis-requirepass-secret"}, {err: errors.New("postgres://baseline-secret")},
	} {
		rec := do(t, newEventsMux(store), "/api/v1/events/42/security-baseline?at=2026-08-24T06:00:00Z")
		if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "secret") {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
	store := &fakeEventAssetReader{err: storage.ErrNotFound}
	if rec := do(t, newEventsMux(store), "/api/v1/events/42/security-baseline?at=2026-08-24T06:00:00Z"); rec.Code != http.StatusNotFound {
		t.Fatalf("status=%d", rec.Code)
	}
}

func TestSiteIsolationEventEvidenceFullIdentityAndNoSourceProjection(t *testing.T) {
	created := time.Date(2026, 8, 24, 7, 0, 0, 0, time.UTC)
	store := &fakeEventAssetReader{siteIsolationItem: storage.SiteIsolationEventEvidence{
		EventID: "42", CreatedAt: created, Category: "isolation", Rule: "cross_site_symlink",
		AttackType: "cross_site_symlink", TargetPath: "/srv/www/a/link", SiteDomain: "a.example.com", PeerSite: "b.example.com",
	}}
	rec := do(t, newEventsMux(store), "/api/v1/events/42/site-isolation?at=2026-08-24T07:00:00Z")
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" ||
		store.orgID != storage.DefaultOrgID || !store.at.Equal(created) {
		t.Fatalf("status=%d store=%+v body=%s", rec.Code, store, rec.Body.String())
	}
	body := rec.Body.String()
	for _, marker := range []string{"message", "detail", "evidence", "entities", "trace_key", "agent_seq",
		"site_records", "resolved", "vhost", "RAW_SECRET"} {
		if strings.Contains(body, marker) {
			t.Fatalf("exposed %q: %s", marker, body)
		}
	}
	for _, marker := range []string{`"rule":"cross_site_symlink"`, `"target_path":"/srv/www/a/link"`, `"peer_site":"b.example.com"`} {
		if !strings.Contains(body, marker) {
			t.Fatalf("typed field %s missing: %s", marker, body)
		}
	}
}

func TestSiteIsolationEventEvidenceRejectsInputDependencyAndBadSuccessValue(t *testing.T) {
	for _, url := range []string{
		"/api/v1/events/01/site-isolation?at=2026-08-24T07:00:00Z",
		"/api/v1/events/42/site-isolation",
		"/api/v1/events/42/site-isolation?at=bad",
		"/api/v1/events/42/site-isolation?at=2026-08-24T07:00:00Z&at=2026-08-24T07:00:00Z",
	} {
		store := &fakeEventAssetReader{}
		rec := do(t, newEventsMux(store), url)
		if rec.Code != http.StatusBadRequest || store.calls != 0 {
			t.Fatalf("url=%s status=%d calls=%d", url, rec.Code, store.calls)
		}
	}
	created := time.Date(2026, 8, 24, 7, 0, 0, 0, time.UTC)
	for _, store := range []*fakeEventAssetReader{
		{siteIsolationItem: storage.SiteIsolationEventEvidence{EventID: "42", CreatedAt: created,
			Category: "isolation", Rule: "site_inventory", AttackType: "inventory", TargetPath: "/etc/RAW_SECRET"}},
		{panicWith: "vhost-secret"}, {err: errors.New("postgres://site-secret")},
	} {
		rec := do(t, newEventsMux(store), "/api/v1/events/42/site-isolation?at=2026-08-24T07:00:00Z")
		if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "secret") {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
	store := &fakeEventAssetReader{err: storage.ErrNotFound}
	if rec := do(t, newEventsMux(store), "/api/v1/events/42/site-isolation?at=2026-08-24T07:00:00Z"); rec.Code != http.StatusNotFound {
		t.Fatalf("status=%d", rec.Code)
	}
}

func TestPrivilegeSurfaceEventEvidenceFullIdentityAndNoPolicyProjection(t *testing.T) {
	created := time.Date(2026, 8, 24, 8, 0, 0, 0, time.UTC)
	store := &fakeEventAssetReader{privilegeSurfaceItem: storage.PrivilegeSurfaceEventEvidence{
		EventID: "42", CreatedAt: created, Category: "sudo", Rule: "sudo_nopasswd_primitive",
		AttackType: "sudo_privilege_escalation", TargetPath: "/etc/sudoers.d/ops",
		SubjectClass: "group", CommandClass: "interpreter", SourceLine: 17,
	}}
	rec := do(t, newEventsMux(store), "/api/v1/events/42/privilege-surface?at=2026-08-24T08:00:00Z")
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" ||
		store.orgID != storage.DefaultOrgID || !store.at.Equal(created) {
		t.Fatalf("status=%d store=%+v body=%s", rec.Code, store, rec.Body.String())
	}
	body := rec.Body.String()
	for _, secret := range []string{"alice", "NOPASSWD", "/usr/bin/python", "RAW_POLICY", "trace_key", "agent_seq", "evidence", "message", "entities", "detail"} {
		if strings.Contains(body, secret) {
			t.Fatalf("source field %q leaked: %s", secret, body)
		}
	}
	for _, marker := range []string{`"rule":"sudo_nopasswd_primitive"`, `"subject_class":"group"`, `"command_class":"interpreter"`, `"source_line":17`} {
		if !strings.Contains(body, marker) {
			t.Fatalf("typed field %s missing: %s", marker, body)
		}
	}
}

func TestPrivilegeSurfaceEventEvidenceRejectsInputDependencyAndBadSuccessValue(t *testing.T) {
	for _, url := range []string{
		"/api/v1/events/01/privilege-surface?at=2026-08-24T08:00:00Z",
		"/api/v1/events/42/privilege-surface",
		"/api/v1/events/42/privilege-surface?at=bad",
		"/api/v1/events/42/privilege-surface?at=2026-08-24T08:00:00Z&at=2026-08-24T08:00:00Z",
	} {
		store := &fakeEventAssetReader{}
		rec := do(t, newEventsMux(store), url)
		if rec.Code != http.StatusBadRequest || store.calls != 0 {
			t.Fatalf("url=%s status=%d calls=%d", url, rec.Code, store.calls)
		}
	}
	created := time.Date(2026, 8, 24, 8, 0, 0, 0, time.UTC)
	for _, store := range []*fakeEventAssetReader{
		{privilegeSurfaceItem: storage.PrivilegeSurfaceEventEvidence{EventID: "42", CreatedAt: created,
			Category: "sudo", Rule: "sudo_raw_policy", AttackType: "sudo_privilege_escalation", TargetPath: "/etc/RAW_SECRET"}},
		{panicWith: "sudoers-secret"}, {err: errors.New("postgres://privilege-secret")},
	} {
		rec := do(t, newEventsMux(store), "/api/v1/events/42/privilege-surface?at=2026-08-24T08:00:00Z")
		if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "secret") {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
	store := &fakeEventAssetReader{err: storage.ErrNotFound}
	if rec := do(t, newEventsMux(store), "/api/v1/events/42/privilege-surface?at=2026-08-24T08:00:00Z"); rec.Code != http.StatusNotFound {
		t.Fatalf("status=%d", rec.Code)
	}
}

func TestInventorySnapshotEventEvidenceFullIdentityAndPayloadSealing(t *testing.T) {
	created := time.Date(2026, 8, 24, 9, 0, 0, 0, time.UTC)
	store := &fakeEventAssetReader{inventorySnapshotItem: storage.InventorySnapshotEventEvidence{
		EventID: "42", CreatedAt: created, Kind: "cms",
		Ecosystem: "SentinelEDR CMS:wordpress-plugin", ItemCount: 18, Complete: false,
	}}
	rec := do(t, newEventsMux(store), "/api/v1/events/42/inventory-snapshot?at=2026-08-24T09:00:00Z")
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" ||
		store.orgID != storage.DefaultOrgID || !store.at.Equal(created) {
		t.Fatalf("status=%d store=%+v body=%s", rec.Code, store, rec.Body.String())
	}
	body := rec.Body.String()
	for _, secret := range []string{"packages", "components", "openssl", "akismet", "version", "site_root", "instance_key", "os_id", "os_version", "digest", "trace_key", "agent_seq", "message", "entities", "detail"} {
		if strings.Contains(body, secret) {
			t.Fatalf("payload field %q leaked: %s", secret, body)
		}
	}
	for _, marker := range []string{`"kind":"cms"`, `"ecosystem":"SentinelEDR CMS:wordpress-plugin"`, `"item_count":18`, `"complete":false`} {
		if !strings.Contains(body, marker) {
			t.Fatalf("typed field %s missing: %s", marker, body)
		}
	}
}

func TestInventorySnapshotEventEvidenceRejectsInputDependencyAndBadSuccessValue(t *testing.T) {
	for _, url := range []string{
		"/api/v1/events/01/inventory-snapshot?at=2026-08-24T09:00:00Z",
		"/api/v1/events/42/inventory-snapshot",
		"/api/v1/events/42/inventory-snapshot?at=bad",
		"/api/v1/events/42/inventory-snapshot?at=2026-08-24T09:00:00Z&at=2026-08-24T09:00:00Z",
	} {
		store := &fakeEventAssetReader{}
		rec := do(t, newEventsMux(store), url)
		if rec.Code != http.StatusBadRequest || store.calls != 0 {
			t.Fatalf("url=%s status=%d calls=%d", url, rec.Code, store.calls)
		}
	}
	created := time.Date(2026, 8, 24, 9, 0, 0, 0, time.UTC)
	for _, store := range []*fakeEventAssetReader{
		{inventorySnapshotItem: storage.InventorySnapshotEventEvidence{EventID: "42", CreatedAt: created,
			Kind: "cms", Ecosystem: "RAW_SECRET", ItemCount: 1, Complete: true}},
		{panicWith: "inventory-secret"}, {err: errors.New("postgres://inventory-secret")},
	} {
		rec := do(t, newEventsMux(store), "/api/v1/events/42/inventory-snapshot?at=2026-08-24T09:00:00Z")
		if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "secret") {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
	store := &fakeEventAssetReader{err: storage.ErrNotFound}
	if rec := do(t, newEventsMux(store), "/api/v1/events/42/inventory-snapshot?at=2026-08-24T09:00:00Z"); rec.Code != http.StatusNotFound {
		t.Fatalf("status=%d", rec.Code)
	}
}

var _ storage.EventAssetReader = (*fakeEventAssetReader)(nil)
var _ storage.SSHEventEvidenceReader = (*fakeEventAssetReader)(nil)
var _ storage.ProcessEventEvidenceReader = (*fakeEventAssetReader)(nil)
var _ storage.NetworkEventEvidenceReader = (*fakeEventAssetReader)(nil)
var _ storage.FIMEventEvidenceReader = (*fakeEventAssetReader)(nil)
var _ storage.HoneypotEventEvidenceReader = (*fakeEventAssetReader)(nil)
var _ storage.WebShellEventEvidenceReader = (*fakeEventAssetReader)(nil)
var _ storage.WebLogEventEvidenceReader = (*fakeEventAssetReader)(nil)
var _ storage.PersistenceEventEvidenceReader = (*fakeEventAssetReader)(nil)
var _ storage.SSHResidencyEventEvidenceReader = (*fakeEventAssetReader)(nil)
var _ storage.CMSCoreIntegrityEventEvidenceReader = (*fakeEventAssetReader)(nil)
var _ storage.CMSDBAuditEventEvidenceReader = (*fakeEventAssetReader)(nil)
var _ storage.WordPressIntegrityEventEvidenceReader = (*fakeEventAssetReader)(nil)
var _ storage.EyouCMSIntegrityEventEvidenceReader = (*fakeEventAssetReader)(nil)
var _ storage.SecurityBaselineEventEvidenceReader = (*fakeEventAssetReader)(nil)
var _ storage.SiteIsolationEventEvidenceReader = (*fakeEventAssetReader)(nil)
var _ storage.PrivilegeSurfaceEventEvidenceReader = (*fakeEventAssetReader)(nil)
var _ storage.InventorySnapshotEventEvidenceReader = (*fakeEventAssetReader)(nil)
