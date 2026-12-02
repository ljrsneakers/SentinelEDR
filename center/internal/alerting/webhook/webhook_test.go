package webhook

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/alerting/egress"
)

const testSecret = "0123456789abcdef0123456789abcdef"

func TestNewValidatesSecureConfiguration(t *testing.T) {
	tests := []struct {
		name, endpoint, secret string
		allowHTTP              bool
		wantEnabled            bool
		wantErr                bool
	}{
		{name: "disabled", wantEnabled: false},
		{name: "https", endpoint: "https://alerts.example.test/hook", secret: testSecret, wantEnabled: true},
		{name: "explicit internal http", endpoint: "http://127.0.0.1/hook", secret: testSecret, allowHTTP: true, wantEnabled: true},
		{name: "http rejected", endpoint: "http://alerts.example.test/hook", secret: testSecret, wantErr: true},
		{name: "short secret", endpoint: "https://alerts.example.test/hook", secret: "short", wantErr: true},
		{name: "userinfo rejected", endpoint: "https://user:pass@alerts.example.test/hook", secret: testSecret, wantErr: true},
		{name: "fragment rejected", endpoint: "https://alerts.example.test/hook#secret", secret: testSecret, wantErr: true},
		{name: "missing url", secret: testSecret, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, err := New(tt.endpoint, tt.secret, tt.allowHTTP)
			if (err != nil) != tt.wantErr {
				t.Fatalf("New() error = %v, wantErr %v", err, tt.wantErr)
			}
			if err == nil && client.Enabled() != tt.wantEnabled {
				t.Fatalf("Enabled() = %v, want %v", client.Enabled(), tt.wantEnabled)
			}
		})
	}
}

func TestSendSignsExactBodyAndCarriesStableEnvelope(t *testing.T) {
	var gotBody []byte
	var gotHeader http.Header
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Clone()
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	client, err := New(server.URL+"/alert", testSecret, true)
	if err != nil {
		t.Fatal(err)
	}
	client.now = func() time.Time { return time.Date(2026, 8, 12, 6, 7, 8, 123, time.UTC) }
	client.newID = func() (string, error) { return "11111111-2222-4333-8444-555555555555", nil }
	if err := client.Send(context.Background(), "critical alert"); err != nil {
		t.Fatal(err)
	}

	var got payload
	if err := json.Unmarshal(gotBody, &got); err != nil {
		t.Fatal(err)
	}
	if got.Version != 1 || got.Event != "security.alert" || got.Text != "critical alert" || got.DeliveryID == "" {
		t.Fatalf("payload = %+v", got)
	}
	timestamp := gotHeader.Get("X-SentinelEDR-Timestamp")
	mac := hmac.New(sha256.New, []byte(testSecret))
	_, _ = mac.Write([]byte(timestamp + "."))
	_, _ = mac.Write(gotBody)
	wantSignature := "v1=" + hex.EncodeToString(mac.Sum(nil))
	if gotHeader.Get("X-SentinelEDR-Signature") != wantSignature {
		t.Fatalf("signature = %q, want %q", gotHeader.Get("X-SentinelEDR-Signature"), wantSignature)
	}
	if gotHeader.Get("X-SentinelEDR-Delivery") != got.DeliveryID {
		t.Fatal("delivery header must match the signed payload")
	}
}

func TestSendRefusesRedirectAndRedactsProviderResponse(t *testing.T) {
	targetCalls := 0
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { targetCalls++ }))
	defer target.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", target.URL)
		w.WriteHeader(http.StatusTemporaryRedirect)
		_, _ = w.Write([]byte("provider-secret-response"))
	}))
	defer server.Close()

	client, err := New(server.URL, testSecret, true)
	if err != nil {
		t.Fatal(err)
	}
	err = client.Send(context.Background(), "alert")
	if err == nil || strings.Contains(err.Error(), "provider-secret-response") || strings.Contains(err.Error(), testSecret) {
		t.Fatalf("unexpected error = %v", err)
	}
	if targetCalls != 0 {
		t.Fatalf("redirect target received %d signed requests", targetCalls)
	}
}

// TestClientTransportUsesEgressGuard 证明 webhook 客户端的 http.Transport 装配了 egress 出网
// 守卫:直接经其 DialContext 拨向云元数据地址,应在建立连接前以 egress.ErrBlocked 中止。这坐实
// New() 组装的 Transport 复用受守卫拨号器,而非 http 默认直连(否则租户可配 endpoint 能命中 IMDS)。
func TestClientTransportUsesEgressGuard(t *testing.T) {
	client, err := New("https://alerts.example.test/hook", testSecret, false)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	transport, ok := client.http.Transport.(*http.Transport)
	if !ok || transport.DialContext == nil {
		t.Fatalf("webhook client must carry a guarded *http.Transport, got %#v", client.http.Transport)
	}
	_, dialErr := transport.DialContext(context.Background(), "tcp", "169.254.169.254:9")
	if !errors.Is(dialErr, egress.ErrBlocked) {
		t.Fatalf("transport dial to metadata IP = %v, want egress.ErrBlocked", dialErr)
	}
}

func TestDeliveryIDIsUUIDv4(t *testing.T) {
	id, err := deliveryID()
	if err != nil {
		t.Fatal(err)
	}
	if len(id) != 36 || id[14] != '4' || !strings.Contains("89ab", strings.ToLower(id[19:20])) {
		t.Fatalf("deliveryID() = %q", id)
	}
}
