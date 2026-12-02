package cmsdbaudit

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sentineledr/agent/internal/model"
)

func TestCollectorEmitsBoundedAuditWithoutSecrets(t *testing.T) {
	filename := writeCredential(t, credentialDocument{
		CMS: "wordpress", SiteRoot: "/www/wwwroot/example.test", Socket: "/run/mysqld/mysqld.sock",
		Database: "site_db", Username: "audit", Password: "password-secret-sentinel", TablePrefix: "wp_",
		ExpectedAdmins: []string{"owner"}, ExpectedActivePlugins: []string{"known/known.php"},
	})
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	result := snapshot{
		Accounts:      []account{{ID: 1, Name: "owner", Role: "administrator", Enabled: true}, {ID: 2, Name: "backdoor", Role: "administrator", Enabled: true}},
		ActivePlugins: []string{"known/known.php", "rogue/rogue.php"},
	}
	calls := 0
	collector := newWithAudit(Config{CredentialFiles: []string{filename}}, logger, func(_ context.Context, target target) (snapshot, error) {
		calls++
		if target.Password != "password-secret-sentinel" {
			t.Fatal("audit did not receive credential")
		}
		return result, nil
	})
	var events []model.Event
	collector.scan(context.Background(), func(event model.Event) error { events = append(events, event); return nil })
	if calls != 1 || len(events) != 4 {
		t.Fatalf("calls=%d events=%d, want 1/4", calls, len(events))
	}
	var high, medium int
	for _, event := range events {
		if event.Severity == model.SevHigh {
			high++
		}
		if event.Severity == model.SevMedium {
			medium++
		}
		encoded, err := json.Marshal(event)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(encoded, []byte("password-secret-sentinel")) {
			t.Fatal("event leaked database password")
		}
	}
	if high != 1 || medium != 1 {
		t.Fatalf("high=%d medium=%d, want one unexpected account and plugin", high, medium)
	}
	collector.scan(context.Background(), func(event model.Event) error { events = append(events, event); return nil })
	if len(events) != 4 {
		t.Fatalf("unchanged snapshot re-emitted events: %d", len(events))
	}
	if strings.Contains(logs.String(), "password-secret-sentinel") {
		t.Fatal("log leaked database password")
	}
}

func TestCollectorRejectsInvalidOrPanickingDependencies(t *testing.T) {
	filename := writeCredential(t, credentialDocument{
		CMS: "eyoucms", SiteRoot: "/www/wwwroot/example.test", Socket: "/run/mysqld/mysqld.sock",
		Database: "site_db", Username: "audit", Password: "panic-secret-sentinel", TablePrefix: "ey_",
	})
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	tests := []auditFunc{
		func(context.Context, target) (snapshot, error) { panic("panic-secret-sentinel") },
		func(context.Context, target) (snapshot, error) {
			return snapshot{Accounts: []account{{ID: 1, Name: "bad\nname", Role: "super_admin", Enabled: true}}}, nil
		},
		func(context.Context, target) (snapshot, error) { return snapshot{}, errDatabaseAudit },
	}
	for i, audit := range tests {
		collector := newWithAudit(Config{CredentialFiles: []string{filename}}, logger, audit)
		called := false
		collector.scan(context.Background(), func(model.Event) error { called = true; return nil })
		if called {
			t.Fatalf("case %d emitted event for invalid dependency", i)
		}
	}
	if strings.Contains(logs.String(), "panic-secret-sentinel") {
		t.Fatal("log leaked recovered or credential value")
	}
}

func writeCredential(t *testing.T, value credentialDocument) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	filename := filepath.Join(t.TempDir(), "target.json")
	if err := os.WriteFile(filename, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filename, 0o600); err != nil {
		t.Fatal(err)
	}
	return filename
}
