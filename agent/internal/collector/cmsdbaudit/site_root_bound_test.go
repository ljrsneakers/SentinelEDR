package cmsdbaudit

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/sentineledr/agent/internal/model"
)

// TestSiteRootBoundKeepsTraceKeysIndexable pins the M4.504a bound: the site
// root rides on every audit event in Entities["file"] and the TraceKey, which
// the Center indexes in the B-tree ix_events_trace. An incompressible key of
// about 2.7 KB fails that insert with SQLSTATE 54000 forever, so the configured
// root must stay short and visible.
func TestSiteRootBoundKeepsTraceKeysIndexable(t *testing.T) {
	root := ("/" + strings.Repeat("Qx7fK2pLm9Zr4tV8", maxSiteRootBytes/16))[:maxSiteRootBytes]
	base := target{
		CMS: "wordpress", SiteRoot: root, Socket: "/run/mysqld/mysqld.sock",
		Database: "site_db", Username: "audit", Password: "pw", TablePrefix: "wp_",
	}
	if _, err := validateAndFreezeTarget(base); err != nil {
		t.Fatalf("%d-byte site root rejected: %v", len(root), err)
	}
	for name, bad := range map[string]string{
		"over budget":  root + "b",
		"control rune": "/www/wwwroot/a\x01b",
		"invalid utf8": "/www/wwwroot/a\xffb",
	} {
		value := base
		value.SiteRoot = bad
		if _, err := validateAndFreezeTarget(value); err == nil {
			t.Fatalf("%s site root accepted", name)
		}
	}

	// The longest accepted root plus the longest plugin path stays far below
	// the B-tree tuple limit.
	plugin := strings.Repeat("p", 255) + "/" + strings.Repeat("q", 252) + ".php"
	filename := writeCredential(t, credentialDocument{
		CMS: base.CMS, SiteRoot: root, Socket: base.Socket, Database: base.Database,
		Username: base.Username, Password: base.Password, TablePrefix: base.TablePrefix,
	})
	c := newWithAudit(Config{CredentialFiles: []string{filename}}, slog.New(slog.NewTextHandler(io.Discard, nil)),
		func(context.Context, target) (snapshot, error) {
			return snapshot{
				Accounts:      []account{{ID: 9223372036854775807, Name: "owner", Role: "administrator", Enabled: true}},
				ActivePlugins: []string{plugin},
			}, nil
		})
	events := 0
	c.scan(context.Background(), func(event model.Event) error {
		events++
		if len(event.TraceKey) > 2048 || len(event.Entities["file"]) > maxSiteRootBytes {
			t.Fatalf("trace %d bytes / file %d bytes exceed the evidence budget", len(event.TraceKey), len(event.Entities["file"]))
		}
		return nil
	})
	if events != 2 {
		t.Fatalf("events = %d, want account and plugin", events)
	}
}
