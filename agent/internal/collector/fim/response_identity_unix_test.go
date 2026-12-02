//go:build unix

package fim

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/sentineledr/agent/internal/detect/webshell"
	"github.com/sentineledr/agent/internal/model"
)

func TestAddedEventCarriesResponseIdentity(t *testing.T) {
	rootPath := t.TempDir()
	collector := newTestCollector(t, rootPath, nil)
	recorded := &recorder{}

	if err := collector.scan(context.Background(), recorded.emit, true); err != nil {
		t.Fatalf("cold scan: %v", err)
	}
	recorded.reset()

	filePath := filepath.Join(rootPath, "public", "shell.php")
	if err := os.MkdirAll(filepath.Dir(filePath), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	writeFile(t, filePath, "<?php echo 1;")
	if err := collector.scan(context.Background(), recorded.emit, false); err != nil {
		t.Fatalf("diff scan: %v", err)
	}

	events := recorded.snapshot()
	if len(events) != 1 {
		t.Fatalf("events = %d, want 1", len(events))
	}
	identity, ok := events[0].Data["response_identity_v1"].(map[string]any)
	if !ok {
		t.Fatalf("response identity = %#v", events[0].Data["response_identity_v1"])
	}
	if identity["root_id"] != ResponseRootID(rootPath) || identity["relative_path"] != "public/shell.php" {
		t.Fatalf("identity = %#v", identity)
	}
	hash, hashOK := identity["sha256"].(string)
	if identity["inode"] == "0" || identity["device"] == "0" || identity["nlink"] != "1" ||
		identity["size"] != "13" || !hashOK || len(hash) != 64 {
		t.Fatalf("identity facts = %#v", identity)
	}
	for _, value := range identity {
		if text, ok := value.(string); ok && strings.Contains(text, rootPath) {
			t.Fatalf("identity leaked absolute root: %#v", identity)
		}
	}
}

func TestWebshellEventCarriesSameResponseIdentity(t *testing.T) {
	rootPath := t.TempDir()
	scanner := webshell.New()
	collector := New(Config{
		Paths: []string{rootPath}, Extensions: []string{".php"}, Webshell: scanner,
		WebshellMaxBytes: 64 << 10,
	}, testLogger())
	if err := collector.scan(context.Background(), func(model.Event) error { return nil }, true); err != nil {
		t.Fatalf("cold scan: %v", err)
	}

	filePath := filepath.Join(rootPath, "shell.php")
	content := `<?php @eval($_POST['x']);?>`
	writeFile(t, filePath, content)
	if !scanner.Scan(filePath, []byte(content)).Malicious() {
		t.Skip("webshell rule catalog inactive")
	}

	var events []model.Event
	if err := collector.scan(context.Background(), func(event model.Event) error { events = append(events, event); return nil }, false); err != nil {
		t.Fatalf("diff scan: %v", err)
	}
	var fimIdentity, webshellIdentity map[string]any
	for _, event := range events {
		identity, ok := event.Data["response_identity_v1"].(map[string]any)
		if !ok {
			continue
		}
		switch event.Type {
		case model.EventFIM:
			fimIdentity = identity
		case model.EventWebshell:
			webshellIdentity = identity
		}
	}
	if fimIdentity == nil || webshellIdentity == nil || !reflect.DeepEqual(fimIdentity, webshellIdentity) {
		t.Fatalf("identities differ: fim=%#v webshell=%#v", fimIdentity, webshellIdentity)
	}
}
