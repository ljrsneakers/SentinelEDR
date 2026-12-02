package config

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// TestParseMatchesLoad pins that the byte entry point used by the offline
// config-tool decodes and validates exactly like Load: the same Config on
// success and the same error text on parse and validation failures, so the
// tool's bounded read can never accept a document the Agent itself rejects.
func TestParseMatchesLoad(t *testing.T) {
	shipped, err := os.ReadFile(filepath.Join("..", "..", "..", "configs", "agent.yaml"))
	if err != nil {
		t.Fatalf("read shipped config: %v", err)
	}
	for _, tc := range []struct {
		name    string
		body    []byte
		wantErr bool
	}{
		{name: "shipped", body: shipped},
		{name: "empty uses defaults", body: nil},
		{name: "yaml syntax", body: []byte("agent: [\n"), wantErr: true},
		{name: "validation", body: []byte("collectors:\n  fim:\n    enabled: true\n    paths: []\n"), wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "agent.yaml")
			if err := os.WriteFile(path, tc.body, 0o600); err != nil {
				t.Fatal(err)
			}
			loaded, loadErr := Load(path)
			parsed, parseErr := Parse(tc.body)
			if (loadErr != nil) != tc.wantErr || (parseErr != nil) != tc.wantErr {
				t.Fatalf("Load err=%v Parse err=%v, wantErr=%v", loadErr, parseErr, tc.wantErr)
			}
			if tc.wantErr {
				if loadErr.Error() != parseErr.Error() {
					t.Fatalf("error text diverged: Load %q, Parse %q", loadErr, parseErr)
				}
				if loaded != nil || parsed != nil {
					t.Fatal("failed decode returned a config")
				}
				return
			}
			if !reflect.DeepEqual(loaded, parsed) {
				t.Fatal("Parse produced a different config than Load")
			}
		})
	}
}

// TestLoadReadErrorUnchanged pins Load's own read-error wrapping after the
// parse/validate tail moved into Parse.
func TestLoadReadErrorUnchanged(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "missing.yaml"))
	if err == nil || !strings.HasPrefix(err.Error(), "read config: ") || !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Load missing file err = %v, want wrapped read config ErrNotExist", err)
	}
}
