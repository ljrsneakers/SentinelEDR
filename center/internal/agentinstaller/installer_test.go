package agentinstaller

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func validRequest() Request {
	return Request{Hostname: "web-01.example", Architecture: "amd64", Endpoint: "https://edr.example:8443",
		Token: base64.RawURLEncoding.EncodeToString(make([]byte, 32))}
}

func TestValidateRequest(t *testing.T) {
	if err := ValidateRequest(validRequest()); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*Request){
		func(r *Request) { r.Hostname = "WEB-01" }, func(r *Request) { r.Hostname = "bad..host" },
		func(r *Request) { r.Architecture = "386" }, func(r *Request) { r.Endpoint = "http://edr.example" },
		func(r *Request) { r.Endpoint = "https://edr.example/path" }, func(r *Request) { r.Token = "secret" },
		func(r *Request) { r.Endpoint = `https://edr.example"evil` },
	} {
		r := validRequest()
		mutate(&r)
		if ValidateRequest(r) == nil {
			t.Fatalf("invalid request accepted: %+v", r)
		}
	}
}

func TestBuilderProducesBoundPackage(t *testing.T) {
	root := fixtureAssets(t)
	builder, err := NewBuilder(root)
	if err != nil {
		t.Fatal(err)
	}
	result, err := builder.Build(context.Background(), validRequest())
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Package) == 0 || !strings.Contains(string(result.Package[:min(len(result.Package), 1024)]), "__SENTINELEDR_ARCHIVE_BELOW__") {
		t.Fatal("missing launcher marker")
	}
	sum := sha256.Sum256(result.Package)
	if result.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatal("digest mismatch")
	}
}

func TestArchiveMarkerCountsOnlyDedicatedLines(t *testing.T) {
	launcher := []byte("#!/bin/sh\nawk '/^__SENTINELEDR_ARCHIVE_BELOW__$/' \"$0\"\n" + archiveMarker + "\n")
	if got := countArchiveMarkerLines(launcher); got != 1 {
		t.Fatalf("marker count = %d", got)
	}
	launcher = append(launcher, []byte(archiveMarker+"\n")...)
	if got := countArchiveMarkerLines(launcher); got != 2 {
		t.Fatalf("duplicate marker count = %d", got)
	}
}

func TestBuilderWithPackagedRuntimeAssets(t *testing.T) {
	root := os.Getenv("SENTINELEDR_INSTALLER_ASSETS_TEST_ROOT")
	if root == "" {
		t.Skip("packaged runtime assets were not provided")
	}
	builder, err := NewBuilder(root)
	if err != nil {
		t.Fatal(err)
	}
	validatePackagedAssets(t, builder)
	result, err := builder.Build(context.Background(), validRequest())
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Package) == 0 || len(result.Package) > MaxPackageBytes {
		t.Fatal("packaged runtime assets produced an invalid package size")
	}
}

func validatePackagedAssets(t *testing.T, builder *Builder) {
	t.Helper()
	for _, asset := range []struct {
		name string
		max  int64
		mode os.FileMode
	}{
		{name: "launcher.sh", max: 64 << 10, mode: 0o111},
		{name: "install.sh", max: 256 << 10},
		{name: "agent.yaml", max: 1 << 20},
		{name: "amd64/security-agent", max: 48 << 20, mode: 0o111},
		{name: "amd64/security-agent-updater", max: 16 << 20, mode: 0o111},
		{name: "amd64/security-agent-retentionctl", max: 16 << 20, mode: 0o111},
		{name: "amd64/security-agent-quarantinekeyctl", max: 16 << 20, mode: 0o111},
		{name: "arm64/security-agent", max: 48 << 20, mode: 0o111},
		{name: "arm64/security-agent-updater", max: 16 << 20, mode: 0o111},
		{name: "arm64/security-agent-retentionctl", max: 16 << 20, mode: 0o111},
		{name: "arm64/security-agent-quarantinekeyctl", max: 16 << 20, mode: 0o111},
		{name: "ca.crt", max: 1 << 20},
		{name: "release-signing.pub", max: 4096},
		{name: "config-signing.pub", max: 4096},
		{name: "security-agent.service", max: 64 << 10},
	} {
		if _, err := builder.read(asset.name, asset.max, asset.mode); err != nil {
			t.Fatalf("packaged runtime asset failed validation: %s", asset.name)
		}
	}
}

func TestHTTPHandlerRejectsDuplicateAndIsolatesPanic(t *testing.T) {
	h := NewHTTPHandler(func(context.Context, Request) (Result, error) { panic("secret") })
	for _, body := range []string{
		`{"hostname":"web-01.example","hostname":"web-02.example","architecture":"amd64","endpoint":"https://edr.example:8443","token":"` + validRequest().Token + `"}`,
		`{"hostname":"web-01.example","architecture":"amd64","endpoint":"https://edr.example:8443","token":"` + validRequest().Token + `"}`,
	} {
		req := httptest.NewRequest(http.MethodPost, renderPath, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", MediaType)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if strings.Count(body, `"hostname"`) == 2 && rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("duplicate code=%d", rec.Code)
		}
		if strings.Count(body, `"hostname"`) == 1 && (rec.Code != http.StatusInternalServerError || rec.Body.Len() != 0) {
			t.Fatalf("panic code=%d body=%q", rec.Code, rec.Body.String())
		}
	}
}

func fixtureAssets(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	files := map[string]string{
		"launcher.sh": "#!/bin/sh\n__SENTINELEDR_ARCHIVE_BELOW__\n", "install.sh": "#!/bin/sh\nexit 0\n",
		"agent.yaml": "center:\n  endpoint: \"https://old\"\n  enroll_token: \"\"\n",
		"ca.crt":     "certificate", "release-signing.pub": "release", "config-signing.pub": "config",
		"security-agent.service": "[Unit]\nDescription=test\n", "amd64/security-agent": "agent", "amd64/security-agent-updater": "updater",
		"amd64/security-agent-retentionctl":     "retentionctl",
		"amd64/security-agent-quarantinekeyctl": "quarantinekeyctl",
	}
	for name, body := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		mode := os.FileMode(0o600)
		if strings.HasSuffix(name, ".sh") || strings.Contains(name, "security-agent") {
			mode = 0o700
		}
		if err := os.WriteFile(path, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
	}
	return root
}
