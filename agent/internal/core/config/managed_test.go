package config

import (
	"errors"
	"strings"
	"testing"
)

func TestParseManagedPreservesLocalAuthority(t *testing.T) {
	current := Default()
	current.Center.EnrollToken = ""
	current.Agent.DataDir = "/local/data"
	current.Agent.Log.Dir = "/local/log"
	current.Collectors.FIM.BaselinePath = "/local/fim.db"
	current.Collectors.Honeypot.Deploy = true
	current.Collectors.CMSDBAudit.CredentialFiles = []string{"/local/cms.json"}
	current.HostResponse.FileQuarantineEnabled = true
	current.HostResponse.FileRestoreEnabled = true
	current.HostResponse.AllowedRoots = []string{"/www/wwwroot"}
	current.HostResponse.VaultDir = "/local/quarantine"
	current.HostResponse.MasterKeyFile = "/local/quarantine.key"
	current.HostResponse.PreviousMasterKeyFile = "/local/quarantine.previous.key"
	current.HostResponse.ProcessTerminationEnabled = true
	current.HostResponse.AllowedProcessCgroups = []string{"/system.slice/php-fpm.service"}
	current.HostResponse.ProtectedProcessCgroups = []string{"/system.slice/mysql.service"}
	body := []byte(`schema: sentineledr-agent-managed-config-v1
revision: 7
agent:
  log:
    level: warn
    max_size_mb: 20
    max_backups: 4
    max_age_days: 14
    console: true
collectors:
  ssh: {enabled: false}
  fim: {enabled: true, paths: [/www/wwwroot]}
  weblog: {enabled: false}
  process: {enabled: false}
  network: {enabled: false}
  vulnscan: {enabled: false}
  pkginventory: {enabled: false}
  persist: {enabled: false}
  wordpress: {enabled: false}
  eyoucms: {enabled: false}
  cms_db_audit: {enabled: false}
  honeypot: {enabled: false}
  siteguard: {enabled: false}
  privesc: {enabled: false}
  sshkeys: {enabled: false}
detect:
  correlate: {enabled: false}
response:
  auto_block: false
  block_method: nftables
  block_ttl_seconds: 0
  max_active_blocks: 100
  whitelist: [127.0.0.1]
`)
	next, revision, err := ParseManaged(body, current)
	if err != nil || revision != 7 {
		t.Fatalf("ParseManaged = (%v,%d,%v)", next, revision, err)
	}
	if next.Agent.DataDir != "/local/data" || next.Agent.Log.Dir != "/local/log" ||
		next.Collectors.FIM.BaselinePath != "/local/fim.db" || !next.Collectors.Honeypot.Deploy ||
		len(next.Collectors.CMSDBAudit.CredentialFiles) != 1 || next.Agent.Log.Level != "warn" ||
		!next.HostResponse.FileQuarantineEnabled || !next.HostResponse.FileRestoreEnabled ||
		next.HostResponse.VaultDir != "/local/quarantine" ||
		next.HostResponse.MasterKeyFile != "/local/quarantine.key" || len(next.HostResponse.AllowedRoots) != 1 ||
		next.HostResponse.PreviousMasterKeyFile != "/local/quarantine.previous.key" ||
		next.HostResponse.AllowedRoots[0] != "/www/wwwroot" || !next.HostResponse.ProcessTerminationEnabled ||
		len(next.HostResponse.AllowedProcessCgroups) != 1 ||
		next.HostResponse.AllowedProcessCgroups[0] != "/system.slice/php-fpm.service" ||
		len(next.HostResponse.ProtectedProcessCgroups) != 1 ||
		next.HostResponse.ProtectedProcessCgroups[0] != "/system.slice/mysql.service" {
		t.Fatalf("local authority was not preserved: %+v", next)
	}
}

func TestParseManagedRejectsUnknownLocalAndSecretShapes(t *testing.T) {
	current := Default()
	current.Center.EnrollToken = ""
	base := "schema: sentineledr-agent-managed-config-v1\nrevision: 1\n"
	for name, suffix := range map[string]string{
		"unknown":        "token: secret\n",
		"deploy":         "collectors:\n  honeypot:\n    deploy: true\n",
		"baseline":       "collectors:\n  fim:\n    baseline_path: /tmp/x\n",
		"empty_local":    "collectors:\n  honeypot:\n    deploy: false\n",
		"host_response":  "host_response:\n  file_quarantine_enabled: true\n",
		"multi_document": "---\n{}\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := ParseManaged([]byte(base+suffix), current); !errors.Is(err, ErrInvalidManagedConfig) {
				t.Fatalf("error = %v", err)
			}
		})
	}
	current.Center.EnrollToken = strings.Repeat("a", 32)
	if _, _, err := ParseManaged([]byte(base), current); !errors.Is(err, ErrInvalidManagedConfig) {
		t.Fatalf("unredeemed enrollment token accepted: %v", err)
	}
}

func TestBuildManagedRemovesEveryLocalOnlyField(t *testing.T) {
	current := Default()
	current.Agent.DataDir = "/local/data"
	current.Agent.Log.Dir = "/local/log"
	current.Center.Endpoint = "https://center.example:8443"
	current.Collectors.FIM.BaselinePath = "/local/fim.db"
	current.Collectors.WordPress.ChecksumManifestDir = "/local/wp"
	current.Collectors.EyouCMS.ChecksumManifestDir = "/local/eyou"
	current.Collectors.CMSDBAudit.CredentialFiles = []string{"/local/credential.json"}
	current.Collectors.Honeypot.BaselinePath = "/local/honeypot.json"
	current.Collectors.Honeypot.Deploy = true
	current.HostResponse.FileQuarantineEnabled = true
	current.HostResponse.FileRestoreEnabled = true
	current.HostResponse.AllowedRoots = []string{"/www/wwwroot"}
	current.HostResponse.VaultDir = "/local/quarantine"
	current.HostResponse.MasterKeyFile = "/local/quarantine.key"
	current.HostResponse.PreviousMasterKeyFile = "/local/quarantine.previous.key"
	current.HostResponse.ProcessTerminationEnabled = true
	current.HostResponse.AllowedProcessCgroups = []string{"/system.slice/php-fpm.service"}
	current.HostResponse.ProtectedProcessCgroups = []string{"/system.slice/mysql.service"}
	managed, err := BuildManaged(current, 9)
	if err != nil {
		t.Fatal(err)
	}
	body, err := MarshalManaged(managed)
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	for _, forbidden := range []string{"center:", "data_dir:", "baseline_path:",
		"checksum_manifest_dir:", "credential_files:", "deploy:", "host_response:", "master_key_file:",
		"previous_master_key_file:"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("managed output contains %q", forbidden)
		}
	}
	if managed.Revision != 9 || managed.Agent.Log.Level != current.Agent.Log.Level {
		t.Fatalf("managed projection = %+v", managed)
	}
}
