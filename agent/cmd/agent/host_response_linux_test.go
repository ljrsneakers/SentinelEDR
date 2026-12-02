//go:build linux

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/sentineledr/agent/internal/core/config"
	"golang.org/x/sys/unix"
)

func TestBuildHostResponseCoordinatorRequiresLocalLinuxAuthority(t *testing.T) {
	if coordinator, maintainer, closeFn, err := buildHostResponseCoordinator(config.Default()); err != nil || coordinator != nil || maintainer != nil {
		t.Fatalf("default coordinator = (%v,%v), want disabled", coordinator, err)
	} else {
		closeFn()
	}
	base, err := os.MkdirTemp("/opt", "sentineledr-host-response-")
	if err != nil {
		t.Skip("test needs private fixture directories beneath /opt")
	}
	defer func() { _ = os.RemoveAll(base) }()
	root := filepath.Join(base, "root")
	vault := filepath.Join(base, "vault")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(vault, 0o700); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(base, "master.key")
	if err := os.WriteFile(keyPath, bytes.Repeat([]byte{0x5a}, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Collectors.FIM.Paths = []string{root}
	cfg.HostResponse.FileQuarantineEnabled = true
	cfg.HostResponse.FileRestoreEnabled = true
	cfg.HostResponse.AllowedRoots = []string{root}
	cfg.HostResponse.VaultDir = vault
	cfg.HostResponse.MasterKeyFile = keyPath
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	coordinator, maintainer, closeFn, err := buildHostResponseCoordinator(cfg)
	if err != nil || coordinator == nil {
		t.Fatalf("enabled coordinator = (%v,%v)", coordinator, err)
	}
	if maintainer != nil {
		t.Fatal("file actions unexpectedly enabled retention maintenance")
	}
	closeFn()

	previousKeyPath := filepath.Join(base, "previous-master.key")
	if err := os.WriteFile(previousKeyPath, bytes.Repeat([]byte{0x6b}, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.HostResponse.PreviousMasterKeyFile = previousKeyPath
	coordinator, maintainer, closeFn, err = buildHostResponseCoordinator(cfg)
	if err != nil || coordinator == nil || maintainer != nil {
		t.Fatalf("dual-key coordinator = (%v,%v,%v)", coordinator, maintainer, err)
	}
	closeFn()

	cfg.HostResponse.FileQuarantineEnabled = false
	coordinator, maintainer, closeFn, err = buildHostResponseCoordinator(cfg)
	if err != nil || coordinator == nil {
		t.Fatalf("restore-only coordinator = (%v,%v)", coordinator, err)
	}
	if maintainer != nil {
		t.Fatal("restore-only coordinator unexpectedly enabled retention maintenance")
	}
	closeFn()

	cfg.HostResponse.FileRestoreEnabled = false
	cfg.HostResponse.QuarantineRetentionEnabled = true
	cfg.HostResponse.RetentionEvidenceHoldIDs = []string{"11111111-1111-4111-8111-111111111111"}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	coordinator, maintainer, closeFn, err = buildHostResponseCoordinator(cfg)
	if err != nil || coordinator != nil || maintainer == nil {
		t.Fatalf("retention coordinator = (%v,%v,%v)", coordinator, maintainer, err)
	}
	closeFn()
}

func TestBuildHostResponseCoordinatorWithProductionProcessPolicy(t *testing.T) {
	var stat unix.Statfs_t
	if unix.Statfs("/sys/fs/cgroup", &stat) != nil || uint64(stat.Type) != uint64(unix.CGROUP2_SUPER_MAGIC) {
		t.Skip("production process policy requires cgroup v2")
	}
	base, err := os.MkdirTemp("/opt", "sentineledr-process-response-")
	if err != nil {
		t.Skip("test needs private fixture directories beneath /opt")
	}
	defer func() { _ = os.RemoveAll(base) }()
	stateDir := filepath.Join(base, "state")
	if err := os.Mkdir(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.HostResponse.ProcessTerminationEnabled = true
	cfg.HostResponse.AllowedProcessCgroups = []string{"/sentineledr-test.slice/allowed.scope"}
	cfg.HostResponse.ProcessStateDir = stateDir
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	coordinator, maintainer, closeFn, err := buildHostResponseCoordinator(cfg)
	if err != nil || coordinator == nil {
		t.Fatalf("process coordinator = (%v,%v)", coordinator, err)
	}
	if maintainer != nil {
		t.Fatal("process coordinator unexpectedly enabled retention maintenance")
	}
	closeFn()
}
