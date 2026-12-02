package config

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fsnotify/fsnotify"
)

func TestWatchLoopClosedChannelsReturnSyntheticFailure(t *testing.T) {
	for _, tc := range []struct {
		name      string
		events    chan fsnotify.Event
		errEvents chan error
	}{
		{name: "events", events: closedEventChannel(), errEvents: make(chan error)},
		{name: "errors", events: make(chan fsnotify.Event), errEvents: closedErrorChannel()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := watchLoop(context.Background(), "agent.yaml", slog.Default(), nil, tc.events, tc.errEvents, func(string) (*Config, error) {
				return Default(), nil
			}, time.Millisecond)
			if !errors.Is(err, errWatcherFailed) {
				t.Fatalf("watchLoop error = %v, want synthetic watcher failure", err)
			}
		})
	}
}

func TestWatchMissingDirectoryReturnsOnlySyntheticFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing", "agent.yaml")
	err := Watch(context.Background(), path, slog.Default(), nil)
	if !errors.Is(err, errWatcherFailed) || strings.Contains(err.Error(), path) {
		t.Fatalf("Watch error = %v, want path-free synthetic failure", err)
	}
}

func closedEventChannel() chan fsnotify.Event {
	ch := make(chan fsnotify.Event)
	close(ch)
	return ch
}

func closedErrorChannel() chan error {
	ch := make(chan error)
	close(ch)
	return ch
}

func TestWatchLoopLoadAndCallbackFailuresRemainActiveAndSynthetic(t *testing.T) {
	const secret = "sensitive-config-watcher-sentinel"
	events := make(chan fsnotify.Event, 4)
	errEvents := make(chan error, 1)
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	var loads atomic.Int32
	var callbackCalls atomic.Int32
	load := func(string) (*Config, error) {
		switch loads.Add(1) {
		case 1:
			return nil, errors.New(secret)
		case 2:
			panic(secret)
		default:
			return Default(), nil
		}
	}
	onChange := func(*Config) {
		if callbackCalls.Add(1) == 1 {
			panic(secret)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- watchLoop(ctx, "agent.yaml", logger, onChange, events, errEvents, load, time.Millisecond)
	}()
	// Each write must survive the debounce independently; waiting on the load
	// count avoids timer-reset coalescing on slow or loaded CI hosts.
	for i := int32(1); i <= 4; i++ {
		events <- fsnotify.Event{Name: "agent.yaml", Op: fsnotify.Write}
		deadline := time.Now().Add(2 * time.Second)
		for loads.Load() < i && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if loads.Load() < i {
			t.Fatalf("watcher did not process write %d: loads=%d", i, loads.Load())
		}
	}
	deadline := time.After(2 * time.Second)
	for callbackCalls.Load() < 2 {
		select {
		case <-deadline:
			t.Fatalf("watcher stopped after failure: loads=%d callbacks=%d", loads.Load(), callbackCalls.Load())
		default:
			time.Sleep(time.Millisecond)
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("watchLoop cancel error = %v", err)
	}
	if got := logs.String(); strings.Contains(got, secret) || !strings.Contains(got, "config reloaded") {
		t.Fatalf("watcher logs not synthetic: %s", got)
	}
}

// TestDefaultDisablesAutoBlock pins the response safety gate: installing the
// agent with shipped defaults must never mutate the host firewall. Operations
// must explicitly opt in after reviewing the whitelist and network topology.
func TestDefaultDisablesAutoBlock(t *testing.T) {
	cfg := Default()
	if cfg.Response.AutoBlock {
		t.Fatal("Response.AutoBlock = true, want false (firewall changes must be opt-in)")
	}
	if cfg.HostResponse.FileQuarantineEnabled {
		t.Fatal("HostResponse.FileQuarantineEnabled = true, want local explicit opt-in")
	}
	if cfg.HostResponse.FileRestoreEnabled {
		t.Fatal("HostResponse.FileRestoreEnabled = true, want independent local explicit opt-in")
	}
	if cfg.HostResponse.QuarantineRetentionEnabled {
		t.Fatal("HostResponse.QuarantineRetentionEnabled = true, want independent local explicit opt-in")
	}
	if cfg.HostResponse.ProcessTerminationEnabled {
		t.Fatal("HostResponse.ProcessTerminationEnabled = true, want local explicit opt-in")
	}
}

func TestLoadShippedConfigKeepsFileRestoreDisabled(t *testing.T) {
	path := filepath.Join("..", "..", "..", "configs", "agent.yaml")
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load shipped config: %v", err)
	}
	if cfg.HostResponse.FileRestoreEnabled {
		t.Fatal("shipped config enables file restore")
	}
	if cfg.HostResponse.QuarantineRetentionEnabled {
		t.Fatal("shipped config enables quarantine retention deletion")
	}
}

func TestValidateHostResponseProcessAuthority(t *testing.T) {
	valid := Default()
	valid.HostResponse.ProcessTerminationEnabled = true
	valid.HostResponse.AllowedProcessCgroups = []string{"/system.slice/php-fpm.service"}
	if err := valid.Validate(); err != nil {
		t.Fatalf("Validate rejected bounded process authority: %v", err)
	}
	for _, tc := range []struct {
		name string
		edit func(*Config)
	}{
		{name: "no cgroups", edit: func(c *Config) { c.HostResponse.AllowedProcessCgroups = nil }},
		{name: "relative cgroup", edit: func(c *Config) { c.HostResponse.AllowedProcessCgroups = []string{"system.slice/app.service"} }},
		{name: "root cgroup", edit: func(c *Config) { c.HostResponse.AllowedProcessCgroups = []string{"/"} }},
		{name: "parent traversal", edit: func(c *Config) { c.HostResponse.AllowedProcessCgroups = []string{"/system.slice/../app.service"} }},
		{name: "protected ssh", edit: func(c *Config) { c.HostResponse.AllowedProcessCgroups = []string{"/system.slice/sshd.service"} }},
		{name: "duplicate", edit: func(c *Config) {
			c.HostResponse.AllowedProcessCgroups = []string{"/app.slice/a.scope", "/app.slice/a.scope"}
		}},
		{name: "allowed protected overlap", edit: func(c *Config) {
			c.HostResponse.ProtectedProcessCgroups = []string{"/system.slice/php-fpm.service"}
		}},
		{name: "duplicate protected", edit: func(c *Config) {
			c.HostResponse.ProtectedProcessCgroups = []string{"/system.slice/mysql.service", "/system.slice/mysql.service"}
		}},
		{name: "zero grace", edit: func(c *Config) { c.HostResponse.ProcessGraceSeconds = 0 }},
		{name: "long grace", edit: func(c *Config) { c.HostResponse.ProcessGraceSeconds = 31 }},
		{name: "relative proc", edit: func(c *Config) { c.HostResponse.ProcessProcRoot = "proc" }},
		{name: "relative cgroup root", edit: func(c *Config) { c.HostResponse.ProcessCgroupRoot = "sys/fs/cgroup" }},
		{name: "relative state", edit: func(c *Config) { c.HostResponse.ProcessStateDir = "state" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			cfg.HostResponse.ProcessTerminationEnabled = true
			cfg.HostResponse.AllowedProcessCgroups = []string{"/system.slice/php-fpm.service"}
			tc.edit(cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatal("Validate accepted unsafe process authority")
			}
		})
	}
}

func TestValidateHostResponseFileQuarantineAuthority(t *testing.T) {
	valid := Default()
	valid.HostResponse.FileQuarantineEnabled = true
	valid.HostResponse.AllowedRoots = []string{"/www/wwwroot"}
	valid.HostResponse.PreviousMasterKeyFile = "/opt/security-agent/certs/quarantine-previous.key"
	if err := valid.Validate(); err != nil {
		t.Fatalf("Validate rejected bounded local host response policy: %v", err)
	}
	for _, tc := range []struct {
		name string
		edit func(*Config)
	}{
		{name: "fim disabled", edit: func(c *Config) { c.Collectors.FIM.Enabled = false }},
		{name: "no roots", edit: func(c *Config) { c.Collectors.FIM.Paths = nil }},
		{name: "no local allow roots", edit: func(c *Config) { c.HostResponse.AllowedRoots = nil }},
		{name: "remote-only root", edit: func(c *Config) { c.HostResponse.AllowedRoots = []string{"/opt/other"} }},
		{name: "duplicate local root", edit: func(c *Config) { c.HostResponse.AllowedRoots = []string{"/www/wwwroot", "/www/wwwroot"} }},
		{name: "relative vault", edit: func(c *Config) { c.HostResponse.VaultDir = "quarantine" }},
		{name: "relative key", edit: func(c *Config) { c.HostResponse.MasterKeyFile = "master.key" }},
		{name: "relative previous key", edit: func(c *Config) { c.HostResponse.PreviousMasterKeyFile = "previous.key" }},
		{name: "same key path", edit: func(c *Config) { c.HostResponse.PreviousMasterKeyFile = c.HostResponse.MasterKeyFile }},
		{name: "zero max", edit: func(c *Config) { c.HostResponse.MaxFileSizeMB = 0 }},
		{name: "oversize max", edit: func(c *Config) { c.HostResponse.MaxFileSizeMB = 129 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			cfg.HostResponse.FileQuarantineEnabled = true
			cfg.HostResponse.AllowedRoots = []string{"/www/wwwroot"}
			tc.edit(cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatal("Validate accepted unsafe host response policy")
			}
		})
	}
}

func TestValidateHostResponseFileRestoreAuthority(t *testing.T) {
	valid := Default()
	valid.HostResponse.FileRestoreEnabled = true
	valid.HostResponse.AllowedRoots = []string{"/www/wwwroot"}
	if err := valid.Validate(); err != nil {
		t.Fatalf("Validate rejected bounded local restore policy: %v", err)
	}
	for _, tc := range []struct {
		name string
		edit func(*Config)
	}{
		{name: "fim disabled", edit: func(c *Config) { c.Collectors.FIM.Enabled = false }},
		{name: "no local roots", edit: func(c *Config) { c.HostResponse.AllowedRoots = nil }},
		{name: "unmonitored root", edit: func(c *Config) { c.HostResponse.AllowedRoots = []string{"/opt/other"} }},
		{name: "relative vault", edit: func(c *Config) { c.HostResponse.VaultDir = "quarantine" }},
		{name: "relative key", edit: func(c *Config) { c.HostResponse.MasterKeyFile = "master.key" }},
		{name: "oversize max", edit: func(c *Config) { c.HostResponse.MaxFileSizeMB = 129 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			cfg.HostResponse.FileRestoreEnabled = true
			cfg.HostResponse.AllowedRoots = []string{"/www/wwwroot"}
			tc.edit(cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatal("Validate accepted unsafe file restore authority")
			}
		})
	}
}

func TestValidateHostResponseRetentionAuthority(t *testing.T) {
	valid := Default()
	valid.HostResponse.QuarantineRetentionEnabled = true
	valid.HostResponse.AllowedRoots = []string{"/www/wwwroot"}
	valid.HostResponse.RetentionEvidenceHoldIDs = []string{"11111111-1111-4111-8111-111111111111"}
	if err := valid.Validate(); err != nil {
		t.Fatalf("Validate rejected bounded local retention authority: %v", err)
	}
	for _, tc := range []struct {
		name string
		edit func(*Config)
	}{
		{name: "short retention", edit: func(c *Config) { c.HostResponse.QuarantineRetentionDays = 29 }},
		{name: "long retention", edit: func(c *Config) { c.HostResponse.QuarantineRetentionDays = 3661 }},
		{name: "fast scan", edit: func(c *Config) { c.HostResponse.RetentionScanIntervalSeconds = 3599 }},
		{name: "slow scan", edit: func(c *Config) { c.HostResponse.RetentionScanIntervalSeconds = 86401 }},
		{name: "zero batch", edit: func(c *Config) { c.HostResponse.RetentionBatchSize = 0 }},
		{name: "large batch", edit: func(c *Config) { c.HostResponse.RetentionBatchSize = 129 }},
		{name: "invalid hold", edit: func(c *Config) {
			c.HostResponse.RetentionEvidenceHoldIDs = []string{"not-a-uuid"}
		}},
		{name: "uppercase hold", edit: func(c *Config) {
			c.HostResponse.RetentionEvidenceHoldIDs = []string{"AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA"}
		}},
		{name: "duplicate hold", edit: func(c *Config) {
			c.HostResponse.RetentionEvidenceHoldIDs = []string{
				"11111111-1111-4111-8111-111111111111", "11111111-1111-4111-8111-111111111111",
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			cfg.HostResponse.QuarantineRetentionEnabled = true
			cfg.HostResponse.AllowedRoots = []string{"/www/wwwroot"}
			tc.edit(cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatal("Validate accepted unsafe retention authority")
			}
		})
	}
}

func TestValidateRejectsUnsafeResponsePolicy(t *testing.T) {
	for _, tc := range []struct {
		name      string
		ttl       int
		whitelist []string
	}{
		{name: "negative ttl", ttl: -1, whitelist: []string{"127.0.0.1"}},
		{name: "invalid whitelist ip", whitelist: []string{"management-host"}},
		{name: "whitelist whitespace", whitelist: []string{" 45.9.148.99"}},
		{name: "empty whitelist entry", whitelist: []string{""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			cfg.Response.BlockTTLSeconds = tc.ttl
			cfg.Response.Whitelist = tc.whitelist
			if err := cfg.Validate(); err == nil {
				t.Fatal("Validate accepted unsafe response policy")
			}
		})
	}
}

func TestValidateAcceptsResponseWhitelistIPsAndCIDRs(t *testing.T) {
	cfg := Default()
	cfg.Response.Whitelist = []string{"45.9.148.99", "198.51.100.0/24", "2001:db8::/32"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate rejected valid response whitelist: %v", err)
	}
}

func TestValidateBoundsResponseCapacity(t *testing.T) {
	cfg := Default()
	cfg.Response.MaxActiveBlocks = 0
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate rejected defaultable response capacity: %v", err)
	}
	if cfg.Response.MaxActiveBlocks != defaultMaxActiveBlocks {
		t.Fatalf("MaxActiveBlocks = %d, want %d", cfg.Response.MaxActiveBlocks, defaultMaxActiveBlocks)
	}

	cfg = Default()
	cfg.Response.MaxActiveBlocks = hardMaxActiveBlocks + 1
	if err := cfg.Validate(); err == nil {
		t.Fatal("Validate accepted response capacity above hard limit")
	}
}

func TestValidateBoundsCenterQueueResources(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(*Config)
	}{
		{"buffer entries", func(c *Config) { c.Center.BufferMaxEntries = hardBufferMaxEntries + 1 }},
		{"batch size", func(c *Config) { c.Center.BatchSize = hardShipperBatchSize + 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			tc.set(cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatal("Validate accepted an unbounded center queue setting")
			}
		})
	}

	cfg := Default()
	cfg.Center.BufferMaxEntries = hardBufferMaxEntries
	cfg.Center.BatchSize = hardShipperBatchSize
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate rejected center queue hard limits: %v", err)
	}
}

func TestValidateRejectsUnsafeCenterBufferPath(t *testing.T) {
	for _, value := range []string{"relative.db", "/opt/security-agent/../outside.db", "/"} {
		cfg := Default()
		cfg.Center.Endpoint = "https://center.invalid"
		cfg.Center.BufferPath = value
		if err := cfg.Validate(); err == nil || strings.Contains(err.Error(), value) {
			t.Fatalf("Validate buffer_path %q error = %v, want path-free rejection", value, err)
		}
	}
	cfg := Default()
	cfg.Center.Endpoint = "https://center.invalid"
	cfg.Center.BufferPath = "/opt/security-agent/data/custom-buffer.db"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate rejected canonical buffer path: %v", err)
	}
}

func TestValidateCanonicalizesSafeCenterEndpoint(t *testing.T) {
	for _, endpoint := range []string{
		"http://center.invalid:8443",
		"https://user:secret-endpoint@center.invalid:8443",
		"https://center.invalid:8443/prefix",
		"https://center.invalid:8443?route=events",
		"https://center.invalid:8443#fragment",
	} {
		cfg := Default()
		cfg.Center.Endpoint = endpoint
		if err := cfg.Validate(); err == nil || strings.Contains(err.Error(), endpoint) {
			t.Fatalf("Validate endpoint %q error = %v, want value-free rejection", endpoint, err)
		}
	}
	cfg := Default()
	cfg.Center.Endpoint = "https://center.invalid:8443/"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate safe endpoint: %v", err)
	}
	if cfg.Center.Endpoint != "https://center.invalid:8443" {
		t.Fatalf("normalized endpoint = %q", cfg.Center.Endpoint)
	}
}

func TestValidateRejectsUnsafeEnrollmentToken(t *testing.T) {
	for _, token := range []string{
		strings.Repeat("t", 4097),
		"token\nsecret",
		string([]byte{'t', 0xff}),
	} {
		cfg := Default()
		cfg.Center.EnrollToken = token
		if err := cfg.Validate(); err == nil || strings.Contains(err.Error(), token) {
			t.Fatalf("Validate enroll token error = %v, want value-free rejection", err)
		}
	}
	cfg := Default()
	cfg.Center.EnrollToken = strings.Repeat("t", 4096)
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate rejected enrollment token at boundary: %v", err)
	}
}

func TestValidateRejectsUnsafeCenterTLSPaths(t *testing.T) {
	for _, set := range []func(*Config){
		func(c *Config) { c.Center.TLS.CA = "relative-ca.pem" },
		func(c *Config) { c.Center.TLS.Cert = "/opt/security-agent/../agent.crt" },
		func(c *Config) { c.Center.TLS.Key = "/" },
	} {
		cfg := Default()
		cfg.Center.Endpoint = "https://center.invalid:8443"
		set(cfg)
		if err := cfg.Validate(); err == nil {
			t.Fatal("Validate accepted an unsafe TLS material path")
		}
	}
}

func TestValidateRejectsOverflowingDurationSeconds(t *testing.T) {
	if strconv.IntSize < 64 {
		t.Skip("an int cannot represent overflowing duration seconds on this platform")
	}
	overflow64 := maxConfigDurationSeconds
	overflow64++
	overflow := int(overflow64)
	tests := []struct {
		name string
		set  func(*Config)
	}{
		{"center flush", func(c *Config) { c.Center.FlushIntervalSeconds = overflow }},
		{"center heartbeat", func(c *Config) { c.Center.HeartbeatIntervalSeconds = overflow }},
		{"ssh window", func(c *Config) { c.Collectors.SSH.WindowSeconds = overflow }},
		{"fim", func(c *Config) { c.Collectors.FIM.ScanIntervalSeconds = overflow }},
		{"process", func(c *Config) { c.Collectors.Process.ScanIntervalSeconds = overflow }},
		{"network", func(c *Config) { c.Collectors.Network.ScanIntervalSeconds = overflow }},
		{"vulnscan", func(c *Config) { c.Collectors.Vulnscan.ScanIntervalSeconds = overflow }},
		{"pkginventory", func(c *Config) { c.Collectors.PkgInventory.ScanIntervalSeconds = overflow }},
		{"persist", func(c *Config) { c.Collectors.Persist.ScanIntervalSeconds = overflow }},
		{"wordpress", func(c *Config) { c.Collectors.WordPress.ScanIntervalSeconds = overflow }},
		{"eyoucms", func(c *Config) { c.Collectors.EyouCMS.ScanIntervalSeconds = overflow }},
		{"cms-db-audit", func(c *Config) { c.Collectors.CMSDBAudit.ScanIntervalSeconds = overflow }},
		{"honeypot", func(c *Config) { c.Collectors.Honeypot.ScanIntervalSeconds = overflow }},
		{"siteguard", func(c *Config) { c.Collectors.Siteguard.ScanIntervalSeconds = overflow }},
		{"privesc", func(c *Config) { c.Collectors.Privesc.ScanIntervalSeconds = overflow }},
		{"sshkeys", func(c *Config) { c.Collectors.SSHKeys.ScanIntervalSeconds = overflow }},
		{"correlate", func(c *Config) { c.Detect.Correlate.WindowSeconds = overflow }},
		{"response ttl", func(c *Config) { c.Response.BlockTTLSeconds = overflow }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			tc.set(cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatal("Validate accepted seconds that overflow time.Duration")
			}
		})
	}
}

func TestValidateAcceptsMaximumDurationSeconds(t *testing.T) {
	if strconv.IntSize < 64 {
		t.Skip("the duration-seconds boundary exceeds int on this platform")
	}
	maximum64 := maxConfigDurationSeconds
	maximum := int(maximum64)
	cfg := Default()
	cfg.Center.FlushIntervalSeconds = maximum
	cfg.Center.HeartbeatIntervalSeconds = maximum
	cfg.Collectors.SSH.WindowSeconds = maximum
	cfg.Collectors.FIM.ScanIntervalSeconds = maximum
	cfg.Collectors.Process.ScanIntervalSeconds = maximum
	cfg.Collectors.Network.ScanIntervalSeconds = maximum
	cfg.Collectors.Vulnscan.ScanIntervalSeconds = maximum
	cfg.Collectors.PkgInventory.ScanIntervalSeconds = maximum
	cfg.Collectors.Persist.ScanIntervalSeconds = maximum
	cfg.Collectors.WordPress.ScanIntervalSeconds = maximum
	cfg.Collectors.EyouCMS.ScanIntervalSeconds = maximum
	cfg.Collectors.CMSDBAudit.ScanIntervalSeconds = maximum
	cfg.Collectors.Honeypot.ScanIntervalSeconds = maximum
	cfg.Collectors.Siteguard.ScanIntervalSeconds = maximum
	cfg.Collectors.Privesc.ScanIntervalSeconds = maximum
	cfg.Collectors.SSHKeys.ScanIntervalSeconds = maximum
	cfg.Detect.Correlate.WindowSeconds = maximum
	cfg.Response.BlockTTLSeconds = maximum
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate rejected the maximum representable duration: %v", err)
	}
}

func TestValidateRejectsUnsafeFIMRoots(t *testing.T) {
	sep := string(filepath.Separator)
	for _, root := range []string{"", "relative/site", sep + "www" + sep + ".." + sep + "tmp"} {
		t.Run(root, func(t *testing.T) {
			cfg := Default()
			cfg.Collectors.FIM.Paths = []string{root}
			if err := cfg.Validate(); err == nil || (root != "" && strings.Contains(err.Error(), root)) {
				t.Fatalf("Validate() error = %v, want path-free FIM root rejection", err)
			}
		})
	}
}

func TestFIMRealtimeConfigBoundary(t *testing.T) {
	cfg := Default()
	if cfg.Collectors.FIM.RealtimeEnabled || cfg.Collectors.FIM.RealtimeMaxWatches != 16_384 {
		t.Fatalf("unexpected realtime defaults: %+v", cfg.Collectors.FIM)
	}
	cfg.Collectors.FIM.RealtimeEnabled = true
	cfg.Collectors.FIM.RealtimeMaxWatches = 0
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() default realtime budget error = %v", err)
	}
	if cfg.Collectors.FIM.RealtimeMaxWatches != 16_384 {
		t.Fatalf("realtime default = %d", cfg.Collectors.FIM.RealtimeMaxWatches)
	}
	cfg = Default()
	cfg.Collectors.FIM.RealtimeEnabled = true
	cfg.Collectors.FIM.RealtimeMaxWatches = 65_537
	if err := cfg.Validate(); err == nil || strings.Contains(err.Error(), "65537") {
		t.Fatalf("Validate() error = %v, want value-free watch budget rejection", err)
	}
}

func TestValidateRejectsUnsafeSSHAuthLog(t *testing.T) {
	sep := string(filepath.Separator)
	for _, authLog := range []string{"", "relative/auth.log", sep, sep + "var" + sep + "log" + sep + ".." + sep + "secret"} {
		t.Run(authLog, func(t *testing.T) {
			cfg := Default()
			cfg.Collectors.SSH.AuthLog = authLog
			if err := cfg.Validate(); err == nil || (authLog != "" && strings.Contains(err.Error(), authLog)) {
				t.Fatalf("Validate() error = %v, want path-free SSH auth log rejection", err)
			}
		})
	}
}

func TestValidateRejectsUnsafeHoneypotPaths(t *testing.T) {
	sep := string(filepath.Separator)
	for _, root := range []string{"relative/honeypot", sep, sep + "opt" + sep + "hp" + sep + ".." + sep + "other"} {
		t.Run(root, func(t *testing.T) {
			cfg := Default()
			cfg.Collectors.Honeypot.Dirs = []string{root}
			if err := cfg.Validate(); err == nil || strings.Contains(err.Error(), root) {
				t.Fatalf("Validate() error = %v, want path-free honeypot root rejection", err)
			}
		})
	}

	cfg := Default()
	cfg.Collectors.Honeypot.Dirs = []string{"/opt/security-agent/honeypot"}
	cfg.Collectors.Honeypot.BaselinePath = "/opt/security-agent/honeypot/baseline.json"
	if err := cfg.Validate(); err == nil || strings.Contains(err.Error(), cfg.Collectors.Honeypot.BaselinePath) {
		t.Fatalf("Validate() error = %v, want path-free baseline overlap rejection", err)
	}

	cfg = Default()
	cfg.Collectors.Honeypot.BaselinePath = sep
	if err := cfg.Validate(); err == nil || strings.Contains(err.Error(), sep) {
		t.Fatalf("Validate() error = %v, want path-free filesystem-root baseline rejection", err)
	}
}

// TestDefaultProcessCollector pins the process collector's shipped defaults:
// enabled with a 15s re-snapshot cadence.
func TestDefaultProcessCollector(t *testing.T) {
	cfg := Default()
	if !cfg.Collectors.Process.Enabled {
		t.Fatalf("Process.Enabled = false, want true")
	}
	if got := cfg.Collectors.Process.ScanIntervalSeconds; got != 15 {
		t.Fatalf("Process.ScanIntervalSeconds = %d, want 15", got)
	}
}

// TestValidateProcessScanIntervalFallback checks Validate normalizes a
// non-positive scan interval to the 15s default when the collector is enabled.
func TestValidateProcessScanIntervalFallback(t *testing.T) {
	cfg := Default()
	cfg.Collectors.Process.Enabled = true
	cfg.Collectors.Process.ScanIntervalSeconds = 0
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() returned error for valid config: %v", err)
	}
	if got := cfg.Collectors.Process.ScanIntervalSeconds; got != 15 {
		t.Fatalf("Process.ScanIntervalSeconds = %d after Validate, want 15", got)
	}
}

// TestDefaultEnablesNetworkCollector pins the network collector's shipped
// defaults: enabled with a 30s re-snapshot cadence (heavier than process).
func TestDefaultEnablesNetworkCollector(t *testing.T) {
	cfg := Default()
	if !cfg.Collectors.Network.Enabled {
		t.Fatalf("Network.Enabled = false, want true")
	}
	if got := cfg.Collectors.Network.ScanIntervalSeconds; got != 30 {
		t.Fatalf("Network.ScanIntervalSeconds = %d, want 30", got)
	}
}

// TestValidateNormalizesNetworkInterval checks Validate normalizes a
// non-positive scan interval to the 30s default when the collector is enabled.
func TestValidateNormalizesNetworkInterval(t *testing.T) {
	cfg := Default()
	cfg.Collectors.Network.Enabled = true
	cfg.Collectors.Network.ScanIntervalSeconds = 0
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() returned error for valid config: %v", err)
	}
	if got := cfg.Collectors.Network.ScanIntervalSeconds; got != 30 {
		t.Fatalf("Network.ScanIntervalSeconds = %d after Validate, want 30", got)
	}
}

// TestDefaultEnablesVulnscanCollector pins the vulnscan collector's shipped
// defaults: enabled with a coarse 900s (15m) baseline re-scan cadence.
func TestDefaultEnablesVulnscanCollector(t *testing.T) {
	cfg := Default()
	if !cfg.Collectors.Vulnscan.Enabled {
		t.Fatalf("Vulnscan.Enabled = false, want true")
	}
	if got := cfg.Collectors.Vulnscan.ScanIntervalSeconds; got != 900 {
		t.Fatalf("Vulnscan.ScanIntervalSeconds = %d, want 900", got)
	}
}

// TestValidateNormalizesVulnscanInterval checks Validate normalizes a
// non-positive scan interval to the 900s default when the collector is enabled.
func TestValidateNormalizesVulnscanInterval(t *testing.T) {
	cfg := Default()
	cfg.Collectors.Vulnscan.Enabled = true
	cfg.Collectors.Vulnscan.ScanIntervalSeconds = 0
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() returned error for valid config: %v", err)
	}
	if got := cfg.Collectors.Vulnscan.ScanIntervalSeconds; got != 900 {
		t.Fatalf("Vulnscan.ScanIntervalSeconds = %d after Validate, want 900", got)
	}
}

// TestDefaultEnablesPkgInventory pins the privacy-preserving package census:
// it is enabled, coarse-grained and hard-capped by default.
func TestDefaultEnablesPkgInventory(t *testing.T) {
	cfg := Default()
	if !cfg.Collectors.PkgInventory.Enabled {
		t.Fatal("PkgInventory.Enabled = false, want true")
	}
	if got := cfg.Collectors.PkgInventory.ScanIntervalSeconds; got != 21600 {
		t.Fatalf("PkgInventory.ScanIntervalSeconds = %d, want 21600", got)
	}
	if got := cfg.Collectors.PkgInventory.MaxPackages; got != 10000 {
		t.Fatalf("PkgInventory.MaxPackages = %d, want 10000", got)
	}
}

// TestValidateNormalizesPkgInventoryDefaults checks invalid tuning falls back
// to the bounded shipped cadence and package count.
func TestValidateNormalizesPkgInventoryDefaults(t *testing.T) {
	cfg := Default()
	cfg.Collectors.PkgInventory.ScanIntervalSeconds = 0
	cfg.Collectors.PkgInventory.MaxPackages = 0
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() returned error for valid config: %v", err)
	}
	if got := cfg.Collectors.PkgInventory.ScanIntervalSeconds; got != 21600 {
		t.Fatalf("PkgInventory.ScanIntervalSeconds = %d, want 21600", got)
	}
	if got := cfg.Collectors.PkgInventory.MaxPackages; got != 10000 {
		t.Fatalf("PkgInventory.MaxPackages = %d, want 10000", got)
	}
}

// TestDefaultEnablesPersistCollector pins the persist collector's shipped
// defaults: enabled with a 300s (5m) persistence-baseline re-scan cadence.
func TestDefaultEnablesPersistCollector(t *testing.T) {
	cfg := Default()
	if !cfg.Collectors.Persist.Enabled {
		t.Fatalf("Persist.Enabled = false, want true")
	}
	if got := cfg.Collectors.Persist.ScanIntervalSeconds; got != 300 {
		t.Fatalf("Persist.ScanIntervalSeconds = %d, want 300", got)
	}
}

// TestValidateNormalizesPersistInterval checks Validate normalizes a
// non-positive scan interval to the 300s default when the collector is enabled.
func TestValidateNormalizesPersistInterval(t *testing.T) {
	cfg := Default()
	cfg.Collectors.Persist.Enabled = true
	cfg.Collectors.Persist.ScanIntervalSeconds = 0
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() returned error for valid config: %v", err)
	}
	if got := cfg.Collectors.Persist.ScanIntervalSeconds; got != 300 {
		t.Fatalf("Persist.ScanIntervalSeconds = %d after Validate, want 300", got)
	}
}

func TestValidateRejectsUnsafePrivescRoots(t *testing.T) {
	for _, root := range []string{"relative", "/tmp/../etc", ""} {
		cfg := Default()
		cfg.Collectors.Privesc.Enabled = true
		cfg.Collectors.Privesc.Roots = []string{root}
		if err := cfg.Validate(); err == nil {
			t.Errorf("Validate accepted privesc root %q", root)
		}
	}
	cfg := Default()
	cfg.Collectors.Privesc.Enabled = true
	cfg.Collectors.Privesc.Roots = []string{"/tmp", "/usr"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate rejected canonical privesc roots: %v", err)
	}
}

// TestDefaultEnablesWordPressCollector pins the WordPress collector's shipped
// defaults: enabled, scanning the FIM web root on a coarse 600s (10m) cadence,
// capped at 64 installs per scan.
func TestDefaultEnablesWordPressCollector(t *testing.T) {
	cfg := Default()
	if !cfg.Collectors.WordPress.Enabled {
		t.Fatalf("WordPress.Enabled = false, want true")
	}
	if got := cfg.Collectors.WordPress.ScanIntervalSeconds; got != 600 {
		t.Fatalf("WordPress.ScanIntervalSeconds = %d, want 600", got)
	}
	if got := cfg.Collectors.WordPress.MaxSites; got != 64 {
		t.Fatalf("WordPress.MaxSites = %d, want 64", got)
	}
	if got := cfg.Collectors.WordPress.Roots; len(got) != 1 || got[0] != "/www/wwwroot" {
		t.Fatalf("WordPress.Roots = %v, want [/www/wwwroot]", got)
	}
	if !cfg.Collectors.WordPress.ChecksumEnabled || cfg.Collectors.WordPress.ChecksumManifestDir != "/opt/security-agent/core-manifests" {
		t.Fatalf("WordPress checksum defaults = enabled:%v dir:%q", cfg.Collectors.WordPress.ChecksumEnabled, cfg.Collectors.WordPress.ChecksumManifestDir)
	}
}

// TestValidateNormalizesWordPressDefaults checks Validate fills the WordPress
// interval, site cap and roots from non-positive/empty inputs when the collector
// is enabled.
func TestValidateNormalizesWordPressDefaults(t *testing.T) {
	cfg := Default()
	cfg.Collectors.WordPress.Enabled = true
	cfg.Collectors.WordPress.ScanIntervalSeconds = 0
	cfg.Collectors.WordPress.MaxSites = 0
	cfg.Collectors.WordPress.Roots = nil
	cfg.Collectors.WordPress.ChecksumEnabled = true
	cfg.Collectors.WordPress.ChecksumManifestDir = ""
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() returned error for valid config: %v", err)
	}
	if got := cfg.Collectors.WordPress.ScanIntervalSeconds; got != 600 {
		t.Fatalf("WordPress.ScanIntervalSeconds = %d after Validate, want 600", got)
	}
	if got := cfg.Collectors.WordPress.MaxSites; got != 64 {
		t.Fatalf("WordPress.MaxSites = %d after Validate, want 64", got)
	}
	if got := cfg.Collectors.WordPress.Roots; len(got) != 1 || got[0] != "/www/wwwroot" {
		t.Fatalf("WordPress.Roots = %v after Validate, want [/www/wwwroot]", got)
	}
	if cfg.Collectors.WordPress.ChecksumManifestDir != "/opt/security-agent/core-manifests" {
		t.Fatalf("WordPress.ChecksumManifestDir = %q after Validate", cfg.Collectors.WordPress.ChecksumManifestDir)
	}
}

// TestDefaultEnablesEyouCMSCollector pins the EyouCMS collector's shipped
// defaults: enabled, scanning the FIM web root on a coarse 600s (10m) cadence,
// capped at 64 installs per scan.
func TestDefaultEnablesEyouCMSCollector(t *testing.T) {
	cfg := Default()
	if !cfg.Collectors.EyouCMS.Enabled {
		t.Fatalf("EyouCMS.Enabled = false, want true")
	}
	if got := cfg.Collectors.EyouCMS.ScanIntervalSeconds; got != 600 {
		t.Fatalf("EyouCMS.ScanIntervalSeconds = %d, want 600", got)
	}
	if got := cfg.Collectors.EyouCMS.MaxSites; got != 64 {
		t.Fatalf("EyouCMS.MaxSites = %d, want 64", got)
	}
	if got := cfg.Collectors.EyouCMS.Roots; len(got) != 1 || got[0] != "/www/wwwroot" {
		t.Fatalf("EyouCMS.Roots = %v, want [/www/wwwroot]", got)
	}
	if !cfg.Collectors.EyouCMS.ChecksumEnabled || cfg.Collectors.EyouCMS.ChecksumManifestDir != "/opt/security-agent/core-manifests" {
		t.Fatalf("EyouCMS checksum defaults = enabled:%v dir:%q", cfg.Collectors.EyouCMS.ChecksumEnabled, cfg.Collectors.EyouCMS.ChecksumManifestDir)
	}
}

// TestValidateNormalizesEyouCMSDefaults checks Validate fills the EyouCMS
// interval, site cap and roots from non-positive/empty inputs when the collector
// is enabled.
func TestValidateNormalizesEyouCMSDefaults(t *testing.T) {
	cfg := Default()
	cfg.Collectors.EyouCMS.Enabled = true
	cfg.Collectors.EyouCMS.ScanIntervalSeconds = 0
	cfg.Collectors.EyouCMS.MaxSites = 0
	cfg.Collectors.EyouCMS.Roots = nil
	cfg.Collectors.EyouCMS.ChecksumEnabled = true
	cfg.Collectors.EyouCMS.ChecksumManifestDir = ""
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() returned error for valid config: %v", err)
	}
	if got := cfg.Collectors.EyouCMS.ScanIntervalSeconds; got != 600 {
		t.Fatalf("EyouCMS.ScanIntervalSeconds = %d after Validate, want 600", got)
	}
	if got := cfg.Collectors.EyouCMS.MaxSites; got != 64 {
		t.Fatalf("EyouCMS.MaxSites = %d after Validate, want 64", got)
	}
	if got := cfg.Collectors.EyouCMS.Roots; len(got) != 1 || got[0] != "/www/wwwroot" {
		t.Fatalf("EyouCMS.Roots = %v after Validate, want [/www/wwwroot]", got)
	}
	if cfg.Collectors.EyouCMS.ChecksumManifestDir != "/opt/security-agent/core-manifests" {
		t.Fatalf("EyouCMS.ChecksumManifestDir = %q after Validate", cfg.Collectors.EyouCMS.ChecksumManifestDir)
	}
}

// TestDefaultEnablesHoneypotCollector pins the honeypot collector's shipped
// defaults: enabled, watching the agent-owned decoy dir on a 60s cadence, with
// the write-path (Deploy) and the noisy atime read tripwire (WatchReads) both
// off by default, and a 256-decoy cap.
func TestDefaultEnablesHoneypotCollector(t *testing.T) {
	cfg := Default()
	if !cfg.Collectors.Honeypot.Enabled {
		t.Fatalf("Honeypot.Enabled = false, want true")
	}
	if got := cfg.Collectors.Honeypot.ScanIntervalSeconds; got != 60 {
		t.Fatalf("Honeypot.ScanIntervalSeconds = %d, want 60", got)
	}
	if got := cfg.Collectors.Honeypot.MaxDecoys; got != 256 {
		t.Fatalf("Honeypot.MaxDecoys = %d, want 256", got)
	}
	if got := cfg.Collectors.Honeypot.Dirs; len(got) != 1 || got[0] != "/opt/security-agent/honeypot" {
		t.Fatalf("Honeypot.Dirs = %v, want [/opt/security-agent/honeypot]", got)
	}
	if cfg.Collectors.Honeypot.Deploy {
		t.Fatalf("Honeypot.Deploy = true, want false (read-only by default)")
	}
	if cfg.Collectors.Honeypot.WatchReads {
		t.Fatalf("Honeypot.WatchReads = true, want false (atime noise off by default)")
	}
}

// TestValidateNormalizesHoneypotDefaults checks Validate fills the honeypot
// interval, decoy cap and dirs from non-positive/empty inputs when enabled.
func TestValidateNormalizesHoneypotDefaults(t *testing.T) {
	cfg := Default()
	cfg.Collectors.Honeypot.Enabled = true
	cfg.Collectors.Honeypot.ScanIntervalSeconds = 0
	cfg.Collectors.Honeypot.MaxDecoys = 0
	cfg.Collectors.Honeypot.Dirs = nil
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() returned error for valid config: %v", err)
	}
	if got := cfg.Collectors.Honeypot.ScanIntervalSeconds; got != 60 {
		t.Fatalf("Honeypot.ScanIntervalSeconds = %d after Validate, want 60", got)
	}
	if got := cfg.Collectors.Honeypot.MaxDecoys; got != 256 {
		t.Fatalf("Honeypot.MaxDecoys = %d after Validate, want 256", got)
	}
	if got := cfg.Collectors.Honeypot.Dirs; len(got) != 1 || got[0] != "/opt/security-agent/honeypot" {
		t.Fatalf("Honeypot.Dirs = %v after Validate, want [/opt/security-agent/honeypot]", got)
	}
}

// TestDefaultEnablesSiteguardCollector checks the shipped defaults turn the
// multi-site isolation posture collector on with the BaoTa vhost/web-root
// layout and the coarse 15-minute scan cadence.
func TestDefaultEnablesSiteguardCollector(t *testing.T) {
	cfg := Default()
	if !cfg.Collectors.Siteguard.Enabled {
		t.Fatalf("Siteguard.Enabled = false, want true")
	}
	if got := cfg.Collectors.Siteguard.ScanIntervalSeconds; got != 900 {
		t.Fatalf("Siteguard.ScanIntervalSeconds = %d, want 900", got)
	}
	if got := cfg.Collectors.Siteguard.MaxSites; got != 128 {
		t.Fatalf("Siteguard.MaxSites = %d, want 128", got)
	}
	if got := cfg.Collectors.Siteguard.NginxVhostDirs; len(got) != 1 || got[0] != "/www/server/panel/vhost/nginx" {
		t.Fatalf("Siteguard.NginxVhostDirs = %v, want [/www/server/panel/vhost/nginx]", got)
	}
	if got := cfg.Collectors.Siteguard.ApacheVhostDirs; len(got) != 1 || got[0] != "/www/server/panel/vhost/apache" {
		t.Fatalf("Siteguard.ApacheVhostDirs = %v, want [/www/server/panel/vhost/apache]", got)
	}
	if got := cfg.Collectors.Siteguard.Roots; len(got) != 1 || got[0] != "/www/wwwroot" {
		t.Fatalf("Siteguard.Roots = %v, want [/www/wwwroot]", got)
	}
}

// TestValidateNormalizesSiteguardDefaults checks Validate fills the siteguard
// interval, site cap and the three directory slices from non-positive/empty
// inputs when the collector is enabled.
func TestValidateNormalizesSiteguardDefaults(t *testing.T) {
	cfg := Default()
	cfg.Collectors.Siteguard.Enabled = true
	cfg.Collectors.Siteguard.ScanIntervalSeconds = 0
	cfg.Collectors.Siteguard.MaxSites = 0
	cfg.Collectors.Siteguard.NginxVhostDirs = nil
	cfg.Collectors.Siteguard.ApacheVhostDirs = nil
	cfg.Collectors.Siteguard.Roots = nil
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() returned error for valid config: %v", err)
	}
	if got := cfg.Collectors.Siteguard.ScanIntervalSeconds; got != 900 {
		t.Fatalf("Siteguard.ScanIntervalSeconds = %d after Validate, want 900", got)
	}
	if got := cfg.Collectors.Siteguard.MaxSites; got != 128 {
		t.Fatalf("Siteguard.MaxSites = %d after Validate, want 128", got)
	}
	if got := cfg.Collectors.Siteguard.NginxVhostDirs; len(got) != 1 || got[0] != "/www/server/panel/vhost/nginx" {
		t.Fatalf("Siteguard.NginxVhostDirs = %v after Validate, want [/www/server/panel/vhost/nginx]", got)
	}
	if got := cfg.Collectors.Siteguard.ApacheVhostDirs; len(got) != 1 || got[0] != "/www/server/panel/vhost/apache" {
		t.Fatalf("Siteguard.ApacheVhostDirs = %v after Validate, want [/www/server/panel/vhost/apache]", got)
	}
	if got := cfg.Collectors.Siteguard.Roots; len(got) != 1 || got[0] != "/www/wwwroot" {
		t.Fatalf("Siteguard.Roots = %v after Validate, want [/www/wwwroot]", got)
	}
}

func TestValidateRejectsOversizedSiteguardCensus(t *testing.T) {
	cfg := Default()
	cfg.Collectors.Siteguard.Enabled = true
	cfg.Collectors.Siteguard.MaxSites = 129
	if err := cfg.Validate(); err == nil {
		t.Fatal("Validate() accepted siteguard.max_sites above the shared hard limit")
	}
}

func TestCMSDBAuditConfigBoundary(t *testing.T) {
	cfg := Default()
	if cfg.Collectors.CMSDBAudit.Enabled {
		t.Fatal("CMS DB audit must remain explicit opt-in")
	}
	cfg.Collectors.CMSDBAudit.Enabled = true
	cfg.Collectors.CMSDBAudit.ScanIntervalSeconds = 0
	cfg.Collectors.CMSDBAudit.MaxTargets = 0
	cfg.Collectors.CMSDBAudit.CredentialFiles = []string{"/etc/security-agent/cms-db/site.json"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
	if cfg.Collectors.CMSDBAudit.ScanIntervalSeconds != 900 || cfg.Collectors.CMSDBAudit.MaxTargets != 64 {
		t.Fatalf("CMS DB defaults = %+v", cfg.Collectors.CMSDBAudit)
	}

	bad := []CMSDBAuditConfig{
		{Enabled: true},
		{Enabled: true, MaxTargets: 65, CredentialFiles: []string{"/etc/security-agent/cms-db/site.json"}},
		{Enabled: true, MaxTargets: 64, CredentialFiles: []string{"relative.json"}},
		{Enabled: true, MaxTargets: 64, CredentialFiles: []string{"/etc/a.json", "/etc/a.json"}},
	}
	for i, value := range bad {
		candidate := Default()
		candidate.Collectors.CMSDBAudit = value
		if err := candidate.Validate(); err == nil {
			t.Fatalf("bad CMS DB config %d accepted", i)
		}
	}
}

// TestValidateDefaultConfigOK asserts the shipped defaults are a valid config.
func TestValidateDefaultConfigOK(t *testing.T) {
	if err := Default().Validate(); err != nil {
		t.Fatalf("Validate() on Default() returned error: %v", err)
	}
}
