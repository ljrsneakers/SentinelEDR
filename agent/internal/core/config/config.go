// Package config loads, validates and hot-reloads the agent configuration.
package config

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/sentineledr/agent/internal/core/transport"
	"gopkg.in/yaml.v3"
)

type Config struct {
	Agent      AgentConfig      `yaml:"agent"`
	Center     CenterConfig     `yaml:"center"`
	Collectors CollectorsConfig `yaml:"collectors"`
	Detect     DetectConfig     `yaml:"detect"`
	Response   ResponseConfig   `yaml:"response"`
	// HostResponse is intentionally absent from ManagedConfig. These fields
	// grant destructive local authority and may only come from the startup YAML.
	HostResponse HostResponseConfig `yaml:"host_response"`
}

type AgentConfig struct {
	DataDir string    `yaml:"data_dir"`
	Log     LogConfig `yaml:"log"`
}

type LogConfig struct {
	Dir        string `yaml:"dir"`
	Level      string `yaml:"level"`
	MaxSizeMB  int    `yaml:"max_size_mb"`
	MaxBackups int    `yaml:"max_backups"`
	MaxAgeDays int    `yaml:"max_age_days"`
	Console    bool   `yaml:"console"`
}

type CenterConfig struct {
	Endpoint    string    `yaml:"endpoint"`
	EnrollToken string    `yaml:"enroll_token"`
	TLS         TLSConfig `yaml:"tls"`

	// Offline buffer + shipping tuning.
	BufferPath           string `yaml:"buffer_path"`
	BufferMaxEntries     int    `yaml:"buffer_max_entries"`
	BatchSize            int    `yaml:"batch_size"`
	FlushIntervalSeconds int    `yaml:"flush_interval_seconds"`

	// Liveness heartbeat cadence. The agent POSTs /api/v1/heartbeat every
	// interval so the dashboard shows it online even when its collectors are
	// quiet. 0 => default (30s). The center marks an agent stale after it misses
	// several beats (offline sweep is a center-side concern).
	HeartbeatIntervalSeconds int `yaml:"heartbeat_interval_seconds"`
}

type TLSConfig struct {
	CA   string `yaml:"ca"`
	Cert string `yaml:"cert"`
	Key  string `yaml:"key"`
}

type CollectorsConfig struct {
	SSH          SSHConfig          `yaml:"ssh"`
	FIM          FIMConfig          `yaml:"fim"`
	WebLog       WebLogConfig       `yaml:"weblog"`
	Process      ProcessConfig      `yaml:"process"`
	Network      NetworkConfig      `yaml:"network"`
	Vulnscan     VulnscanConfig     `yaml:"vulnscan"`
	PkgInventory PkgInventoryConfig `yaml:"pkginventory"`
	Persist      PersistConfig      `yaml:"persist"`
	WordPress    WordPressConfig    `yaml:"wordpress"`
	EyouCMS      EyouCMSConfig      `yaml:"eyoucms"`
	CMSDBAudit   CMSDBAuditConfig   `yaml:"cms_db_audit"`
	Honeypot     HoneypotConfig     `yaml:"honeypot"`
	Siteguard    SiteguardConfig    `yaml:"siteguard"`
	Privesc      PrivescConfig      `yaml:"privesc"`
	SSHKeys      SSHKeysConfig      `yaml:"sshkeys"`
}

type SSHConfig struct {
	Enabled       bool     `yaml:"enabled"`
	AuthLog       string   `yaml:"auth_log"`
	WindowSeconds int      `yaml:"window_seconds"`
	MaxFailures   int      `yaml:"max_failures"`
	Whitelist     []string `yaml:"whitelist"`
}

type FIMConfig struct {
	Enabled             bool           `yaml:"enabled"`
	Paths               []string       `yaml:"paths"`
	Extensions          []string       `yaml:"extensions"`
	ScanIntervalSeconds int            `yaml:"scan_interval_seconds"` // periodic rehash interval (default 30)
	BaselinePath        string         `yaml:"baseline_path"`         // bbolt file; empty => in-memory only
	MaxFileSizeMB       int            `yaml:"max_file_size_mb"`      // skip hashing files larger than this (default 16)
	RealtimeEnabled     bool           `yaml:"realtime_enabled"`      // Linux inotify wakeups; periodic scan remains authoritative
	RealtimeMaxWatches  int            `yaml:"realtime_max_watches"`  // watched directories; default 16384, hard max 65536
	Webshell            WebshellConfig `yaml:"webshell"`              // content webshell scan of sensitive files
}

// WebshellConfig controls the content webshell scanner run over sensitive files
// (.php, .phtml, ...) as they are created or modified. It rides on the FIM
// collector, which already knows when a sensitive file changed, and emits a
// separate webshell event correlated to the integrity event by file path.
type WebshellConfig struct {
	Enabled      bool  `yaml:"enabled"`
	MaxFileBytes int64 `yaml:"max_file_bytes"` // cap on bytes read per file for scanning; 0 => default (2 MiB)
}

// WebLogConfig controls the nginx/apache access-log collector.
type WebLogConfig struct {
	Enabled    bool              `yaml:"enabled"`
	AccessLogs []string          `yaml:"access_logs"` // per-site access.log paths (combined format)
	SiteByLog  map[string]string `yaml:"site_by_log"` // optional access.log path -> site ID or unique domain
}

// ProcessConfig controls the process-security collector.
type ProcessConfig struct {
	Enabled             bool `yaml:"enabled"`
	ScanIntervalSeconds int  `yaml:"scan_interval_seconds"`
	// RecordingEnabled emits metadata-only recording frames for suspicious
	// process detections. It never captures argv, environment, PTY input/output,
	// memory, or file contents and remains opt-in by default.
	RecordingEnabled bool `yaml:"recording_enabled"`
}

// NetworkConfig controls the network-security collector. It snapshots
// /proc/net sockets and flags C2 / cryptomining / reverse-shell / backdoor
// connections.
type NetworkConfig struct {
	Enabled             bool `yaml:"enabled"`
	ScanIntervalSeconds int  `yaml:"scan_interval_seconds"`
}

// VulnscanConfig controls the security-baseline / misconfiguration scanner. It
// periodically reads service configs (SSH, Redis, MySQL) and stats sensitive
// files, flagging weaknesses like a passwordless exposed Redis, an SSH daemon
// permitting root/empty-password login, or a world-readable /etc/shadow. The
// cadence is coarse (a baseline is slow-moving), so it defaults to 15 minutes.
type VulnscanConfig struct {
	Enabled             bool `yaml:"enabled"`
	ScanIntervalSeconds int  `yaml:"scan_interval_seconds"`
}

// PkgInventoryConfig controls the bounded distribution source-package census
// used by Center's local OSV matcher. Debian-family hosts are parsed directly;
// RPM-family hosts use a fixed unprivileged rpm query. It never contacts an
// external service. A coarse six-hour cadence plus changed-only emission keeps
// telemetry bounded.
type PkgInventoryConfig struct {
	Enabled             bool `yaml:"enabled"`
	ScanIntervalSeconds int  `yaml:"scan_interval_seconds"`
	MaxPackages         int  `yaml:"max_packages"`
}

// PersistConfig controls the host persistence / backdoor baseline collector. It
// periodically reads the classic persistence config files (rogue UID-0 accounts,
// an /etc/ld.so.preload rootkit hook, a cron/systemd job or rc.local/profile.d
// line that curls a payload into a shell) and emits one integrity event per
// newly-found mechanism. It is a cheap handful of file reads, so a 5-minute
// cadence is a fine safety net beside FIM's near-real-time watching.
type PersistConfig struct {
	Enabled             bool `yaml:"enabled"`
	ScanIntervalSeconds int  `yaml:"scan_interval_seconds"`
}

// WordPressConfig controls the WordPress-aware security collector. It discovers
// WordPress installs under the configured web roots and inspects the places a
// WordPress compromise lives — a PHP shell in wp-content/uploads, injected code
// in a core loader, a stealth mu-plugin / drop-in backdoor, a hidden-admin
// injection in a theme's functions.php, a leaked wp-config.php backup — emitting
// one integrity event per newly-found problem. It adds WordPress-structure
// awareness on top of FIM's generic content scanning of the same web roots, so it
// shares FIM's default root but scans on a coarse cadence (a WP layout is
// slow-moving); 0 => default (600s). Roots empty => the FIM default web root.
type WordPressConfig struct {
	Enabled             bool     `yaml:"enabled"`
	Roots               []string `yaml:"roots"`                 // web roots to scan for installs; empty => {"/www/wwwroot"}
	ScanIntervalSeconds int      `yaml:"scan_interval_seconds"` // re-scan cadence (default 600)
	MaxSites            int      `yaml:"max_sites"`             // cap installs inspected per scan (default 64)
	ChecksumEnabled     bool     `yaml:"checksum_enabled"`
	ChecksumManifestDir string   `yaml:"checksum_manifest_dir"`
}

// EyouCMSConfig controls the EyouCMS-aware security collector. EyouCMS (易优CMS) is
// a ThinkPHP5-based PHP CMS common on BaoTa (宝塔) hosts. The collector discovers
// EyouCMS installs under the configured web roots and inspects the places an
// EyouCMS/ThinkPHP compromise lives — a PHP shell in uploads/, injected code in the
// known-clean core/ framework, a hand-planted executable in the data/runtime cache,
// a backdoored weapp/ plugin, injected code in an auto-loaded application hook, a
// leaked or injected application/database.php credentials file, an exposed SQL dump
// under data/ — emitting one integrity event per newly-found problem. Like the
// WordPress collector it adds CMS-structure awareness on top of FIM's generic
// content scanning of the same web roots, sharing FIM's default root but scanning
// on a coarse cadence (an install layout is slow-moving); 0 => default (600s).
// Roots empty => the FIM default web root.
type EyouCMSConfig struct {
	Enabled             bool     `yaml:"enabled"`
	Roots               []string `yaml:"roots"`                 // web roots to scan for installs; empty => {"/www/wwwroot"}
	ScanIntervalSeconds int      `yaml:"scan_interval_seconds"` // re-scan cadence (default 600)
	MaxSites            int      `yaml:"max_sites"`             // cap installs inspected per scan (default 64)
	ChecksumEnabled     bool     `yaml:"checksum_enabled"`
	ChecksumManifestDir string   `yaml:"checksum_manifest_dir"`
}

// CMSDBAuditConfig controls the explicitly opted-in, read-only CMS database
// audit. Credentials never live in YAML: each entry points at one root-owned
// 0600 JSON descriptor that is opened without following symlinks. The v1
// production boundary connects only through a local MySQL/MariaDB Unix socket.
type CMSDBAuditConfig struct {
	Enabled             bool     `yaml:"enabled"`
	ScanIntervalSeconds int      `yaml:"scan_interval_seconds"`
	MaxTargets          int      `yaml:"max_targets"`
	CredentialFiles     []string `yaml:"credential_files"`
}

// HoneypotConfig controls the decoy tripwire collector. It watches one or more
// dedicated honeypot directories whose files are treated as decoys — a .env with
// database credentials, a wp-config backup, a SQL dump — that no real service
// references, so any access is suspicious. On each tick it re-stat(2)s every
// decoy (the content is never read) and emits a honeypot event per tripwire: a
// decoy modified (write), deleted, an unexpected file dropped in the dir (new),
// and, when WatchReads is on, a decoy merely read (atime advanced). The one
// sanctioned write path is the opt-in Deploy step, which idempotently plants the
// built-in decoy templates into Dirs (O_EXCL — never overwrites, never touches
// anything outside Dirs). Deploy defaults off (strictly read-only); operators
// may instead hand-place decoys. Dirs empty => the agent-owned honeypot dir.
type HoneypotConfig struct {
	Enabled             bool     `yaml:"enabled"`
	Dirs                []string `yaml:"dirs"`                  // honeypot directories; empty => {"/opt/security-agent/honeypot"}
	ScanIntervalSeconds int      `yaml:"scan_interval_seconds"` // re-stat cadence (default 60)
	BaselinePath        string   `yaml:"baseline_path"`         // JSON baseline file; empty => in-memory only
	Deploy              bool     `yaml:"deploy"`                // plant built-in decoys into Dirs (idempotent, O_EXCL); default false
	WatchReads          bool     `yaml:"watch_reads"`           // enable atime-based read tripwire; default false (relatime/backup noise)
	MaxDecoys           int      `yaml:"max_decoys"`            // cap decoys tracked per scan (default 256)
}

// SiteguardConfig controls the multi-site isolation posture collector. On a
// BaoTa (宝塔) / nginx / apache box that hosts many tenant sites, it discovers
// the sites (by parsing the per-site vhost configs and, as a fallback, the
// immediate subdirectories of the web roots) and audits the filesystem isolation
// between them — a shared or nested document root, a world-writable web root, a
// doc root owned by root, no per-site system-user separation, a symlink from one
// site into another — emitting one vuln event per weakness. It is a coarse,
// slow-moving baseline (a site/ownership layout rarely changes), so it defaults
// to a 15-minute cadence. Dirs empty => the BaoTa defaults; Roots empty =>
// {"/www/wwwroot"}.
type SiteguardConfig struct {
	Enabled             bool     `yaml:"enabled"`
	NginxVhostDirs      []string `yaml:"nginx_vhost_dirs"`      // per-site nginx .conf dirs; empty => {"/www/server/panel/vhost/nginx"}
	ApacheVhostDirs     []string `yaml:"apache_vhost_dirs"`     // per-site apache .conf dirs; empty => {"/www/server/panel/vhost/apache"}
	Roots               []string `yaml:"roots"`                 // web roots for fallback docroot discovery; empty => {"/www/wwwroot"}
	ScanIntervalSeconds int      `yaml:"scan_interval_seconds"` // re-scan cadence (default 900)
	MaxSites            int      `yaml:"max_sites"`             // cap sites tracked per scan (default 128)
}

// PrivescConfig controls the privilege-surface baseline collector. It periodically
// walks a set of roots (read-only, bounded) enumerating the programs that can raise
// privilege — setuid/setgid binaries, files carrying Linux capabilities (the
// security.capability xattr), and explicit high-risk passwordless root sudo grants —
// and emits one vuln event per weakness. The surface is slow-moving, so the cadence is coarse
// (default 900s). Roots empty => a focused default set (/usr, /bin, /sbin, /opt,
// /etc, /tmp, /var/tmp, /dev/shm, /root, /home, web roots).
type PrivescConfig struct {
	Enabled             bool     `yaml:"enabled"`
	Roots               []string `yaml:"roots"`                 // dirs to enumerate; empty => collector defaults
	ScanIntervalSeconds int      `yaml:"scan_interval_seconds"` // re-scan cadence (default 900)
	MaxEntries          int      `yaml:"max_entries"`           // cap filesystem entries visited per scan (default 200000)
}

// SSHKeysConfig controls the SSH authorized_keys + PAM residency baseline
// collector. It periodically reads every user's authorized_keys (flagging keys
// on no-login system accounts, forced-command shells and world/group-writable
// key files) and the /etc/pam.d module stack (flagging pam_exec.so scripts,
// unknown .so modules and modules loaded from untrusted paths), emitting one
// integrity event per newly-found persistence mechanism. Raw key material is
// redacted (type + fingerprint + comment only) before it reaches an event. It
// is a cheap handful of file reads, so a 10-minute cadence is a fine safety net
// beside FIM's near-real-time watching of these same files. The filesystem root
// is injected only in tests (defaults to "/"), matching the persist/vulnscan
// collectors, so it is not exposed via YAML.
type SSHKeysConfig struct {
	Enabled             bool `yaml:"enabled"`
	ScanIntervalSeconds int  `yaml:"scan_interval_seconds"` // re-scan cadence (default 600)
}

// DetectConfig groups the event-driven detectors that run on top of the
// collectors' output (they consume the unified event stream rather than the
// host directly). Room is left here for future cross-signal detectors.
type DetectConfig struct {
	Correlate CorrelateConfig `yaml:"correlate"`
}

// CorrelateConfig controls the post-login high-risk-command correlator (M1.4).
// It watches for an SSH accepted login followed, within window_seconds, by a
// high-risk process (score >= min_score) running as the same user's UID, and
// emits one synthetic correlation event per chain. block auto-firewalls the
// login source IP, but only for a *critical* chain and only when true (default
// off, so a legitimate admin session is never blocked on a false positive).
type CorrelateConfig struct {
	Enabled       bool `yaml:"enabled"`
	WindowSeconds int  `yaml:"window_seconds"` // login->command window (default 300)
	MinScore      int  `yaml:"min_score"`      // min process score treated as high-risk (default 65)
	Block         bool `yaml:"block"`          // recommend block_ip on a critical chain (default false)
}

type ResponseConfig struct {
	AutoBlock       bool     `yaml:"auto_block"`
	BlockMethod     string   `yaml:"block_method"`      // iptables | nftables
	BlockTTLSeconds int      `yaml:"block_ttl_seconds"` // 0 = permanent
	MaxActiveBlocks int      `yaml:"max_active_blocks"` // bounded host-firewall working set
	Whitelist       []string `yaml:"whitelist"`         // IPs/CIDRs never blocked
}

// HostResponseConfig controls production host actions. It is local-only and
// default-off. Process authority is restricted to exact cgroup-v2 paths; the
// acceptance-only descendant mode is never selected from configuration.
type HostResponseConfig struct {
	FileQuarantineEnabled        bool     `yaml:"file_quarantine_enabled"`
	FileRestoreEnabled           bool     `yaml:"file_restore_enabled"`
	QuarantineRetentionEnabled   bool     `yaml:"quarantine_retention_enabled"`
	QuarantineRetentionDays      int      `yaml:"quarantine_retention_days"`
	RetentionScanIntervalSeconds int      `yaml:"retention_scan_interval_seconds"`
	RetentionBatchSize           int      `yaml:"retention_batch_size"`
	RetentionEvidenceHoldIDs     []string `yaml:"retention_evidence_hold_ids"`
	AllowedRoots                 []string `yaml:"allowed_roots"`
	VaultDir                     string   `yaml:"vault_dir"`
	MasterKeyFile                string   `yaml:"master_key_file"`
	PreviousMasterKeyFile        string   `yaml:"previous_master_key_file"`
	MaxFileSizeMB                int      `yaml:"max_file_size_mb"`
	ProcessTerminationEnabled    bool     `yaml:"process_termination_enabled"`
	AllowedProcessCgroups        []string `yaml:"allowed_process_cgroups"`
	ProtectedProcessCgroups      []string `yaml:"protected_process_cgroups"`
	ProcessStateDir              string   `yaml:"process_state_dir"`
	ProcessProcRoot              string   `yaml:"process_proc_root"`
	ProcessCgroupRoot            string   `yaml:"process_cgroup_root"`
	ProcessGraceSeconds          int      `yaml:"process_grace_seconds"`
	AllowRootProcessTermination  bool     `yaml:"allow_root_process_termination"`
	AllowProcessKillEscalation   bool     `yaml:"allow_process_kill_escalation"`
}

const maxConfigDurationSeconds = int64(9223372036) // floor(MaxInt64 / time.Second)

const (
	defaultMaxActiveBlocks = 16_384
	hardMaxActiveBlocks    = 65_536
	// Keep these production config limits aligned with the defensive package
	// limits in core/buffer and core/shipper.
	hardBufferMaxEntries = 1_000_000
	hardShipperBatchSize = 1_024
	// 与 collector/siteguard.maxSupportedSites 及 Center MaxSiteCensusRecords 手工同步。
	hardSiteguardMaxSites = 128
)

// Default returns a config populated with production-sane defaults. Values
// present in the YAML file override these.
func Default() *Config {
	return &Config{
		Agent: AgentConfig{
			DataDir: "/opt/security-agent/data",
			Log: LogConfig{
				Dir: "/opt/security-agent/logs", Level: "info",
				MaxSizeMB: 50, MaxBackups: 7, MaxAgeDays: 30, Console: false,
			},
		},
		Center: CenterConfig{
			TLS: TLSConfig{
				CA:   "/opt/security-agent/certs/ca.crt",
				Cert: "/opt/security-agent/certs/agent.crt",
				Key:  "/opt/security-agent/certs/agent.key",
			},
			BufferPath:               "/opt/security-agent/data/buffer.db",
			BufferMaxEntries:         200_000,
			BatchSize:                256,
			FlushIntervalSeconds:     2,
			HeartbeatIntervalSeconds: 30,
		},
		Collectors: CollectorsConfig{
			SSH: SSHConfig{
				Enabled: true, AuthLog: "/var/log/auth.log",
				WindowSeconds: 300, MaxFailures: 10,
				Whitelist: []string{"127.0.0.1", "::1"},
			},
			FIM: FIMConfig{
				Enabled: true,
				Paths:   []string{"/www/wwwroot"},
				Extensions: []string{
					".php", ".php5", ".phtml", ".phar", ".htaccess",
				},
				ScanIntervalSeconds: 30,
				BaselinePath:        "/opt/security-agent/data/fim-baseline.db",
				MaxFileSizeMB:       16,
				RealtimeEnabled:     false,
				RealtimeMaxWatches:  16_384,
				Webshell: WebshellConfig{
					Enabled:      true,
					MaxFileBytes: 2 << 20,
				},
			},
			// Disabled by default: access-log paths are install-specific (per-vhost),
			// so operators opt in and list them explicitly.
			WebLog: WebLogConfig{
				Enabled:    false,
				AccessLogs: nil,
			},
			Process: ProcessConfig{
				Enabled:             true,
				ScanIntervalSeconds: 15,
				RecordingEnabled:    false,
			},
			Network: NetworkConfig{
				Enabled:             true,
				ScanIntervalSeconds: 30,
			},
			Vulnscan: VulnscanConfig{
				Enabled:             true,
				ScanIntervalSeconds: 900,
			},
			PkgInventory: PkgInventoryConfig{
				Enabled:             true,
				ScanIntervalSeconds: 21600,
				MaxPackages:         10000,
			},
			Persist: PersistConfig{
				Enabled:             true,
				ScanIntervalSeconds: 300,
			},
			WordPress: WordPressConfig{
				Enabled:             true,
				Roots:               []string{"/www/wwwroot"},
				ScanIntervalSeconds: 600,
				MaxSites:            64,
				ChecksumEnabled:     true,
				ChecksumManifestDir: "/opt/security-agent/core-manifests",
			},
			EyouCMS: EyouCMSConfig{
				Enabled:             true,
				Roots:               []string{"/www/wwwroot"},
				ScanIntervalSeconds: 600,
				MaxSites:            64,
				ChecksumEnabled:     true,
				ChecksumManifestDir: "/opt/security-agent/core-manifests",
			},
			CMSDBAudit: CMSDBAuditConfig{
				Enabled:             false,
				ScanIntervalSeconds: 900,
				MaxTargets:          64,
			},
			Honeypot: HoneypotConfig{
				Enabled:             true,
				Dirs:                []string{"/opt/security-agent/honeypot"},
				ScanIntervalSeconds: 60,
				BaselinePath:        "/opt/security-agent/data/honeypot-baseline.json",
				Deploy:              false,
				WatchReads:          false,
				MaxDecoys:           256,
			},
			Siteguard: SiteguardConfig{
				Enabled:             true,
				NginxVhostDirs:      []string{"/www/server/panel/vhost/nginx"},
				ApacheVhostDirs:     []string{"/www/server/panel/vhost/apache"},
				Roots:               []string{"/www/wwwroot"},
				ScanIntervalSeconds: 900,
				MaxSites:            128,
			},
			Privesc: PrivescConfig{
				Enabled:             true,
				ScanIntervalSeconds: 900,
				MaxEntries:          200000,
				// Roots left nil => the collector's built-in default root set.
			},
			SSHKeys: SSHKeysConfig{
				Enabled:             true,
				ScanIntervalSeconds: 600,
			},
		},
		Detect: DetectConfig{
			Correlate: CorrelateConfig{
				Enabled:       true,
				WindowSeconds: 300,
				MinScore:      65,
				Block:         false,
			},
		},
		Response: ResponseConfig{
			AutoBlock:       false,
			BlockMethod:     "iptables",
			BlockTTLSeconds: 86400, // auto-unblock after 24h
			MaxActiveBlocks: defaultMaxActiveBlocks,
			Whitelist:       []string{"127.0.0.1", "::1"},
		},
		HostResponse: HostResponseConfig{
			FileQuarantineEnabled:        false,
			FileRestoreEnabled:           false,
			QuarantineRetentionEnabled:   false,
			QuarantineRetentionDays:      30,
			RetentionScanIntervalSeconds: 21600,
			RetentionBatchSize:           64,
			RetentionEvidenceHoldIDs:     nil,
			AllowedRoots:                 nil,
			VaultDir:                     "/opt/security-agent/quarantine",
			MasterKeyFile:                "/opt/security-agent/certs/quarantine-master.key",
			PreviousMasterKeyFile:        "",
			MaxFileSizeMB:                16,
			ProcessTerminationEnabled:    false,
			AllowedProcessCgroups:        nil,
			ProtectedProcessCgroups:      nil,
			ProcessStateDir:              "/opt/security-agent/data/host-response-process",
			ProcessProcRoot:              "/proc",
			ProcessCgroupRoot:            "/sys/fs/cgroup",
			ProcessGraceSeconds:          5,
			AllowRootProcessTermination:  false,
			AllowProcessKillEscalation:   false,
		},
	}
}

// Load reads, parses and validates the config at path.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	return Parse(b)
}

// Parse parses and validates config bytes exactly as Load does once the file
// has been read. It lets callers that must bound or anchor the read themselves
// (the offline config-tool) reuse the identical decode and validation path
// without Load's unbounded, symlink-following os.ReadFile.
func Parse(b []byte) (*Config, error) {
	cfg := Default()
	if err := yaml.Unmarshal(b, cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Validate checks invariants and fills in per-field fallbacks.
func (c *Config) Validate() error {
	if err := validateDurationSeconds(c); err != nil {
		return err
	}
	if c.Collectors.SSH.Enabled {
		if !protectedAbsoluteFile(c.Collectors.SSH.AuthLog) {
			return fmt.Errorf("collectors.ssh.auth_log must be a canonical absolute file path")
		}
		if c.Collectors.SSH.MaxFailures <= 0 {
			c.Collectors.SSH.MaxFailures = 10
		}
		if c.Collectors.SSH.WindowSeconds <= 0 {
			c.Collectors.SSH.WindowSeconds = 300
		}
	}
	if c.Collectors.FIM.Enabled {
		if len(c.Collectors.FIM.Paths) == 0 {
			return fmt.Errorf("collectors.fim.paths must list at least one directory when fim is enabled")
		}
		for _, root := range c.Collectors.FIM.Paths {
			if !canonicalAbsolutePath(root) {
				return fmt.Errorf("collectors.fim.paths must contain canonical absolute directories")
			}
		}
		if c.Collectors.FIM.ScanIntervalSeconds <= 0 {
			c.Collectors.FIM.ScanIntervalSeconds = 30
		}
		if c.Collectors.FIM.MaxFileSizeMB <= 0 {
			c.Collectors.FIM.MaxFileSizeMB = 16
		}
		if c.Collectors.FIM.RealtimeMaxWatches <= 0 {
			c.Collectors.FIM.RealtimeMaxWatches = 16_384
		}
		if c.Collectors.FIM.RealtimeMaxWatches > 65_536 {
			return fmt.Errorf("collectors.fim.realtime_max_watches exceeds its safety boundary")
		}
		if c.Collectors.FIM.Webshell.Enabled && c.Collectors.FIM.Webshell.MaxFileBytes <= 0 {
			c.Collectors.FIM.Webshell.MaxFileBytes = 2 << 20
		}
	}
	if c.Collectors.WebLog.Enabled && len(c.Collectors.WebLog.AccessLogs) == 0 {
		return fmt.Errorf("collectors.weblog.access_logs must list at least one log when weblog is enabled")
	}
	if c.Collectors.Process.Enabled && c.Collectors.Process.ScanIntervalSeconds <= 0 {
		c.Collectors.Process.ScanIntervalSeconds = 15
	}
	if c.Collectors.Network.Enabled && c.Collectors.Network.ScanIntervalSeconds <= 0 {
		c.Collectors.Network.ScanIntervalSeconds = 30
	}
	if c.Collectors.Vulnscan.Enabled && c.Collectors.Vulnscan.ScanIntervalSeconds <= 0 {
		c.Collectors.Vulnscan.ScanIntervalSeconds = 900
	}
	if c.Collectors.PkgInventory.Enabled {
		if c.Collectors.PkgInventory.ScanIntervalSeconds <= 0 {
			c.Collectors.PkgInventory.ScanIntervalSeconds = 21600
		}
		if c.Collectors.PkgInventory.MaxPackages <= 0 {
			c.Collectors.PkgInventory.MaxPackages = 10000
		}
	}
	if c.Collectors.Persist.Enabled && c.Collectors.Persist.ScanIntervalSeconds <= 0 {
		c.Collectors.Persist.ScanIntervalSeconds = 300
	}
	if c.Collectors.WordPress.Enabled {
		if c.Collectors.WordPress.ScanIntervalSeconds <= 0 {
			c.Collectors.WordPress.ScanIntervalSeconds = 600
		}
		if c.Collectors.WordPress.MaxSites <= 0 {
			c.Collectors.WordPress.MaxSites = 64
		}
		if len(c.Collectors.WordPress.Roots) == 0 {
			c.Collectors.WordPress.Roots = []string{"/www/wwwroot"}
		}
		if c.Collectors.WordPress.ChecksumEnabled && c.Collectors.WordPress.ChecksumManifestDir == "" {
			c.Collectors.WordPress.ChecksumManifestDir = "/opt/security-agent/core-manifests"
		}
	}
	if c.Collectors.EyouCMS.Enabled {
		if c.Collectors.EyouCMS.ScanIntervalSeconds <= 0 {
			c.Collectors.EyouCMS.ScanIntervalSeconds = 600
		}
		if c.Collectors.EyouCMS.MaxSites <= 0 {
			c.Collectors.EyouCMS.MaxSites = 64
		}
		if len(c.Collectors.EyouCMS.Roots) == 0 {
			c.Collectors.EyouCMS.Roots = []string{"/www/wwwroot"}
		}
		if c.Collectors.EyouCMS.ChecksumEnabled && c.Collectors.EyouCMS.ChecksumManifestDir == "" {
			c.Collectors.EyouCMS.ChecksumManifestDir = "/opt/security-agent/core-manifests"
		}
	}
	if c.Collectors.CMSDBAudit.Enabled {
		if c.Collectors.CMSDBAudit.ScanIntervalSeconds <= 0 {
			c.Collectors.CMSDBAudit.ScanIntervalSeconds = 900
		}
		if c.Collectors.CMSDBAudit.MaxTargets <= 0 {
			c.Collectors.CMSDBAudit.MaxTargets = 64
		}
		if c.Collectors.CMSDBAudit.MaxTargets > 64 || len(c.Collectors.CMSDBAudit.CredentialFiles) == 0 ||
			len(c.Collectors.CMSDBAudit.CredentialFiles) > c.Collectors.CMSDBAudit.MaxTargets {
			return errors.New("collectors.cms_db_audit target count exceeds its safety boundary")
		}
		seenCredentialFiles := make(map[string]struct{}, len(c.Collectors.CMSDBAudit.CredentialFiles))
		for _, credentialFile := range c.Collectors.CMSDBAudit.CredentialFiles {
			if !protectedAbsoluteFile(credentialFile) {
				return errors.New("collectors.cms_db_audit.credential_files must contain canonical absolute files")
			}
			if _, duplicate := seenCredentialFiles[credentialFile]; duplicate {
				return errors.New("collectors.cms_db_audit.credential_files must be unique")
			}
			seenCredentialFiles[credentialFile] = struct{}{}
		}
	}
	if c.Collectors.Honeypot.Enabled {
		if c.Collectors.Honeypot.ScanIntervalSeconds <= 0 {
			c.Collectors.Honeypot.ScanIntervalSeconds = 60
		}
		if c.Collectors.Honeypot.MaxDecoys <= 0 {
			c.Collectors.Honeypot.MaxDecoys = 256
		}
		if len(c.Collectors.Honeypot.Dirs) == 0 {
			c.Collectors.Honeypot.Dirs = []string{"/opt/security-agent/honeypot"}
		}
		for _, root := range c.Collectors.Honeypot.Dirs {
			if !protectedAbsoluteDirectory(root) {
				return fmt.Errorf("collectors.honeypot.dirs must contain canonical absolute directories")
			}
		}
		if c.Collectors.Honeypot.BaselinePath != "" {
			if !protectedAbsoluteFile(c.Collectors.Honeypot.BaselinePath) {
				return fmt.Errorf("collectors.honeypot.baseline_path must be a canonical absolute path")
			}
			for _, root := range c.Collectors.Honeypot.Dirs {
				if portablePathContains(root, c.Collectors.Honeypot.BaselinePath) {
					return fmt.Errorf("collectors.honeypot.baseline_path must be outside honeypot directories")
				}
			}
		}
	}
	if c.Collectors.Siteguard.Enabled {
		if c.Collectors.Siteguard.ScanIntervalSeconds <= 0 {
			c.Collectors.Siteguard.ScanIntervalSeconds = 900
		}
		if c.Collectors.Siteguard.MaxSites <= 0 {
			c.Collectors.Siteguard.MaxSites = hardSiteguardMaxSites
		} else if c.Collectors.Siteguard.MaxSites > hardSiteguardMaxSites {
			return fmt.Errorf("collectors.siteguard.max_sites exceeds supported maximum")
		}
		if len(c.Collectors.Siteguard.NginxVhostDirs) == 0 {
			c.Collectors.Siteguard.NginxVhostDirs = []string{"/www/server/panel/vhost/nginx"}
		}
		if len(c.Collectors.Siteguard.ApacheVhostDirs) == 0 {
			c.Collectors.Siteguard.ApacheVhostDirs = []string{"/www/server/panel/vhost/apache"}
		}
		if len(c.Collectors.Siteguard.Roots) == 0 {
			c.Collectors.Siteguard.Roots = []string{"/www/wwwroot"}
		}
	}
	if c.Collectors.Privesc.Enabled {
		if c.Collectors.Privesc.ScanIntervalSeconds <= 0 {
			c.Collectors.Privesc.ScanIntervalSeconds = 900
		}
		if c.Collectors.Privesc.MaxEntries <= 0 {
			c.Collectors.Privesc.MaxEntries = 200000
		}
		for _, root := range c.Collectors.Privesc.Roots {
			if !canonicalAbsolutePath(root) {
				return fmt.Errorf("collectors.privesc.roots must contain canonical absolute directories")
			}
		}
		// Roots left empty is legal: the collector falls back to its built-in
		// default root set, so no default is materialised here.
	}
	if c.Collectors.SSHKeys.Enabled && c.Collectors.SSHKeys.ScanIntervalSeconds <= 0 {
		c.Collectors.SSHKeys.ScanIntervalSeconds = 600
	}
	if c.Detect.Correlate.Enabled {
		if c.Detect.Correlate.WindowSeconds <= 0 {
			c.Detect.Correlate.WindowSeconds = 300
		}
		if c.Detect.Correlate.MinScore <= 0 {
			c.Detect.Correlate.MinScore = 65
		}
	}
	switch c.Response.BlockMethod {
	case "", "iptables", "nftables":
	default:
		return fmt.Errorf("response.block_method must be iptables or nftables, got %q", c.Response.BlockMethod)
	}
	// A negative or overflowing duration used to become a permanent (or wrapped)
	// lease when converted in main. Fail closed: an operator who configured an
	// expiry must never unknowingly install a permanent firewall rule.
	if c.Response.BlockTTLSeconds < 0 {
		return errors.New("response.block_ttl_seconds must be a valid non-negative duration")
	}
	if c.Response.MaxActiveBlocks <= 0 {
		c.Response.MaxActiveBlocks = defaultMaxActiveBlocks
	}
	if c.Response.MaxActiveBlocks > hardMaxActiveBlocks {
		return errors.New("response.max_active_blocks exceeds safety limit")
	}
	if len(c.HostResponse.RetentionEvidenceHoldIDs) > 16_384 {
		return errors.New("host_response retention evidence holds exceed safety limit")
	}
	seenHolds := make(map[string]struct{}, len(c.HostResponse.RetentionEvidenceHoldIDs))
	for _, requestID := range c.HostResponse.RetentionEvidenceHoldIDs {
		if !canonicalHostResponseUUID(requestID) {
			return errors.New("host_response retention evidence hold contains an invalid identity")
		}
		if _, duplicate := seenHolds[requestID]; duplicate {
			return errors.New("host_response retention evidence holds must be unique")
		}
		seenHolds[requestID] = struct{}{}
	}
	if c.HostResponse.QuarantineRetentionEnabled {
		if c.HostResponse.QuarantineRetentionDays < 30 || c.HostResponse.QuarantineRetentionDays > 10*366 {
			return errors.New("host_response retention days exceed safety limits")
		}
		if c.HostResponse.RetentionScanIntervalSeconds < 3600 ||
			c.HostResponse.RetentionScanIntervalSeconds > 86400 {
			return errors.New("host_response retention scan interval exceeds safety limits")
		}
		if c.HostResponse.RetentionBatchSize <= 0 || c.HostResponse.RetentionBatchSize > 128 {
			return errors.New("host_response retention batch size exceeds safety limits")
		}
	}
	if c.HostResponse.FileQuarantineEnabled || c.HostResponse.FileRestoreEnabled ||
		c.HostResponse.QuarantineRetentionEnabled {
		if !c.Collectors.FIM.Enabled || len(c.Collectors.FIM.Paths) == 0 || len(c.HostResponse.AllowedRoots) == 0 {
			return errors.New("host_response file actions require enabled fim roots")
		}
		fimRoots := make(map[string]struct{}, len(c.Collectors.FIM.Paths))
		for _, root := range c.Collectors.FIM.Paths {
			fimRoots[root] = struct{}{}
		}
		seenRoots := make(map[string]struct{}, len(c.HostResponse.AllowedRoots))
		for _, root := range c.HostResponse.AllowedRoots {
			if !canonicalAbsolutePath(root) {
				return errors.New("host_response.allowed_roots must contain canonical absolute directories")
			}
			if _, monitored := fimRoots[root]; !monitored {
				return errors.New("host_response.allowed_roots must be a subset of collectors.fim.paths")
			}
			if _, duplicate := seenRoots[root]; duplicate {
				return errors.New("host_response.allowed_roots must be unique")
			}
			seenRoots[root] = struct{}{}
		}
		if !protectedAbsoluteDirectory(c.HostResponse.VaultDir) ||
			!protectedAbsoluteFile(c.HostResponse.MasterKeyFile) {
			return errors.New("host_response local paths must be canonical absolute paths")
		}
		if c.HostResponse.PreviousMasterKeyFile != "" &&
			(!protectedAbsoluteFile(c.HostResponse.PreviousMasterKeyFile) ||
				c.HostResponse.PreviousMasterKeyFile == c.HostResponse.MasterKeyFile) {
			return errors.New("host_response previous master key path must be distinct and canonical")
		}
		if c.HostResponse.MaxFileSizeMB <= 0 || c.HostResponse.MaxFileSizeMB > 128 {
			return errors.New("host_response.max_file_size_mb exceeds safety limit")
		}
	}
	if c.HostResponse.ProcessTerminationEnabled {
		if !protectedAbsoluteDirectory(c.HostResponse.ProcessStateDir) ||
			!protectedAbsoluteDirectory(c.HostResponse.ProcessProcRoot) ||
			!protectedAbsoluteDirectory(c.HostResponse.ProcessCgroupRoot) {
			return errors.New("host_response process local paths must be canonical absolute directories")
		}
		if c.HostResponse.ProcessGraceSeconds <= 0 || c.HostResponse.ProcessGraceSeconds > 30 {
			return errors.New("host_response.process_grace_seconds exceeds safety limit")
		}
		if len(c.HostResponse.AllowedProcessCgroups) == 0 || len(c.HostResponse.AllowedProcessCgroups) > 128 {
			return errors.New("host_response.allowed_process_cgroups exceeds safety limit")
		}
		seenCgroups := make(map[string]struct{}, len(c.HostResponse.AllowedProcessCgroups))
		for _, cgroup := range c.HostResponse.AllowedProcessCgroups {
			if !validConfiguredCgroup(cgroup) || cgroup == "/" || protectedConfiguredCgroup(cgroup) {
				return errors.New("host_response.allowed_process_cgroups contains an unsafe cgroup")
			}
			if _, duplicate := seenCgroups[cgroup]; duplicate {
				return errors.New("host_response.allowed_process_cgroups must be unique")
			}
			seenCgroups[cgroup] = struct{}{}
		}
		if len(c.HostResponse.ProtectedProcessCgroups) > 128 {
			return errors.New("host_response.protected_process_cgroups exceeds safety limit")
		}
		seenProtected := make(map[string]struct{}, len(c.HostResponse.ProtectedProcessCgroups))
		for _, cgroup := range c.HostResponse.ProtectedProcessCgroups {
			if !validConfiguredCgroup(cgroup) {
				return errors.New("host_response.protected_process_cgroups contains an unsafe cgroup")
			}
			if _, allowed := seenCgroups[cgroup]; allowed {
				return errors.New("host_response process allowed and protected cgroups must be disjoint")
			}
			if _, duplicate := seenProtected[cgroup]; duplicate {
				return errors.New("host_response.protected_process_cgroups must be unique")
			}
			seenProtected[cgroup] = struct{}{}
		}
	}
	if c.Center.BufferMaxEntries > hardBufferMaxEntries {
		return errors.New("center.buffer_max_entries exceeds safety limit")
	}
	if c.Center.BatchSize > hardShipperBatchSize {
		return errors.New("center.batch_size exceeds safety limit")
	}
	// Silently dropping a misspelled whitelist entry is unsafe once auto-block is
	// enabled: the operator believes a management address is protected when it is
	// not. Validate every entry even while auto-block is disabled so enabling it
	// later cannot activate a latent unsafe policy.
	for _, entry := range c.Response.Whitelist {
		if entry == "" || entry != strings.TrimSpace(entry) {
			return errors.New("response.whitelist must contain valid IP addresses or CIDRs")
		}
		if net.ParseIP(entry) != nil {
			continue
		}
		if _, _, err := net.ParseCIDR(entry); err != nil {
			return errors.New("response.whitelist must contain valid IP addresses or CIDRs")
		}
	}
	// Transport is optional: with no endpoint the agent runs standalone (local
	// detection + response only). When configured, cert material is mandatory.
	if !transport.ValidEnrollToken(c.Center.EnrollToken) {
		return errors.New("center.enroll_token exceeds its safety boundary")
	}
	if c.Center.Endpoint != "" {
		endpoint, ok := transport.NormalizeEndpoint(c.Center.Endpoint)
		if !ok {
			return errors.New("center.endpoint must be a credential-free HTTPS origin")
		}
		c.Center.Endpoint = endpoint
		if c.Center.TLS.CA == "" || c.Center.TLS.Cert == "" || c.Center.TLS.Key == "" {
			return fmt.Errorf("center.tls.{ca,cert,key} are required when center.endpoint is set")
		}
		if !protectedAbsoluteFile(c.Center.TLS.CA) || !protectedAbsoluteFile(c.Center.TLS.Cert) ||
			!protectedAbsoluteFile(c.Center.TLS.Key) {
			return errors.New("center.tls paths must be canonical absolute file paths")
		}
		if c.Center.BufferPath == "" {
			c.Center.BufferPath = filepath.Join(c.Agent.DataDir, "buffer.db")
		}
		if !protectedAbsoluteFile(c.Center.BufferPath) {
			return errors.New("center.buffer_path must be a canonical absolute file path")
		}
		if c.Center.BufferMaxEntries <= 0 {
			c.Center.BufferMaxEntries = 200_000
		}
		if c.Center.BatchSize <= 0 {
			c.Center.BatchSize = 256
		}
		if c.Center.FlushIntervalSeconds <= 0 {
			c.Center.FlushIntervalSeconds = 2
		}
		if c.Center.HeartbeatIntervalSeconds <= 0 {
			c.Center.HeartbeatIntervalSeconds = 30
		}
	}
	return nil
}

// Every seconds field converted by the composition root must fit in a
// time.Duration before multiplication by time.Second. A positive YAML integer
// beyond this limit wraps negative on 64-bit hosts: heartbeatLoop would panic
// in time.NewTicker, while constructors that default non-positive durations
// would silently turn an operator's long cadence into an aggressive short one.
func validateDurationSeconds(c *Config) error {
	fields := []struct {
		name  string
		value int
	}{
		{"center.flush_interval_seconds", c.Center.FlushIntervalSeconds},
		{"center.heartbeat_interval_seconds", c.Center.HeartbeatIntervalSeconds},
		{"collectors.ssh.window_seconds", c.Collectors.SSH.WindowSeconds},
		{"collectors.fim.scan_interval_seconds", c.Collectors.FIM.ScanIntervalSeconds},
		{"collectors.process.scan_interval_seconds", c.Collectors.Process.ScanIntervalSeconds},
		{"collectors.network.scan_interval_seconds", c.Collectors.Network.ScanIntervalSeconds},
		{"collectors.vulnscan.scan_interval_seconds", c.Collectors.Vulnscan.ScanIntervalSeconds},
		{"collectors.pkginventory.scan_interval_seconds", c.Collectors.PkgInventory.ScanIntervalSeconds},
		{"collectors.persist.scan_interval_seconds", c.Collectors.Persist.ScanIntervalSeconds},
		{"collectors.wordpress.scan_interval_seconds", c.Collectors.WordPress.ScanIntervalSeconds},
		{"collectors.eyoucms.scan_interval_seconds", c.Collectors.EyouCMS.ScanIntervalSeconds},
		{"collectors.cms_db_audit.scan_interval_seconds", c.Collectors.CMSDBAudit.ScanIntervalSeconds},
		{"collectors.honeypot.scan_interval_seconds", c.Collectors.Honeypot.ScanIntervalSeconds},
		{"collectors.siteguard.scan_interval_seconds", c.Collectors.Siteguard.ScanIntervalSeconds},
		{"collectors.privesc.scan_interval_seconds", c.Collectors.Privesc.ScanIntervalSeconds},
		{"collectors.sshkeys.scan_interval_seconds", c.Collectors.SSHKeys.ScanIntervalSeconds},
		{"detect.correlate.window_seconds", c.Detect.Correlate.WindowSeconds},
		{"response.block_ttl_seconds", c.Response.BlockTTLSeconds},
	}
	for _, field := range fields {
		if int64(field.value) > maxConfigDurationSeconds {
			return fmt.Errorf("%s exceeds supported duration", field.name)
		}
	}
	return nil
}

// canonicalAbsolutePath accepts the native host form and the slash-separated
// Linux form used by deployment configs even when those configs are validated
// by a Windows development build.
func canonicalAbsolutePath(value string) bool {
	if value == "" {
		return false
	}
	return (filepath.IsAbs(value) && filepath.Clean(value) == value) ||
		(path.IsAbs(value) && path.Clean(value) == value)
}

func canonicalHostResponseUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	for index := 0; index < len(value); index++ {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			continue
		}
		character := value[index]
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return false
		}
	}
	return true
}

func protectedAbsoluteDirectory(value string) bool {
	if !canonicalAbsolutePath(value) {
		return false
	}
	if filepath.IsAbs(value) && filepath.Dir(value) == value {
		return false
	}
	return !path.IsAbs(value) || path.Dir(value) != value
}

func protectedAbsoluteFile(value string) bool {
	if !canonicalAbsolutePath(value) {
		return false
	}
	if filepath.IsAbs(value) && filepath.Dir(value) == value {
		return false
	}
	return !path.IsAbs(value) || path.Dir(value) != value
}

// Keep this cgroup wire-free policy validator synchronized with
// response/hostaction.validCgroupPath and builtInProtectedCgroup.
func validConfiguredCgroup(value string) bool {
	if value == "" || len(value) > 512 || !path.IsAbs(value) || path.Clean(value) != value ||
		strings.Contains(value, "\\") {
		return false
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func protectedConfiguredCgroup(value string) bool {
	base := path.Base(value)
	switch base {
	case "init.scope", "systemd-journald.service", "systemd-logind.service", "dbus.service",
		"ssh.service", "sshd.service", "NetworkManager.service", "systemd-networkd.service",
		"docker.service", "containerd.service", "sentineledr-agent.service", "security-agent.service":
		return true
	default:
		return false
	}
}

func portablePathContains(root, target string) bool {
	if filepath.IsAbs(root) && filepath.IsAbs(target) {
		rel, err := filepath.Rel(root, target)
		return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
	}
	if path.IsAbs(root) && path.IsAbs(target) {
		rel, err := filepath.Rel(filepath.FromSlash(root), filepath.FromSlash(target))
		return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
	}
	return false
}

// Watch reloads the config whenever the file changes and invokes onChange with
// the new (validated) config. A failed reload is logged and the previous config
// is kept. It watches the parent directory so editor atomic-rename saves are
// caught. Returns when ctx is done.
func Watch(ctx context.Context, path string, log *slog.Logger, onChange func(*Config)) error {
	if log == nil {
		log = slog.Default()
	}
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return errWatcherFailed
	}
	defer func() { _ = w.Close() }()

	dir := filepath.Dir(path)
	if err := w.Add(dir); err != nil {
		return errWatcherFailed
	}
	return watchLoop(ctx, filepath.Clean(path), log, onChange, w.Events, w.Errors, Load, 300*time.Millisecond)
}

var errWatcherFailed = errors.New("configuration watcher failed")

func watchLoop(
	ctx context.Context,
	target string,
	log *slog.Logger,
	onChange func(*Config),
	events <-chan fsnotify.Event,
	errors <-chan error,
	load func(string) (*Config, error),
	debounceDelay time.Duration,
) error {
	if debounceDelay <= 0 {
		debounceDelay = 300 * time.Millisecond
	}

	debounce := time.NewTimer(debounceDelay)
	debounce.Stop()
	defer func() {
		if !debounce.Stop() {
			select {
			case <-debounce.C:
			default:
			}
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return nil
		case ev, ok := <-events:
			if !ok {
				return errWatcherFailed
			}
			if filepath.Clean(ev.Name) == target {
				resetWatchTimer(debounce, debounceDelay)
			}
		case _, ok := <-errors:
			if !ok {
				return errWatcherFailed
			}
			safeWatchLog(log, slog.LevelWarn, "config watcher error")
		case <-debounce.C:
			cfg, failed := callConfigLoad(load, target)
			if failed {
				safeWatchLog(log, slog.LevelError, "config reload failed; keeping previous")
				continue
			}
			if callConfigChange(onChange, cfg) {
				safeWatchLog(log, slog.LevelError, "config reload callback failed; keeping watcher active")
				continue
			}
			safeWatchLog(log, slog.LevelInfo, "config reloaded")
		}
	}
}

func resetWatchTimer(timer *time.Timer, delay time.Duration) {
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	timer.Reset(delay)
}

func callConfigLoad(load func(string) (*Config, error), path string) (cfg *Config, failed bool) {
	failed = true
	defer func() {
		if recover() != nil {
			cfg = nil
			failed = true
		}
	}()
	cfg, err := load(path)
	return cfg, err != nil || cfg == nil
}

func callConfigChange(onChange func(*Config), cfg *Config) (failed bool) {
	if onChange == nil {
		return false
	}
	failed = true
	defer func() {
		if recover() != nil {
			failed = true
		}
	}()
	onChange(cfg)
	return false
}

func safeWatchLog(log *slog.Logger, level slog.Level, message string) {
	defer func() { _ = recover() }()
	log.Log(context.Background(), level, message)
}
