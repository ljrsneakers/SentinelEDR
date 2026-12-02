package config

import (
	"bytes"
	"errors"
	"io"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

const (
	ManagedSchemaV1    = "sentineledr-agent-managed-config-v1"
	MaxManagedBytes    = 256 << 10
	MaxManagedRevision = int64(9007199254740991)
)

var ErrInvalidManagedConfig = errors.New("invalid managed agent configuration")

// ManagedConfig is the only remotely signed configuration surface. Local
// transport identity, trust anchors, storage paths and credential references
// deliberately do not appear here.
type ManagedConfig struct {
	Schema     string             `yaml:"schema"`
	Revision   int64              `yaml:"revision"`
	Agent      ManagedAgentConfig `yaml:"agent"`
	Collectors CollectorsConfig   `yaml:"collectors"`
	Detect     DetectConfig       `yaml:"detect"`
	Response   ResponseConfig     `yaml:"response"`
}

type ManagedAgentConfig struct {
	Log ManagedLogConfig `yaml:"log"`
}

type ManagedLogConfig struct {
	Level      string `yaml:"level"`
	MaxSizeMB  int    `yaml:"max_size_mb"`
	MaxBackups int    `yaml:"max_backups"`
	MaxAgeDays int    `yaml:"max_age_days"`
	Console    bool   `yaml:"console"`
}

func ParseManaged(body []byte, current *Config) (*Config, int64, error) {
	if current == nil || current.Center.EnrollToken != "" {
		return nil, 0, ErrInvalidManagedConfig
	}
	managed, err := DecodeManaged(body)
	if err != nil {
		return nil, 0, ErrInvalidManagedConfig
	}

	next := *current
	next.Agent.Log.Level = managed.Agent.Log.Level
	next.Agent.Log.MaxSizeMB = managed.Agent.Log.MaxSizeMB
	next.Agent.Log.MaxBackups = managed.Agent.Log.MaxBackups
	next.Agent.Log.MaxAgeDays = managed.Agent.Log.MaxAgeDays
	next.Agent.Log.Console = managed.Agent.Log.Console
	next.Collectors = managed.Collectors
	next.Detect = managed.Detect
	next.Response = managed.Response

	// These values select local persistent state, trusted credential descriptors
	// or the sole collector write opt-in. They stay under local administration.
	next.Collectors.FIM.BaselinePath = current.Collectors.FIM.BaselinePath
	next.Collectors.WordPress.ChecksumManifestDir = current.Collectors.WordPress.ChecksumManifestDir
	next.Collectors.EyouCMS.ChecksumManifestDir = current.Collectors.EyouCMS.ChecksumManifestDir
	next.Collectors.CMSDBAudit.CredentialFiles = append([]string(nil), current.Collectors.CMSDBAudit.CredentialFiles...)
	next.Collectors.Honeypot.BaselinePath = current.Collectors.Honeypot.BaselinePath
	next.Collectors.Honeypot.Deploy = current.Collectors.Honeypot.Deploy
	if err := next.Validate(); err != nil {
		return nil, 0, ErrInvalidManagedConfig
	}
	return &next, managed.Revision, nil
}

func DecodeManaged(body []byte) (ManagedConfig, error) {
	if len(body) == 0 || len(body) > MaxManagedBytes || !utf8.Valid(body) || managedLocalFieldPresent(body) {
		return ManagedConfig{}, ErrInvalidManagedConfig
	}
	var managed ManagedConfig
	decoder := yaml.NewDecoder(bytes.NewReader(body))
	decoder.KnownFields(true)
	if err := decoder.Decode(&managed); err != nil {
		return ManagedConfig{}, ErrInvalidManagedConfig
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return ManagedConfig{}, ErrInvalidManagedConfig
	}
	if !validManagedShape(managed) {
		return ManagedConfig{}, ErrInvalidManagedConfig
	}
	return managed, nil
}

func validManagedShape(managed ManagedConfig) bool {
	return managed.Schema == ManagedSchemaV1 && managed.Revision > 0 && managed.Revision <= MaxManagedRevision &&
		managed.Collectors.FIM.BaselinePath == "" &&
		managed.Collectors.WordPress.ChecksumManifestDir == "" &&
		managed.Collectors.EyouCMS.ChecksumManifestDir == "" &&
		len(managed.Collectors.CMSDBAudit.CredentialFiles) == 0 &&
		managed.Collectors.Honeypot.BaselinePath == "" && !managed.Collectors.Honeypot.Deploy
}

func MarshalManaged(managed ManagedConfig) ([]byte, error) {
	if !validManagedShape(managed) {
		return nil, ErrInvalidManagedConfig
	}
	body, err := yaml.Marshal(managed)
	if err == nil {
		body, err = stripManagedLocalFields(body)
	}
	if err != nil || len(body) == 0 || len(body) > MaxManagedBytes {
		return nil, ErrInvalidManagedConfig
	}
	return body, nil
}

func managedLocalFieldPresent(body []byte) bool {
	var document yaml.Node
	if yaml.Unmarshal(body, &document) != nil || len(document.Content) == 0 {
		return true
	}
	collectors := mappingValue(document.Content[0], "collectors")
	for section, fields := range map[string][]string{
		"fim": {"baseline_path"}, "wordpress": {"checksum_manifest_dir"},
		"eyoucms": {"checksum_manifest_dir"}, "cms_db_audit": {"credential_files"},
		"honeypot": {"baseline_path", "deploy"},
	} {
		node := mappingValue(collectors, section)
		for _, field := range fields {
			if mappingValue(node, field) != nil {
				return true
			}
		}
	}
	return false
}

func stripManagedLocalFields(body []byte) ([]byte, error) {
	var document yaml.Node
	if yaml.Unmarshal(body, &document) != nil || len(document.Content) == 0 {
		return nil, ErrInvalidManagedConfig
	}
	collectors := mappingValue(document.Content[0], "collectors")
	for section, fields := range map[string][]string{
		"fim": {"baseline_path"}, "wordpress": {"checksum_manifest_dir"},
		"eyoucms": {"checksum_manifest_dir"}, "cms_db_audit": {"credential_files"},
		"honeypot": {"baseline_path", "deploy"},
	} {
		node := mappingValue(collectors, section)
		for _, field := range fields {
			removeMappingField(node, field)
		}
	}
	return yaml.Marshal(&document)
}

func mappingValue(node *yaml.Node, key string) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			return node.Content[i+1]
		}
	}
	return nil
}

func removeMappingField(node *yaml.Node, key string) {
	if node == nil || node.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			node.Content = append(node.Content[:i], node.Content[i+2:]...)
			return
		}
	}
}

// BuildManaged projects a validated full local configuration onto the only
// remotely signable surface. Credential references, trust/transport/storage
// paths and honeypot Deploy are deliberately zeroed before serialization.
func BuildManaged(current *Config, revision int64) (ManagedConfig, error) {
	if current == nil || revision <= 0 || revision > MaxManagedRevision {
		return ManagedConfig{}, ErrInvalidManagedConfig
	}
	copyConfig := *current
	if err := copyConfig.Validate(); err != nil {
		return ManagedConfig{}, ErrInvalidManagedConfig
	}
	managed := ManagedConfig{
		Schema: ManagedSchemaV1, Revision: revision,
		Agent: ManagedAgentConfig{Log: ManagedLogConfig{
			Level: copyConfig.Agent.Log.Level, MaxSizeMB: copyConfig.Agent.Log.MaxSizeMB,
			MaxBackups: copyConfig.Agent.Log.MaxBackups, MaxAgeDays: copyConfig.Agent.Log.MaxAgeDays,
			Console: copyConfig.Agent.Log.Console,
		}},
		Collectors: copyConfig.Collectors, Detect: copyConfig.Detect, Response: copyConfig.Response,
	}
	managed.Collectors.FIM.BaselinePath = ""
	managed.Collectors.WordPress.ChecksumManifestDir = ""
	managed.Collectors.EyouCMS.ChecksumManifestDir = ""
	managed.Collectors.CMSDBAudit.CredentialFiles = nil
	managed.Collectors.Honeypot.BaselinePath = ""
	managed.Collectors.Honeypot.Deploy = false
	if !validManagedShape(managed) {
		return ManagedConfig{}, ErrInvalidManagedConfig
	}
	return managed, nil
}
