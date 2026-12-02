// Package hostaction defines fail-closed admission contracts and separately
// reviewed local Linux executors for privileged host response actions.
//
// The admission functions remain side-effect free. File quarantine and process
// termination and v2-metadata file restore are exposed only through separately
// reviewed local Linux executors. Keeping validation independent makes
// malformed or over-broad requests rejectable before any host dependency is
// touched.
package hostaction

import (
	"errors"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	ActionQuarantineFile   = "quarantine_file"
	ActionRestoreFile      = "restore_file"
	ActionTerminateProcess = "terminate_process"

	MaxRootIDBytes       = 64
	MaxRelativePathBytes = 4096
	HardMaxFileBytes     = int64(128 << 20)
)

var (
	ErrActionDisabled = errors.New("host action disabled")
	ErrInvalidPolicy  = errors.New("invalid host action policy")
	ErrInvalidRequest = errors.New("invalid host action request")
	ErrUnsafeTarget   = errors.New("unsafe host action target")
)

// Policy contains only local admission facts. Center payloads must never be
// able to turn these switches on or add an allowed root.
type Policy struct {
	FileQuarantineEnabled       bool
	FileRestoreEnabled          bool
	ProcessTerminationEnabled   bool
	AllowRootProcessTermination bool
	AllowKillEscalation         bool
	MaxFileBytes                int64
	AgentPID                    int
	AllowedRootIDs              map[string]struct{}
	ProtectedPIDs               map[int]struct{}
}

// FileRequest identifies one already-observed regular file beneath a locally
// configured root. RelativePath is not an authorization by itself: the Linux
// executor must open from its pinned root descriptor and re-prove every frozen
// identity field immediately before committing an action.
type FileRequest struct {
	RequestID      string
	SourceEventID  string
	Action         string
	RootID         string
	RelativePath   string
	ExpectedDevice uint64
	ExpectedInode  uint64
	ExpectedNlink  uint64
	ExpectedSize   int64
	ExpectedSHA256 string
}

// RestoreFileRequest identifies one locally persisted quarantine object and
// one locally configured destination root. The destination relative path and
// content identity must come only from authenticated local quarantine
// metadata; Center is never allowed to choose or amend either value.
//
// This contract is admission-only. The Linux executor separately reads local
// authenticated metadata and creates a destination without replacement.
type RestoreFileRequest struct {
	RequestID           string
	QuarantineRequestID string
	Action              string
	RootID              string
}

// ProcessRequest binds a PID to the current boot, procfs start ticks and the
// opened executable identity. Escalate only expresses a separately approved
// request; the local policy must also allow SIGKILL escalation.
type ProcessRequest struct {
	RequestID                string
	SourceEventID            string
	Action                   string
	BootID                   string
	PID                      int
	ExpectedStartTicks       uint64
	ExpectedExecutableDevice uint64
	ExpectedExecutableInode  uint64
	ExpectedUID              uint32
	Escalate                 bool
}

// ValidateFileRequest rejects a file request without touching the filesystem.
func ValidateFileRequest(req FileRequest, policy Policy) error {
	if !policy.FileQuarantineEnabled {
		return ErrActionDisabled
	}
	if policy.MaxFileBytes <= 0 || policy.MaxFileBytes > HardMaxFileBytes ||
		len(policy.AllowedRootIDs) == 0 {
		return ErrInvalidPolicy
	}
	if !validUUID(req.RequestID) || !validUUID(req.SourceEventID) ||
		req.Action != ActionQuarantineFile || !validRootID(req.RootID) ||
		!validRelativePath(req.RelativePath) || req.ExpectedDevice == 0 ||
		req.ExpectedInode == 0 || req.ExpectedNlink != 1 || req.ExpectedSize < 0 ||
		req.ExpectedSize > policy.MaxFileBytes || !validSHA256(req.ExpectedSHA256) {
		return ErrInvalidRequest
	}
	if _, ok := policy.AllowedRootIDs[req.RootID]; !ok {
		return ErrUnsafeTarget
	}
	return nil
}

// ValidateRestoreFileRequest rejects a restore request without reading the
// quarantine ledger or touching the filesystem. The Linux executor separately
// requires locally authenticated destination metadata, rejects legacy objects
// without it and atomically creates a previously absent target.
func ValidateRestoreFileRequest(req RestoreFileRequest, policy Policy) error {
	if !policy.FileRestoreEnabled {
		return ErrActionDisabled
	}
	if len(policy.AllowedRootIDs) == 0 {
		return ErrInvalidPolicy
	}
	if !validUUID(req.RequestID) || !validUUID(req.QuarantineRequestID) ||
		req.RequestID == req.QuarantineRequestID || req.Action != ActionRestoreFile ||
		!validRootID(req.RootID) {
		return ErrInvalidRequest
	}
	if _, ok := policy.AllowedRootIDs[req.RootID]; !ok {
		return ErrUnsafeTarget
	}
	return nil
}

// ValidateProcessRequest rejects a process request without reading procfs or
// sending a signal. Linux execution must repeat identity checks through a
// pinned procfs directory and pidfd immediately before SIGTERM.
func ValidateProcessRequest(req ProcessRequest, policy Policy) error {
	if !policy.ProcessTerminationEnabled {
		return ErrActionDisabled
	}
	if policy.AgentPID <= 1 {
		return ErrInvalidPolicy
	}
	if !validUUID(req.RequestID) || !validUUID(req.SourceEventID) ||
		req.Action != ActionTerminateProcess || !validUUID(req.BootID) ||
		req.PID <= 1 || req.ExpectedStartTicks == 0 ||
		req.ExpectedExecutableDevice == 0 || req.ExpectedExecutableInode == 0 {
		return ErrInvalidRequest
	}
	if req.PID == policy.AgentPID {
		return ErrUnsafeTarget
	}
	if _, protected := policy.ProtectedPIDs[req.PID]; protected {
		return ErrUnsafeTarget
	}
	if req.ExpectedUID == 0 && !policy.AllowRootProcessTermination {
		return ErrUnsafeTarget
	}
	if req.Escalate && !policy.AllowKillEscalation {
		return ErrUnsafeTarget
	}
	return nil
}

func validUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	for i := 0; i < len(value); i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		if !isLowerHexByte(value[i]) {
			return false
		}
	}
	return true
}

func validRootID(value string) bool {
	if value == "" || len(value) > MaxRootIDBytes {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			continue
		}
		if i > 0 && (c == '-' || c == '_') {
			continue
		}
		return false
	}
	return true
}

func validRelativePath(value string) bool {
	if value == "" || len(value) > MaxRelativePathBytes || !utf8.ValidString(value) ||
		strings.Contains(value, "\\") || strings.HasPrefix(value, "/") ||
		strings.HasSuffix(value, "/") || path.IsAbs(value) || path.Clean(value) != value {
		return false
	}
	for _, part := range strings.Split(value, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
		for _, r := range part {
			if unicode.IsControl(r) {
				return false
			}
		}
	}
	return true
}

func validSHA256(value string) bool {
	if len(value) != 64 {
		return false
	}
	for i := 0; i < len(value); i++ {
		if !isLowerHexByte(value[i]) {
			return false
		}
	}
	return true
}

func isLowerHexByte(value byte) bool {
	return (value >= '0' && value <= '9') || (value >= 'a' && value <= 'f')
}
