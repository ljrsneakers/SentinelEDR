package storage

import (
	"errors"
	"path"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	MaxProcessEventPID        = int64(2_147_483_647)
	MaxProcessEventUID        = int64(4_294_967_295)
	MaxProcessNameBytes       = 256
	MaxProcessExecutableBytes = 4 << 10
)

var ErrInvalidProcessEventEvidence = errors.New("invalid process event evidence")

type processRuleSpec struct {
	attackType string
	evidence   string
}

var processRuleSpecs = map[string]processRuleSpec{
	ProcessRuleReverseShell: {
		attackType: "reverse_shell", evidence: "reverse-shell command pattern matched",
	},
	ProcessRuleMiner: {
		attackType: "cryptominer", evidence: "cryptominer signature matched",
	},
	ProcessRuleWebserverSpawnsShell: {
		attackType: "web_rce", evidence: "web-server parent and shell-like child matched",
	},
	ProcessRuleMasquerade: {
		attackType: "masquerade", evidence: "kernel-thread masquerade pattern matched",
	},
	ProcessRuleSuspiciousDownload: {
		attackType: "suspicious_download", evidence: "download-and-execute command pattern matched",
	},
	ProcessRuleTemporaryExecution: {
		attackType: "tmp_exec", evidence: "executable path is under a temporary directory",
	},
	ProcessRuleDeletedBinary: {
		attackType: "fileless", evidence: "executable image is deleted",
	},
}

func ValidateProcessEventEvidence(item ProcessEventEvidence) error {
	spec, ok := processRuleSpecs[item.Rule]
	if !ok || spec.attackType != item.AttackType || spec.evidence != item.Evidence ||
		!ValidEventAssetID(item.EventID) || !validFindingTime(item.CreatedAt) ||
		item.PID < 1 || item.PID > MaxProcessEventPID ||
		item.PPID < 0 || item.PPID > MaxProcessEventPID ||
		item.UID < 0 || item.UID > MaxProcessEventUID ||
		!validProcessEvidenceText(item.ProcessName, MaxProcessNameBytes, true) ||
		!validProcessEvidenceText(item.ParentProcessName, MaxProcessNameBytes, true) ||
		!validProcessState(item.State) || !validProcessRSSKB(item.RSSKB) {
		return ErrInvalidProcessEventEvidence
	}
	if item.ExecutablePath != "" &&
		(!validProcessEvidenceText(item.ExecutablePath, MaxProcessExecutableBytes, false) ||
			!path.IsAbs(item.ExecutablePath) || path.Clean(item.ExecutablePath) != item.ExecutablePath) {
		return ErrInvalidProcessEventEvidence
	}
	return nil
}

func canonicalProcessEvidence(rule string) (string, bool) {
	spec, ok := processRuleSpecs[rule]
	return spec.evidence, ok
}

func validProcessEvidenceText(value string, maximum int, allowEmpty bool) bool {
	if value == "" {
		return allowEmpty
	}
	if len(value) > maximum || !utf8.ValidString(value) || strings.TrimSpace(value) != value {
		return false
	}
	for _, char := range value {
		if unicode.IsControl(char) {
			return false
		}
	}
	return true
}

func validProcessState(value string) bool {
	switch value {
	case "R", "S", "D", "Z", "T", "t", "X", "x", "K", "W", "P", "I":
		return true
	default:
		return false
	}
}

func validProcessRSSKB(value string) bool {
	if value == "" {
		return true
	}
	n, err := strconv.ParseInt(value, 10, 64)
	return err == nil && n > 0 && strconv.FormatInt(n, 10) == value
}
