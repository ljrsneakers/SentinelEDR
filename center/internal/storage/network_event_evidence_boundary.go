package storage

import (
	"errors"
	"net"
	"path"
)

const (
	MaxNetworkEventUID             = int64(4_294_967_295)
	MaxNetworkEventPID             = int64(2_147_483_647)
	MaxNetworkEventProcessBytes    = 256
	MaxNetworkEventExecutableBytes = 4 << 10
)

var ErrInvalidNetworkEventEvidence = errors.New("invalid network event evidence")

type networkRuleSpec struct {
	kind       string
	attackType string
	evidence   string
	states     map[string]bool
}

var networkRuleSpecs = map[string]networkRuleSpec{
	NetworkRuleC2Port: {
		kind: NetworkEventKindOutbound, attackType: "c2",
		evidence: "outbound connection to known C2 port",
		states:   map[string]bool{"ESTABLISHED": true, "SYN_SENT": true},
	},
	NetworkRuleMinerPool: {
		kind: NetworkEventKindOutbound, attackType: "cryptominer",
		evidence: "outbound connection to known mining-pool port",
		states:   map[string]bool{"ESTABLISHED": true, "SYN_SENT": true},
	},
	NetworkRuleReverseShellConn: {
		kind: NetworkEventKindOutbound, attackType: "reverse_shell",
		evidence: "shell/interpreter has an established outbound socket",
		states:   map[string]bool{"ESTABLISHED": true},
	},
	NetworkRuleWebserverOut: {
		kind: NetworkEventKindOutbound, attackType: "web_rce",
		evidence: "web server outbound socket uses an unusual port",
		states:   map[string]bool{"ESTABLISHED": true},
	},
	NetworkRuleBackdoorListener: {
		kind: NetworkEventKindListener, attackType: "backdoor",
		evidence: "shell-like process owns a listening socket",
		states:   map[string]bool{"LISTEN": true},
	},
}

func ValidateNetworkEventEvidence(item NetworkEventEvidence) error {
	spec, ok := networkRuleSpecs[item.Rule]
	if !ok || item.Kind != spec.kind || item.AttackType != spec.attackType ||
		item.Evidence != spec.evidence || !spec.states[item.State] ||
		!ValidEventAssetID(item.EventID) || !validFindingTime(item.CreatedAt) ||
		(item.Protocol != "tcp" && item.Protocol != "tcp6") ||
		!validCanonicalNetworkIP(item.LocalIP) || !validNetworkPort(item.LocalPort) ||
		item.UID < 0 || item.UID > MaxNetworkEventUID ||
		item.PID < 0 || item.PID > MaxNetworkEventPID ||
		!validProcessEvidenceText(item.ProcessName, MaxNetworkEventProcessBytes, true) {
		return ErrInvalidNetworkEventEvidence
	}
	if item.ExecutablePath != "" &&
		(!validProcessEvidenceText(item.ExecutablePath, MaxNetworkEventExecutableBytes, false) ||
			!path.IsAbs(item.ExecutablePath) || path.Clean(item.ExecutablePath) != item.ExecutablePath) {
		return ErrInvalidNetworkEventEvidence
	}
	if item.PID == 0 && (item.ProcessName != "" || item.ExecutablePath != "") {
		return ErrInvalidNetworkEventEvidence
	}
	switch item.Kind {
	case NetworkEventKindOutbound:
		if !validRoutableNetworkRemote(item.RemoteIP) || !validNetworkPort(item.RemotePort) {
			return ErrInvalidNetworkEventEvidence
		}
	case NetworkEventKindListener:
		if item.RemoteIP != "" || item.RemotePort != 0 {
			return ErrInvalidNetworkEventEvidence
		}
	default:
		return ErrInvalidNetworkEventEvidence
	}
	return nil
}

func canonicalNetworkEvidence(rule string) (string, bool) {
	spec, ok := networkRuleSpecs[rule]
	return spec.evidence, ok
}

func validCanonicalNetworkIP(value string) bool {
	ip := net.ParseIP(value)
	return len(value) <= 45 && ip != nil && ip.String() == value
}

func validRoutableNetworkRemote(value string) bool {
	ip := net.ParseIP(value)
	return validCanonicalNetworkIP(value) && !ip.IsUnspecified() &&
		!ip.IsLoopback() && !ip.IsLinkLocalUnicast()
}

func validNetworkPort(value int) bool { return value >= 1 && value <= 65535 }
