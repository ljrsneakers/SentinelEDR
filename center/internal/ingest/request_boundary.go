package ingest

import (
	"encoding/hex"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/sentineledr/center/internal/model"
	"github.com/sentineledr/center/internal/storage"
)

const (
	maxEnrollTokenBytes      = 4 << 10
	maxHostnameBytes         = 255
	maxVersionBytes          = 128
	maxHeartbeatAcks         = 32
	maxCommandAckDetailBytes = 256
	maxCSRPEMBytes           = 16 << 10
	maxEnrollRequestBytes    = 64 << 10
	maxHeartbeatRequestBytes = 64 << 10
	maxBatchRequestBytes     = 8 << 20
	maxBatchEvents           = 1_024
	maxBatchJSONDepth        = 21
)

func validEnrollRequest(req EnrollRequest) bool {
	return validRequestText(req.Token, maxEnrollTokenBytes, false) &&
		validRequestText(req.Hostname, maxHostnameBytes, true) &&
		validRequestText(req.Version, maxVersionBytes, true) &&
		len(req.CSRPEM) > 0 && len(req.CSRPEM) <= maxCSRPEMBytes
}

func validHeartbeatRequest(req HeartbeatRequest) bool {
	if !validRequestText(req.Hostname, maxHostnameBytes, true) ||
		!validRequestText(req.Version, maxVersionBytes, true) ||
		len(req.Acks) > maxHeartbeatAcks || len(req.UpgradeAcks) > 1 || len(req.ConfigAcks) > 1 ||
		len(req.MaintenanceAcks) > 1 || len(req.HostResponseAcks) > 1 ||
		boolCount(len(req.UpgradeAcks) > 0, len(req.ConfigAcks) > 0, len(req.MaintenanceAcks) > 0) > 1 {
		return false
	}
	seen := make(map[string]struct{}, len(req.Acks))
	for _, ack := range req.Acks {
		if !validCommandAck(ack) {
			return false
		}
		identity := strings.ToLower(ack.ID)
		if _, exists := seen[identity]; exists {
			return false
		}
		seen[identity] = struct{}{}
	}
	for _, ack := range req.UpgradeAcks {
		if !validUUIDText(ack.JobID) || ack.ClaimEpoch <= 0 || !validControlDigest(ack.SHA256) ||
			(ack.Status != "staged" && ack.Status != "succeeded" &&
				ack.Status != "failed" && ack.Status != "rolled_back") {
			return false
		}
	}
	for _, ack := range req.ConfigAcks {
		if !validUUIDText(ack.JobID) || ack.ClaimEpoch <= 0 || !validControlDigest(ack.SHA256) ||
			(ack.Status != "staged" && ack.Status != "succeeded" &&
				ack.Status != "failed" && ack.Status != "rolled_back") {
			return false
		}
	}
	for _, ack := range req.MaintenanceAcks {
		if !validUUIDText(ack.JobID) {
			return false
		}
		switch ack.Status {
		case "staged", "activated", "succeeded", "failed", "rolled_back", "execution_unknown":
		default:
			return false
		}
	}
	for _, ack := range req.HostResponseAcks {
		if !storage.ValidLoginUUID(ack.RequestID) {
			return false
		}
		switch ack.Status {
		case storage.HostResponseExecuting, storage.HostResponseSucceeded,
			storage.HostResponseFailed, storage.HostResponseStale,
			storage.HostResponseExecutionUnknown:
		default:
			return false
		}
	}
	return true
}

func validControlDigest(value string) bool {
	if len(value) != 64 || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func boolCount(values ...bool) int {
	count := 0
	for _, value := range values {
		if value {
			count++
		}
	}
	return count
}

func validBatchEvents(events []Event) (maxSeq uint64, valid bool) {
	if len(events) == 0 || len(events) > maxBatchEvents {
		return 0, false
	}
	seen := make(map[uint64]struct{}, len(events))
	for _, event := range events {
		if event.Seq == 0 || event.Seq > model.MaxEventSequence || !validInboundEvent(event) {
			return 0, false
		}
		if _, exists := seen[event.Seq]; exists {
			return 0, false
		}
		seen[event.Seq] = struct{}{}
		if event.Seq > maxSeq {
			maxSeq = event.Seq
		}
	}
	return maxSeq, true
}

func validCommandAck(ack CommandAck) bool {
	return validUUIDText(ack.ID) &&
		(ack.Status == "acked" || ack.Status == "failed") &&
		validRequestText(ack.Detail, maxCommandAckDetailBytes, true)
}

func validPendingCommands(commands []storage.Command) bool {
	return storage.ValidatePendingCommandBatch(commands, maxCommandsPerBeat) == nil
}

func validRequestText(value string, maxBytes int, allowEmpty bool) bool {
	if (!allowEmpty && value == "") || len(value) > maxBytes || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func validUUIDText(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	for i, c := range []byte(value) {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		switch {
		case '0' <= c && c <= '9', 'a' <= c && c <= 'f', 'A' <= c && c <= 'F':
		default:
			return false
		}
	}
	return true
}
