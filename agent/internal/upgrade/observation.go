package upgrade

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"
)

const ObservationSchemaV1 = "sentineledr-agent-upgrade-observation-v1"

var ErrObservationFailed = errors.New("agent upgrade observation failed")

type FileFact struct {
	Present bool   `json:"present"`
	Regular bool   `json:"regular,omitempty"`
	SHA256  string `json:"sha256,omitempty"`
	Size    int64  `json:"size,omitempty"`
	UID     uint32 `json:"uid,omitempty"`
	Mode    uint32 `json:"mode,omitempty"`
	Nlink   uint64 `json:"nlink,omitempty"`
}

func (fact FileFact) MarshalJSON() ([]byte, error) {
	if !fact.Present {
		return []byte(`{"present":false}`), nil
	}
	type presentFact struct {
		Present bool   `json:"present"`
		Regular bool   `json:"regular"`
		SHA256  string `json:"sha256"`
		Size    int64  `json:"size"`
		UID     uint32 `json:"uid"`
		Mode    uint32 `json:"mode"`
		Nlink   uint64 `json:"nlink"`
	}
	return json.Marshal(presentFact{Present: true, Regular: fact.Regular, SHA256: fact.SHA256,
		Size: fact.Size, UID: fact.UID, Mode: fact.Mode, Nlink: fact.Nlink})
}

type Observation struct {
	Schema             string   `json:"schema"`
	Outcome            string   `json:"outcome"`
	StateSchema        string   `json:"state_schema"`
	StateStatus        string   `json:"state_status"`
	StateJobID         string   `json:"state_job_id,omitempty"`
	StateClaimEpoch    int64    `json:"state_claim_epoch,omitempty"`
	StateReleaseSHA256 string   `json:"state_release_sha256,omitempty"`
	StateFromVersion   string   `json:"state_from_version,omitempty"`
	Current            FileFact `json:"current"`
	Staged             FileFact `json:"staged"`
	Previous           FileFact `json:"previous"`
	Updater            FileFact `json:"updater"`
	Unit               FileFact `json:"unit"`
	PublicKey          FileFact `json:"public_key"`
	CapturedAt         string   `json:"captured_at"`
	EvidenceSHA256     string   `json:"evidence_sha256,omitempty"`
}

type observationPaths struct {
	state, current, staged, previous, updater, unit, publicKey string
}

var fixedObservationPaths = observationPaths{
	state:     "/opt/security-agent/update/state.json",
	current:   "/opt/security-agent/bin/security-agent",
	staged:    "/opt/security-agent/update/staged",
	previous:  "/opt/security-agent/update/previous",
	updater:   "/opt/security-agent/bin/security-agent-updater",
	unit:      "/etc/systemd/system/security-agent.service",
	publicKey: "/opt/security-agent/certs/release-signing.pub",
}

func ObserveFixed() (Observation, error) {
	return observePathsAt(fixedObservationPaths, time.Now().UTC())
}

func MarshalObservation(observation Observation) ([]byte, error) {
	if observation.Schema != ObservationSchemaV1 || observation.EvidenceSHA256 == "" {
		return nil, ErrObservationFailed
	}
	b, err := json.Marshal(observation)
	if err != nil || len(b) > 8<<10 {
		return nil, ErrObservationFailed
	}
	return b, nil
}

func observePathsAt(paths observationPaths, capturedAt time.Time) (Observation, error) {
	stateBytes, _, stateMissing, err := readObservedFile(paths.state, 8<<10, true, true)
	if err != nil {
		return Observation{}, ErrObservationFailed
	}
	_, current, _, err := readObservedFile(paths.current, MaxReleaseBytes, false, false)
	if err != nil {
		return Observation{}, ErrObservationFailed
	}
	_, staged, _, err := readObservedFile(paths.staged, MaxReleaseBytes, true, false)
	if err != nil {
		return Observation{}, ErrObservationFailed
	}
	_, previous, _, err := readObservedFile(paths.previous, MaxReleaseBytes, true, false)
	if err != nil {
		return Observation{}, ErrObservationFailed
	}
	_, updater, _, err := readObservedFile(paths.updater, MaxReleaseBytes, false, false)
	if err != nil {
		return Observation{}, ErrObservationFailed
	}
	_, unit, _, err := readObservedFile(paths.unit, 1<<20, false, false)
	if err != nil {
		return Observation{}, ErrObservationFailed
	}
	keyBytes, publicKey, _, err := readObservedFile(paths.publicKey, 1<<10, false, true)
	if err != nil {
		return Observation{}, ErrObservationFailed
	}

	observation := Observation{Schema: ObservationSchemaV1, StateSchema: "none", StateStatus: "none",
		Current: current, Staged: staged, Previous: previous, Updater: updater, Unit: unit,
		PublicKey: publicKey, CapturedAt: capturedAt.UTC().Format(time.RFC3339Nano)}
	if stateMissing {
		observation.Outcome = "no_durable_state"
	} else {
		state, stateErr := parseState(stateBytes)
		key, keyErr := parsePublicKey(keyBytes)
		if stateErr != nil || keyErr != nil || !verifyRelease(key, state.Release) {
			observation.Outcome = "invalid"
			observation.StateStatus = "invalid"
		} else {
			observation.Outcome = state.Status
			observation.StateSchema = state.Schema
			observation.StateStatus = state.Status
			observation.StateJobID = state.JobID
			observation.StateClaimEpoch = state.ClaimEpoch
			observation.StateReleaseSHA256 = state.Release.SHA256
			observation.StateFromVersion = state.FromVersion
		}
	}

	canonical, err := json.Marshal(observation)
	if err != nil || len(canonical) > 8<<10 {
		return Observation{}, ErrObservationFailed
	}
	digest := sha256.Sum256(canonical)
	observation.EvidenceSHA256 = hex.EncodeToString(digest[:])
	return observation, nil
}
