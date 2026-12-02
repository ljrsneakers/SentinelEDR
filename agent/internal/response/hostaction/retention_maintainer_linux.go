//go:build linux

package hostaction

import (
	"encoding/json"
	"sync"

	bolt "go.etcd.io/bbolt"
)

type retentionCandidate struct {
	quarantineRequestID string
	restoreRequestID    string
}

// RetentionMaintainer owns immutable local retention authority and a bounded
// in-memory scan cursor. The durable source of truth remains the three ledger
// buckets owned by FileExecutor.
type RetentionMaintainer struct {
	mu       sync.Mutex
	executor *FileExecutor
	policy   QuarantineRetentionPolicy
	holds    map[string]struct{}
	batch    int
	cursor   string
}

func OpenRetentionMaintainer(executor *FileExecutor,
	cfg RetentionMaintenanceConfig,
) (*RetentionMaintainer, error) {
	if executor == nil || !validRetentionPolicy(cfg.Policy) || cfg.BatchSize <= 0 ||
		cfg.BatchSize > MaxRetentionSweepBatch || len(cfg.EvidenceHoldIDs) > maxLedgerEntries {
		return nil, ErrExecutorUnavailable
	}
	executor.mu.Lock()
	defer executor.mu.Unlock()
	if executor.closed || executor.ledger == nil {
		return nil, ErrExecutorUnavailable
	}
	localHolds, err := executor.loadRetentionEvidenceHolds()
	if err != nil || len(localHolds)+len(cfg.EvidenceHoldIDs) > maxLedgerEntries {
		return nil, ErrExecutorUnavailable
	}
	holds := make(map[string]struct{}, len(localHolds)+len(cfg.EvidenceHoldIDs))
	for _, requestID := range localHolds {
		holds[requestID] = struct{}{}
	}
	configuredHolds := make(map[string]struct{}, len(cfg.EvidenceHoldIDs))
	for _, requestID := range cfg.EvidenceHoldIDs {
		if !validUUID(requestID) {
			return nil, ErrExecutorUnavailable
		}
		if _, duplicate := configuredHolds[requestID]; duplicate {
			return nil, ErrExecutorUnavailable
		}
		configuredHolds[requestID] = struct{}{}
		holds[requestID] = struct{}{}
	}
	return &RetentionMaintainer{
		executor: executor, policy: cfg.Policy, holds: holds, batch: cfg.BatchSize,
	}, nil
}

// Sweep processes at most one bounded page. It is panic-contained and returns
// aggregate counters only; callers must not infer an individual object result.
func (m *RetentionMaintainer) Sweep() (result RetentionSweepResult) {
	defer func() {
		if recover() != nil {
			result = RetentionSweepResult{Failed: 1}
		}
		if m != nil && m.executor != nil {
			m.executor.writeRetentionStatus(result)
		}
	}()
	if m == nil || m.executor == nil || !validRetentionPolicy(m.policy) ||
		m.batch <= 0 || m.batch > MaxRetentionSweepBatch {
		return RetentionSweepResult{Failed: 1}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	candidates, next, err := m.executor.nextRetentionCandidates(m.cursor, m.batch)
	if err != nil {
		return RetentionSweepResult{Failed: 1}
	}
	m.cursor = next
	for _, candidate := range candidates {
		result.Scanned++
		_, held := m.holds[candidate.quarantineRequestID]
		purge := m.executor.PurgeQuarantine(m.policy, QuarantineRetentionRequest{
			QuarantineRequestID: candidate.quarantineRequestID,
			RestoreRequestID:    candidate.restoreRequestID,
			EvidenceHold:        held,
		})
		switch purge.Outcome {
		case OutcomeSucceeded:
			result.Purged++
		case OutcomeRejected, OutcomeStaleOrUnsafe:
			result.Retained++
		default:
			result.Failed++
		}
	}
	return result
}

func (e *FileExecutor) nextRetentionCandidates(after string, limit int) (
	[]retentionCandidate, string, error,
) {
	if e == nil || limit <= 0 || limit > MaxRetentionSweepBatch {
		return nil, "", ErrExecutorUnavailable
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || e.ledger == nil {
		return nil, "", ErrExecutorUnavailable
	}
	return e.ledger.nextRetentionCandidates(after, limit)
}

func (l *fileLedger) nextRetentionCandidates(after string, limit int) (
	[]retentionCandidate, string, error,
) {
	if l == nil || l.db == nil || limit <= 0 || limit > MaxRetentionSweepBatch ||
		after != "" && !validUUID(after) {
		return nil, "", ErrExecutorUnavailable
	}
	candidates := make([]retentionCandidate, 0, limit)
	var next string
	err := l.db.View(func(tx *bolt.Tx) error {
		restoreBucket := tx.Bucket([]byte(restoreBucketName))
		retentionBucket := tx.Bucket([]byte(retentionBucketName))
		if restoreBucket == nil || retentionBucket == nil {
			return ErrExecutorUnavailable
		}
		cursor := restoreBucket.Cursor()
		key, value := cursor.First()
		if after != "" {
			key, value = cursor.Seek([]byte(after))
			if key != nil && string(key) == after {
				key, value = cursor.Next()
			}
		}
		seen := make(map[string]struct{}, limit)
		last := ""
		scanned := 0
		for key != nil && scanned < limit {
			if !validUUID(string(key)) || len(value) == 0 || len(value) > maxRestoreLedgerRecordBytes {
				return ErrExecutorUnavailable
			}
			var restoreRecord restoreLedgerRecord
			if json.Unmarshal(value, &restoreRecord) != nil || !validRestoreLedgerRecord(restoreRecord) {
				return ErrExecutorUnavailable
			}
			last = string(key)
			scanned++
			if restoreRecord.Version == 2 && restoreRecord.State == restoreSucceeded {
				// A single quarantine object may accumulate more than one succeeded
				// restore record through legitimate operations (restore, delete the
				// restored file on disk, then restore again while the vault object is
				// still inside its retention window). That is a valid ledger state, not
				// corruption: the first record already produced a purge candidate for
				// this QuarantineRequestID and PurgeQuarantine's fingerprint guard
				// blocks any double action, so the duplicate is skipped. Returning an
				// error here would abort the whole page while Sweep leaves the cursor
				// unadvanced, permanently wedging all retention cleanup.
				if _, duplicate := seen[restoreRecord.QuarantineRequestID]; duplicate {
					key, value = cursor.Next()
					continue
				}
				seen[restoreRecord.QuarantineRequestID] = struct{}{}
				retentionValue := retentionBucket.Get([]byte(restoreRecord.QuarantineRequestID))
				if retentionValue != nil {
					if len(retentionValue) > maxRetentionLedgerRecordBytes {
						return ErrExecutorUnavailable
					}
					var retentionRecord retentionLedgerRecord
					if json.Unmarshal(retentionValue, &retentionRecord) != nil ||
						!validRetentionLedgerRecord(retentionRecord) {
						return ErrExecutorUnavailable
					}
					if retentionRecord.State != retentionPrepared {
						key, value = cursor.Next()
						continue
					}
				}
				candidates = append(candidates, retentionCandidate{
					quarantineRequestID: restoreRecord.QuarantineRequestID,
					restoreRequestID:    string(key),
				})
			}
			key, value = cursor.Next()
		}
		if key != nil {
			next = last
		}
		return nil
	})
	if err != nil {
		return nil, "", ErrExecutorUnavailable
	}
	return candidates, next, nil
}
