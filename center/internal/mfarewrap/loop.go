// Package mfarewrap runs the opt-in, bounded API-side maintenance loop that
// re-encrypts TOTP secrets from the configured previous key to the active key.
// Recovery-code HMACs are intentionally outside this package: they are
// irreversible and can only leave the previous-key dependency through normal
// code consumption, regeneration, MFA disable, account reset, or deletion.
package mfarewrap

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

const DefaultInterval = 10 * time.Second

var ErrInvalidConfiguration = errors.New("mfa rewrap: invalid configuration")

type cryptographer interface {
	RewrapSecretToActive(string, string, []byte, []byte, []byte) (auth.MFARewrappedSecret, error)
}

type Loop struct {
	store    storage.MFARewrapStore
	crypto   cryptographer
	target   []byte
	source   []byte
	interval time.Duration
	log      *slog.Logger
	cursor   string
}

func New(store storage.MFARewrapStore, crypto cryptographer, targetIdentity, sourceIdentity []byte,
	interval time.Duration, log *slog.Logger,
) (*Loop, error) {
	if store == nil || crypto == nil || len(targetIdentity) != 32 || len(sourceIdentity) != 32 ||
		bytes.Equal(targetIdentity, sourceIdentity) {
		return nil, ErrInvalidConfiguration
	}
	if interval <= 0 {
		interval = DefaultInterval
	}
	if log == nil {
		log = slog.Default()
	}
	return &Loop{store: store, crypto: crypto, target: bytes.Clone(targetIdentity),
		source: bytes.Clone(sourceIdentity), interval: interval, log: log}, nil
}

// Run performs one bounded pass immediately and then once per interval. It is
// deliberately API-only: only API replicas hold MFA encryption keys. Every
// dependency call is panic-isolated and diagnostics never include identities,
// user IDs, ciphertext, errors, or recovered values.
func (l *Loop) Run(ctx context.Context) {
	if l == nil || ctx == nil || ctx.Err() != nil {
		return
	}
	logInfo(l.log, "MFA TOTP rewrap loop starting", "interval", l.interval.String(),
		"batch", storage.MFARewrapBatch)
	l.runOnce(ctx)
	ticker := time.NewTicker(l.interval)
	defer ticker.Stop()
	defer logInfo(l.log, "MFA TOTP rewrap loop stopped")
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			l.runOnce(ctx)
		}
	}
}

func (l *Loop) runOnce(ctx context.Context) {
	progress, failed := callProgress(l.store, ctx, "", l.target, l.source)
	if failed {
		if ctx.Err() == nil {
			logError(l.log, "MFA TOTP rewrap progress failed")
		}
		return
	}
	if progress.Phase != storage.MFARewrapActivePrevious {
		if progress.Phase == storage.MFARewrapMismatch {
			logError(l.log, "MFA TOTP rewrap key phase mismatch")
		}
		return
	}
	if progress.PreviousTOTP == 0 {
		l.cursor = ""
		logInfo(l.log, "MFA TOTP rewrap progress", "previous_totp", int64(0),
			"previous_recovery_sets", progress.PreviousRecoverySets)
		return
	}

	candidates, failed := callList(l.store, ctx, l.source, l.cursor)
	if failed {
		if ctx.Err() == nil {
			logError(l.log, "MFA TOTP rewrap candidate read failed")
		}
		return
	}
	if len(candidates) == 0 {
		// A stable UUID cursor prevents one malformed row from blocking later rows.
		// Reset only after reaching the end so rows inserted or changed behind the
		// cursor are revisited on the next bounded pass.
		l.cursor = ""
		return
	}
	defer func() {
		for i := range candidates {
			clearCandidate(&candidates[i])
		}
	}()

	var rewrapped, conflicts, failedRows int
	for i := range candidates {
		if ctx.Err() != nil {
			return
		}
		candidate := &candidates[i]
		l.cursor = candidate.UserID
		wrapped, cryptoFailed := callCrypto(l.crypto, candidate, l.source)
		if cryptoFailed || !validWrapped(wrapped, l.target) {
			failedRows++
			clearCandidate(candidate)
			clearWrapped(&wrapped)
			continue
		}
		changed, storeFailed := callCAS(l.store, ctx, storage.MFARewrapInput{
			OrgID: candidate.OrgID, UserID: candidate.UserID,
			OldCiphertext: candidate.Ciphertext, OldNonce: candidate.Nonce,
			SourceIdentity: l.source, NewCiphertext: wrapped.Ciphertext,
			NewNonce: wrapped.Nonce, TargetIdentity: l.target,
		})
		switch {
		case storeFailed:
			failedRows++
		case changed:
			rewrapped++
		default:
			conflicts++
		}
		clearCandidate(candidate)
		clearWrapped(&wrapped)
	}
	logInfo(l.log, "MFA TOTP rewrap batch completed", "examined", len(candidates),
		"rewrapped", rewrapped, "conflicts", conflicts, "failed", failedRows,
		"previous_totp_before", progress.PreviousTOTP,
		"previous_recovery_sets", progress.PreviousRecoverySets)
}

func callProgress(store storage.MFARewrapStore, ctx context.Context, orgID string,
	target, source []byte,
) (progress storage.MFARewrapProgress, failed bool) {
	defer func() {
		if recover() != nil {
			progress = storage.MFARewrapProgress{}
			failed = true
		}
	}()
	progress, err := store.MFARewrapProgress(ctx, orgID, target, source)
	if err != nil || progress.Phase < storage.MFARewrapMismatch ||
		progress.Phase > storage.MFARewrapActivePrevious || progress.PreviousTOTP < 0 ||
		progress.PreviousTOTP > storage.MaxLoginGeneration || progress.PreviousRecoverySets < 0 ||
		progress.PreviousRecoverySets > storage.MaxLoginGeneration ||
		(progress.Phase != storage.MFARewrapActivePrevious &&
			(progress.PreviousTOTP != 0 || progress.PreviousRecoverySets != 0)) {
		return storage.MFARewrapProgress{}, true
	}
	return progress, false
}

func callList(store storage.MFARewrapStore, ctx context.Context, source []byte,
	cursor string,
) (items []storage.MFARewrapCandidate, failed bool) {
	defer func() {
		if recover() != nil {
			items = nil
			failed = true
		}
	}()
	items, err := store.ListMFARewrapCandidates(ctx, source, cursor, storage.MFARewrapBatch)
	if err != nil || len(items) > storage.MFARewrapBatch {
		return nil, true
	}
	items = append([]storage.MFARewrapCandidate(nil), items...)
	previousID := cursor
	for i := range items {
		item := &items[i]
		if !storage.ValidLoginUUID(item.OrgID) || !storage.ValidLoginUUID(item.UserID) ||
			(previousID != "" && item.UserID <= previousID) || len(item.Ciphertext) != 36 ||
			len(item.Nonce) != 12 {
			return nil, true
		}
		previousID = item.UserID
		item.Ciphertext = bytes.Clone(item.Ciphertext)
		item.Nonce = bytes.Clone(item.Nonce)
	}
	return items, false
}

func callCrypto(crypto cryptographer, candidate *storage.MFARewrapCandidate,
	source []byte,
) (wrapped auth.MFARewrappedSecret, failed bool) {
	defer func() {
		if recover() != nil {
			clearWrapped(&wrapped)
			failed = true
		}
	}()
	wrapped, err := crypto.RewrapSecretToActive(candidate.OrgID, candidate.UserID,
		candidate.Ciphertext, candidate.Nonce, source)
	return wrapped, err != nil
}

func callCAS(store storage.MFARewrapStore, ctx context.Context,
	input storage.MFARewrapInput,
) (changed, failed bool) {
	defer func() {
		if recover() != nil {
			changed = false
			failed = true
		}
	}()
	changed, err := store.CASRewrapMFASecret(ctx, input)
	return changed, err != nil
}

func validWrapped(wrapped auth.MFARewrappedSecret, target []byte) bool {
	return len(wrapped.Ciphertext) == 36 && len(wrapped.Nonce) == 12 &&
		len(wrapped.KeyIdentity) == 32 && bytes.Equal(wrapped.KeyIdentity, target)
}

func clearCandidate(candidate *storage.MFARewrapCandidate) {
	if candidate == nil {
		return
	}
	clear(candidate.Ciphertext)
	clear(candidate.Nonce)
}

func clearWrapped(wrapped *auth.MFARewrappedSecret) {
	if wrapped == nil {
		return
	}
	clear(wrapped.Ciphertext)
	clear(wrapped.Nonce)
	clear(wrapped.KeyIdentity)
}

func logInfo(log *slog.Logger, message string, args ...any) {
	if log == nil {
		return
	}
	defer func() { _ = recover() }()
	log.Info(message, args...)
}

func logError(log *slog.Logger, message string) {
	if log == nil {
		return
	}
	defer func() { _ = recover() }()
	log.Error(message)
}
