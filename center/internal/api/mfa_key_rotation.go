package api

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

var ErrMFAKeyRotationConfiguration = errors.New("api: invalid mfa key rotation configuration")

type mfaRewrapProgressReader interface {
	MFARewrapProgress(context.Context, string, []byte, []byte) (storage.MFARewrapProgress, error)
}

type MFAKeyRotationView struct {
	Scope                         string `json:"scope"`
	Phase                         string `json:"phase"`
	AutomationEnabled             bool   `json:"automation_enabled"`
	PreviousTOTPRemaining         int64  `json:"previous_totp_remaining"`
	PreviousRecoverySetsRemaining int64  `json:"previous_recovery_sets_remaining"`
}

type MFAKeyRotationHandler struct {
	store   mfaRewrapProgressReader
	target  []byte
	source  []byte
	enabled bool
	log     *slog.Logger
}

func NewMFAKeyRotationHandler(store mfaRewrapProgressReader, targetIdentity, sourceIdentity []byte,
	enabled bool, log *slog.Logger,
) (*MFAKeyRotationHandler, error) {
	if store == nil || len(targetIdentity) != 32 ||
		(len(sourceIdentity) != 0 && (len(sourceIdentity) != 32 || bytes.Equal(targetIdentity, sourceIdentity))) ||
		(enabled && len(sourceIdentity) == 0) {
		return nil, ErrMFAKeyRotationConfiguration
	}
	if log == nil {
		log = slog.Default()
	}
	return &MFAKeyRotationHandler{store: store, target: bytes.Clone(targetIdentity),
		source: bytes.Clone(sourceIdentity), enabled: enabled, log: log}, nil
}

func (h *MFAKeyRotationHandler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/settings/mfa-key-rotation", h.get)
}

func (h *MFAKeyRotationHandler) get(w http.ResponseWriter, r *http.Request) {
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	view := MFAKeyRotationView{Scope: "organization", Phase: "single_key",
		AutomationEnabled: h.enabled}
	if len(h.source) != 0 {
		progress, err := callAPIDependency(func() (storage.MFARewrapProgress, error) {
			return h.store.MFARewrapProgress(r.Context(), claims.OrgID, h.target, h.source)
		})
		if err != nil || !validMFAKeyRotationProgress(progress) ||
			progress.Phase == storage.MFARewrapMismatch {
			logAPIFailure(h.log, apiFailureGetMFAKeyRotation)
			writeErr(w, http.StatusServiceUnavailable, "MFA key rotation status unavailable")
			return
		}
		switch progress.Phase {
		case storage.MFARewrapPrepared:
			view.Phase = "prepared"
		case storage.MFARewrapActivePrevious:
			view.Phase = "active_previous"
			view.PreviousTOTPRemaining = progress.PreviousTOTP
			view.PreviousRecoverySetsRemaining = progress.PreviousRecoverySets
		default:
			logAPIFailure(h.log, apiFailureGetMFAKeyRotation)
			writeErr(w, http.StatusServiceUnavailable, "MFA key rotation status unavailable")
			return
		}
	}
	if !writeBoundedAccountJSON(w, http.StatusOK, view) {
		logAPIFailure(h.log, apiFailureGetMFAKeyRotation)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func validMFAKeyRotationProgress(progress storage.MFARewrapProgress) bool {
	return progress.Phase >= storage.MFARewrapMismatch &&
		progress.Phase <= storage.MFARewrapActivePrevious && progress.PreviousTOTP >= 0 &&
		progress.PreviousTOTP <= storage.MaxLoginGeneration && progress.PreviousRecoverySets >= 0 &&
		progress.PreviousRecoverySets <= storage.MaxLoginGeneration &&
		(progress.Phase == storage.MFARewrapActivePrevious ||
			(progress.PreviousTOTP == 0 && progress.PreviousRecoverySets == 0))
}
