package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

const maxFindingWorkloadJSONBytes = 256

type findingWorkloadResponse struct {
	MyActive         int64 `json:"my_active"`
	UnassignedActive int64 `json:"unassigned_active"`
}

// getWorkload derives both organization and user identities exclusively from the
// verified JWT claims. There is deliberately no query parameter that can select
// another user's workload.
func (h *FindingsHandler) getWorkload(w http.ResponseWriter, r *http.Request) {
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthenticated")
		return
	}

	value, err := callAPIDependency(func() (storage.FindingWorkload, error) {
		return h.workload.GetFindingWorkload(r.Context(), claims.OrgID, claims.UserID)
	})
	if err != nil || storage.ValidateFindingWorkload(value) != nil {
		logAPIFailure(h.log, apiFailureGetFindingWorkload)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}

	response := findingWorkloadResponse{
		MyActive:         value.MyActive,
		UnassignedActive: value.UnassignedActive,
	}
	var body bytes.Buffer
	if err := json.NewEncoder(&body).Encode(response); err != nil || body.Len() > maxFindingWorkloadJSONBytes {
		logAPIFailure(h.log, apiFailureGetFindingWorkload)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(body.Len()))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body.Bytes())
}
