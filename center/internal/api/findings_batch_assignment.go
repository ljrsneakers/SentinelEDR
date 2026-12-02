package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

const (
	maxFindingBatchAssignmentBodyBytes = 32 << 10
	maxFindingBatchAssignmentJSONBytes = 1 << 20
)

type findingBatchAssignmentBody struct {
	AssigneeUserID json.RawMessage                      `json:"assignee_user_id"`
	Items          []storage.FindingAssignmentBatchItem `json:"items"`
}

func (h *FindingsHandler) batchUpdateAssignment(w http.ResponseWriter, r *http.Request) {
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if !validSingleJSONContentType(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}
	if !hasNoContentEncoding(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content encoding is not supported")
		return
	}
	body, assigneeID, ok := decodeFindingBatchAssignmentBody(w, r, claims.OrgID, claims.UserID)
	if !ok {
		return
	}
	update := storage.FindingAssignmentBatchUpdate{
		OrgID: claims.OrgID, ActorUserID: claims.UserID, AssigneeUserID: assigneeID, Items: body.Items,
	}
	result, err := callAPIDependency(func() (storage.FindingAssignmentBatchResult, error) {
		return h.batchAssignment.BatchUpdateFindingAssignment(r.Context(), update)
	})
	if err != nil {
		switch {
		case isAPIError(err, storage.ErrNotFound):
			writeErr(w, http.StatusNotFound, "one or more findings not found")
		case isAPIError(err, storage.ErrFindingAssigneeUnavailable):
			writeErr(w, http.StatusNotFound, "assignee not found")
		case isAPIError(err, storage.ErrFindingAssignmentVersionConflict):
			writeErr(w, http.StatusConflict, "one or more finding assignments changed; reload and retry")
		case isAPIError(err, storage.ErrFindingAssignmentActorUnauthorized):
			writeErr(w, http.StatusUnauthorized, "unauthorized")
		default:
			logAPIFailure(h.log, apiFailureBatchUpdateFindingAssignment)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
		return
	}
	if storage.ValidateFindingAssignmentBatchResult(result, body.Items, assigneeID) != nil ||
		!writeFindingBatchAssignmentJSON(w, result) {
		logAPIFailure(h.log, apiFailureBatchUpdateFindingAssignment)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func decodeFindingBatchAssignmentBody(w http.ResponseWriter, r *http.Request, orgID, actorID string) (findingBatchAssignmentBody, string, bool) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxFindingBatchAssignmentBodyBytes))
	if err != nil || len(raw) == 0 || !utf8.Valid(raw) || !hasUniqueJSONObjectKeys(raw) {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return findingBatchAssignmentBody{}, "", false
	}
	var body findingBatchAssignmentBody
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil || len(body.AssigneeUserID) == 0 {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return findingBatchAssignmentBody{}, "", false
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return findingBatchAssignmentBody{}, "", false
	}

	assigneeID := ""
	if !bytes.Equal(bytes.TrimSpace(body.AssigneeUserID), []byte("null")) {
		var candidate string
		if err := json.Unmarshal(body.AssigneeUserID, &candidate); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid assignee_user_id")
			return findingBatchAssignmentBody{}, "", false
		}
		candidate = strings.TrimSpace(candidate)
		var normalized bool
		assigneeID, normalized = normalizeUUIDSelector(candidate, false)
		if !normalized {
			writeErr(w, http.StatusBadRequest, "invalid assignee_user_id")
			return findingBatchAssignmentBody{}, "", false
		}
	}
	for i := range body.Items {
		id, normalized := normalizeUUIDSelector(body.Items[i].FindingID, false)
		if !normalized {
			writeErr(w, http.StatusBadRequest, "invalid batch assignment update")
			return findingBatchAssignmentBody{}, "", false
		}
		body.Items[i].FindingID = id
	}
	if storage.ValidateFindingAssignmentBatchUpdate(storage.FindingAssignmentBatchUpdate{
		OrgID: orgID, ActorUserID: actorID, AssigneeUserID: assigneeID, Items: body.Items,
	}) != nil {
		writeErr(w, http.StatusBadRequest, "invalid batch assignment update")
		return findingBatchAssignmentBody{}, "", false
	}
	return body, assigneeID, true
}

func writeFindingBatchAssignmentJSON(w http.ResponseWriter, result storage.FindingAssignmentBatchResult) bool {
	var body bytes.Buffer
	if err := json.NewEncoder(&body).Encode(result); err != nil || body.Len() > maxFindingBatchAssignmentJSONBytes {
		return false
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(body.Len()))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body.Bytes())
	return true
}
