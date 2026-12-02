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
	maxFindingAssignmentBodyBytes = 256
	maxFindingAssignmentJSONBytes = 1 << 20
)

type findingAssignmentBody struct {
	AssigneeUserID            json.RawMessage `json:"assignee_user_id"`
	ExpectedAssignmentVersion int64           `json:"expected_assignment_version"`
}

type assignableFindingUsersResponse struct {
	Items []storage.AssignableFindingUser `json:"items"`
	Count int                             `json:"count"`
}

func (h *FindingsHandler) getAssignment(w http.ResponseWriter, r *http.Request) {
	id, ok := normalizeUUIDSelector(r.PathValue("id"), false)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid finding id")
		return
	}
	result, err := callAPIDependency(func() (storage.FindingAssignment, error) {
		return h.assignment.GetFindingAssignment(r.Context(), orgScope(r), id)
	})
	if err != nil {
		if isAPIError(err, storage.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "finding not found")
			return
		}
		logAPIFailure(h.log, apiFailureGetFindingAssignment)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if storage.ValidateFindingAssignment(result) != nil || result.FindingID != id ||
		!writeFindingAssignmentJSON(w, result) {
		logAPIFailure(h.log, apiFailureGetFindingAssignment)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *FindingsHandler) listAssignableUsers(w http.ResponseWriter, r *http.Request) {
	items, err := callAPIDependency(func() ([]storage.AssignableFindingUser, error) {
		return h.assignment.ListAssignableFindingUsers(r.Context(), orgScope(r))
	})
	if err != nil || storage.ValidateAssignableFindingUsers(items) != nil {
		logAPIFailure(h.log, apiFailureListFindingAssignees)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if items == nil {
		items = []storage.AssignableFindingUser{}
	}
	if !writeFindingAssignmentJSON(w, assignableFindingUsersResponse{Items: items, Count: len(items)}) {
		logAPIFailure(h.log, apiFailureListFindingAssignees)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *FindingsHandler) updateAssignment(w http.ResponseWriter, r *http.Request) {
	id, ok := normalizeUUIDSelector(r.PathValue("id"), false)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid finding id")
		return
	}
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
	body, assigneeID, ok := decodeFindingAssignmentBody(w, r)
	if !ok || body.ExpectedAssignmentVersion < 1 ||
		body.ExpectedAssignmentVersion >= storage.MaxFindingVersion {
		if ok {
			writeErr(w, http.StatusBadRequest, "invalid assignment update")
		}
		return
	}

	result, err := callAPIDependency(func() (storage.FindingAssignment, error) {
		return h.assignment.UpdateFindingAssignment(r.Context(), storage.FindingAssignmentUpdate{
			OrgID: claims.OrgID, ActorUserID: claims.UserID, FindingID: id,
			AssigneeUserID: assigneeID, ExpectedAssignmentVersion: body.ExpectedAssignmentVersion,
		})
	})
	if err != nil {
		switch {
		case isAPIError(err, storage.ErrNotFound):
			writeErr(w, http.StatusNotFound, "finding not found")
		case isAPIError(err, storage.ErrFindingAssigneeUnavailable):
			writeErr(w, http.StatusNotFound, "assignee not found")
		case isAPIError(err, storage.ErrFindingAssignmentVersionConflict):
			writeErr(w, http.StatusConflict, "finding assignment changed; reload and retry")
		case isAPIError(err, storage.ErrFindingAssignmentActorUnauthorized):
			writeErr(w, http.StatusUnauthorized, "unauthorized")
		default:
			logAPIFailure(h.log, apiFailureUpdateFindingAssignment)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
		return
	}
	if storage.ValidateFindingAssignment(result) != nil || result.FindingID != id ||
		result.AssigneeUserID != assigneeID || result.AssignmentVersion < body.ExpectedAssignmentVersion ||
		!writeFindingAssignmentJSON(w, result) {
		logAPIFailure(h.log, apiFailureUpdateFindingAssignment)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func decodeFindingAssignmentBody(w http.ResponseWriter, r *http.Request) (findingAssignmentBody, string, bool) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxFindingAssignmentBodyBytes))
	if err != nil || len(raw) == 0 || !utf8.Valid(raw) || !hasUniqueJSONObjectKeys(raw) {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return findingAssignmentBody{}, "", false
	}
	var body findingAssignmentBody
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil || len(body.AssigneeUserID) == 0 {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return findingAssignmentBody{}, "", false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return findingAssignmentBody{}, "", false
	}
	if bytes.Equal(bytes.TrimSpace(body.AssigneeUserID), []byte("null")) {
		return body, "", true
	}
	var candidate string
	if err := json.Unmarshal(body.AssigneeUserID, &candidate); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid assignee_user_id")
		return findingAssignmentBody{}, "", false
	}
	candidate = strings.TrimSpace(candidate)
	normalized, ok := normalizeUUIDSelector(candidate, false)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid assignee_user_id")
		return findingAssignmentBody{}, "", false
	}
	return body, normalized, true
}

func writeFindingAssignmentJSON(w http.ResponseWriter, value any) bool {
	var body bytes.Buffer
	if err := json.NewEncoder(&body).Encode(value); err != nil || body.Len() > maxFindingAssignmentJSONBytes {
		return false
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(body.Len()))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body.Bytes())
	return true
}
