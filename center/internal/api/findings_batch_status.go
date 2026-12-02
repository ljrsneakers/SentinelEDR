package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"unicode/utf8"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

const (
	maxFindingBatchStatusBodyBytes = 32 << 10
	maxFindingBatchStatusJSONBytes = 64 << 10
)

type findingBatchStatusBody struct {
	Status string                           `json:"status"`
	Items  []storage.FindingStatusBatchItem `json:"items"`
}

func (h *FindingsHandler) batchUpdateStatus(w http.ResponseWriter, r *http.Request) {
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
	body, ok := decodeFindingBatchStatusBody(w, r, claims.OrgID, claims.UserID)
	if !ok {
		return
	}
	update := storage.FindingStatusBatchUpdate{OrgID: claims.OrgID, ActorUserID: claims.UserID,
		Status: body.Status, Items: body.Items}
	result, err := callAPIDependency(func() (storage.FindingStatusBatchResult, error) {
		return h.batchWriter.BatchUpdateFindingStatus(r.Context(), update)
	})
	if err != nil {
		switch {
		case isAPIError(err, storage.ErrNotFound):
			writeErr(w, http.StatusNotFound, "one or more findings not found")
		case isAPIError(err, storage.ErrFindingStatusVersionConflict):
			writeErr(w, http.StatusConflict, "one or more findings changed; reload and retry")
		case isAPIError(err, storage.ErrFindingStatusActorUnauthorized):
			writeErr(w, http.StatusUnauthorized, "unauthorized")
		default:
			logAPIFailure(h.log, apiFailureBatchUpdateFindingStatus)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
		return
	}
	if storage.ValidateFindingStatusBatchResult(result, body.Items, body.Status) != nil ||
		!writeFindingBatchStatusJSON(w, result) {
		logAPIFailure(h.log, apiFailureBatchUpdateFindingStatus)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func decodeFindingBatchStatusBody(w http.ResponseWriter, r *http.Request, orgID, actorID string) (findingBatchStatusBody, bool) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxFindingBatchStatusBodyBytes))
	if err != nil || len(raw) == 0 || !utf8.Valid(raw) || !hasUniqueJSONObjectKeys(raw) {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return findingBatchStatusBody{}, false
	}
	var body findingBatchStatusBody
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return findingBatchStatusBody{}, false
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return findingBatchStatusBody{}, false
	}
	for i := range body.Items {
		id, ok := normalizeUUIDSelector(body.Items[i].FindingID, false)
		if !ok {
			writeErr(w, http.StatusBadRequest, "invalid batch status update")
			return findingBatchStatusBody{}, false
		}
		body.Items[i].FindingID = id
	}
	if storage.ValidateFindingStatusBatchUpdate(storage.FindingStatusBatchUpdate{
		OrgID: orgID, ActorUserID: actorID, Status: body.Status, Items: body.Items,
	}) != nil {
		writeErr(w, http.StatusBadRequest, "invalid batch status update")
		return findingBatchStatusBody{}, false
	}
	return body, true
}

func writeFindingBatchStatusJSON(w http.ResponseWriter, result storage.FindingStatusBatchResult) bool {
	var body bytes.Buffer
	if err := json.NewEncoder(&body).Encode(result); err != nil || body.Len() > maxFindingBatchStatusJSONBytes {
		return false
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(body.Len()))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body.Bytes())
	return true
}
