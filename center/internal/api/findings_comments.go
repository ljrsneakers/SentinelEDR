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
	// 4KiB语义正文在全量JSON \uXXXX 转义下最坏约6倍；原始信封留32KiB，
	// 仍在读取前有硬界且不会误拒合法有界正文。
	maxFindingCommentRequestBytes = 32 << 10
	maxFindingCommentJSONBytes    = 2 << 20
)

type findingCommentCreateBody struct {
	RequestID string `json:"request_id"`
	Body      string `json:"body"`
}

type findingCommentsResponse struct {
	Items        []storage.FindingComment `json:"items"`
	Count        int                      `json:"count"`
	Limit        int                      `json:"limit"`
	NextBeforeID string                   `json:"next_before_id,omitempty"`
}

func (h *FindingsHandler) listComments(w http.ResponseWriter, r *http.Request) {
	id, ok := normalizeUUIDSelector(r.PathValue("id"), false)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid finding id")
		return
	}
	query := r.URL.Query()
	if !requireSingletonQuery(w, query, "limit", "before_id") {
		return
	}
	limit := 0
	if raw := strings.TrimSpace(query.Get("limit")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid limit")
			return
		}
		limit = parsed
	}
	var beforeID int64
	if raw := strings.TrimSpace(query.Get("before_id")); raw != "" {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || parsed < 1 || strconv.FormatInt(parsed, 10) != raw {
			writeErr(w, http.StatusBadRequest, "invalid before_id")
			return
		}
		beforeID = parsed
	}
	effectiveLimit := storage.ClampFindingCommentLimit(limit)
	items, err := callAPIDependency(func() ([]storage.FindingComment, error) {
		return h.comments.ListFindingComments(r.Context(), storage.FindingCommentQuery{
			OrgID: orgScope(r), FindingID: id, Limit: limit, BeforeCommentID: beforeID,
		})
	})
	if err != nil {
		if isAPIError(err, storage.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "finding not found")
			return
		}
		logAPIFailure(h.log, apiFailureListFindingComments)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if storage.ValidateFindingComments(items, effectiveLimit) != nil {
		logAPIFailure(h.log, apiFailureListFindingComments)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	for i := range items {
		if items[i].FindingID != id {
			logAPIFailure(h.log, apiFailureListFindingComments)
			writeErr(w, http.StatusInternalServerError, "internal error")
			return
		}
	}
	if items == nil {
		items = []storage.FindingComment{}
	}
	response := findingCommentsResponse{Items: items, Count: len(items), Limit: effectiveLimit}
	if len(items) == effectiveLimit {
		response.NextBeforeID = items[len(items)-1].CommentID
	}
	if !writeFindingCommentJSON(w, http.StatusOK, response) {
		logAPIFailure(h.log, apiFailureListFindingComments)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *FindingsHandler) createComment(w http.ResponseWriter, r *http.Request) {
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
	body, ok := decodeFindingCommentBody(w, r)
	if !ok {
		return
	}
	result, err := callAPIDependency(func() (storage.FindingCommentWriteResult, error) {
		return h.comments.CreateFindingComment(r.Context(), storage.FindingCommentCreate{
			OrgID: claims.OrgID, ActorUserID: claims.UserID, FindingID: id,
			RequestID: body.RequestID, Body: body.Body,
		})
	})
	if err != nil {
		switch {
		case isAPIError(err, storage.ErrNotFound):
			writeErr(w, http.StatusNotFound, "finding not found")
		case isAPIError(err, storage.ErrFindingCommentActorUnauthorized):
			writeErr(w, http.StatusUnauthorized, "unauthorized")
		case isAPIError(err, storage.ErrFindingCommentRequestConflict):
			writeErr(w, http.StatusConflict, "comment request id already used")
		default:
			logAPIFailure(h.log, apiFailureCreateFindingComment)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
		return
	}
	comment := result.Comment
	if storage.ValidateFindingComments([]storage.FindingComment{comment}, 1) != nil ||
		comment.FindingID != id || comment.RequestID != body.RequestID ||
		comment.ActorUserID != claims.UserID || comment.Body != body.Body {
		logAPIFailure(h.log, apiFailureCreateFindingComment)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	status := http.StatusOK
	if result.Inserted {
		status = http.StatusCreated
	}
	if !writeFindingCommentJSON(w, status, comment) {
		logAPIFailure(h.log, apiFailureCreateFindingComment)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func decodeFindingCommentBody(w http.ResponseWriter, r *http.Request) (findingCommentCreateBody, bool) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxFindingCommentRequestBytes))
	if err != nil || len(raw) == 0 || !utf8.Valid(raw) || !hasUniqueJSONObjectKeys(raw) {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return findingCommentCreateBody{}, false
	}
	var body findingCommentCreateBody
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return findingCommentCreateBody{}, false
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return findingCommentCreateBody{}, false
	}
	requestID, ok := normalizeUUIDSelector(body.RequestID, false)
	body.Body = strings.TrimSpace(body.Body)
	if !ok || !storage.ValidFindingCommentBody(body.Body) {
		writeErr(w, http.StatusBadRequest, "invalid comment")
		return findingCommentCreateBody{}, false
	}
	body.RequestID = requestID
	return body, true
}

func writeFindingCommentJSON(w http.ResponseWriter, status int, value any) bool {
	var body bytes.Buffer
	if err := json.NewEncoder(&body).Encode(value); err != nil || body.Len() > maxFindingCommentJSONBytes {
		return false
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(body.Len()))
	w.WriteHeader(status)
	_, _ = w.Write(body.Bytes())
	return true
}
