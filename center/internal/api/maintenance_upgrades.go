package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

const maxMaintenanceUpgradeBody = 4 << 10

type maintenanceReleaseVerifier interface {
	Verify(context.Context, storage.MaintenanceRelease) error
}

type MaintenanceUpgradesHandler struct {
	store    storage.MaintenanceUpgradeStore
	verifier maintenanceReleaseVerifier
	log      *slog.Logger
}

func NewMaintenanceUpgradesHandler(store storage.MaintenanceUpgradeStore, log *slog.Logger) *MaintenanceUpgradesHandler {
	if log == nil {
		log = slog.Default()
	}
	return &MaintenanceUpgradesHandler{store: store, log: log}
}

func (h *MaintenanceUpgradesHandler) WithReleaseVerifier(verifier maintenanceReleaseVerifier) *MaintenanceUpgradesHandler {
	if h != nil {
		h.verifier = verifier
	}
	return h
}

func (h *MaintenanceUpgradesHandler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/agent-maintenance-releases", h.listReleases)
	mux.HandleFunc("POST /api/v1/agent-maintenance-releases", h.registerRelease)
	mux.HandleFunc("GET /api/v1/agent-maintenance-upgrades", h.listUpgrades)
	mux.HandleFunc("POST /api/v1/agent-maintenance-upgrades", h.enqueue)
}

// maintenanceReleaseView 是维护发行的安全投影。登记 201 时 Store 只返回 error、不回传入库时刻，
// CreatedAt 为零值；omitzero 省略它而不是回显 0001-01-01（M4.506a / D-45）。目录读取由 Store
// 验证为非零，任务中的发行时间来自 NOT NULL 列，二者照常输出。
type maintenanceReleaseView struct {
	ID           string    `json:"release_id"`
	Version      string    `json:"target_version"`
	Tool         string    `json:"tool"`
	Architecture string    `json:"architecture"`
	Size         int64     `json:"size"`
	CreatedAt    time.Time `json:"created_at,omitzero"`
}

type maintenanceUpgradeView struct {
	ID          string                 `json:"id"`
	AgentID     string                 `json:"agent_id"`
	Release     maintenanceReleaseView `json:"release"`
	FromVersion string                 `json:"from_version"`
	Status      string                 `json:"status"`
	CreatedAt   time.Time              `json:"created_at"`
	DeliveredAt *time.Time             `json:"delivered_at,omitempty"`
	StagedAt    *time.Time             `json:"staged_at,omitempty"`
	ActivatedAt *time.Time             `json:"activated_at,omitempty"`
	CompletedAt *time.Time             `json:"completed_at,omitempty"`
}

func maintenanceReleaseProjection(release storage.MaintenanceRelease) maintenanceReleaseView {
	return maintenanceReleaseView{ID: release.ID, Version: release.Version, Tool: release.Tool,
		Architecture: release.Architecture, Size: release.Size, CreatedAt: release.CreatedAt}
}

func maintenanceUpgradeProjection(job storage.MaintenanceUpgradeJob) maintenanceUpgradeView {
	return maintenanceUpgradeView{ID: job.ID, AgentID: job.AgentID,
		Release: maintenanceReleaseProjection(job.Release), FromVersion: job.FromVersion,
		Status: job.Status, CreatedAt: job.CreatedAt, DeliveredAt: job.DeliveredAt,
		StagedAt: job.StagedAt, ActivatedAt: job.ActivatedAt, CompletedAt: job.CompletedAt}
}

func (h *MaintenanceUpgradesHandler) listReleases(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.store == nil {
		writeErr(w, http.StatusServiceUnavailable, "maintenance release service unavailable")
		return
	}
	items, err := callAPIDependency(func() ([]storage.MaintenanceRelease, error) {
		return h.store.ListMaintenanceReleases(r.Context())
	})
	if err != nil {
		logAPIFailure(h.log, apiFailureListMaintenanceReleases)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	views := make([]maintenanceReleaseView, 0, len(items))
	for _, item := range items {
		views = append(views, maintenanceReleaseProjection(item))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": views, "count": len(views)})
}

func (h *MaintenanceUpgradesHandler) listUpgrades(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.store == nil {
		writeErr(w, http.StatusServiceUnavailable, "maintenance upgrade service unavailable")
		return
	}
	items, err := callAPIDependency(func() ([]storage.MaintenanceUpgradeJob, error) {
		return h.store.ListMaintenanceUpgrades(r.Context(), orgScope(r))
	})
	if err != nil {
		logAPIFailure(h.log, apiFailureListMaintenanceUpgrades)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	views := make([]maintenanceUpgradeView, 0, len(items))
	for _, item := range items {
		views = append(views, maintenanceUpgradeProjection(item))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": views, "count": len(views)})
}

func (h *MaintenanceUpgradesHandler) registerRelease(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.store == nil || h.verifier == nil {
		writeErr(w, http.StatusServiceUnavailable, "maintenance release service unavailable")
		return
	}
	release, ok := decodeMaintenanceRelease(w, r)
	if !ok {
		return
	}
	// 校验器解析不可信 ELF 制品，其 panic 与 Store panic 一样只在本调用点合成为固定 500；
	// 普通校验失败仍是 422（#91/#112）。
	if err := callAPIDependencyError(func() error { return h.verifier.Verify(r.Context(), release) }); err != nil {
		if isAPIError(err, errAPIDependencyPanic) {
			logAPIFailure(h.log, apiFailureVerifyMaintenanceRelease)
			writeErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeErr(w, http.StatusUnprocessableEntity, "maintenance release verification failed")
		return
	}
	err := callAPIDependencyError(func() error { return h.store.RegisterMaintenanceRelease(r.Context(), release) })
	switch {
	case err == nil:
		writeJSON(w, http.StatusCreated, maintenanceReleaseProjection(release))
	case isAPIError(err, storage.ErrMaintenanceUpgradeConflict):
		writeErr(w, http.StatusConflict, "maintenance release identity conflict")
	case isAPIError(err, storage.ErrInvalidMaintenanceRelease):
		writeErr(w, http.StatusUnprocessableEntity, "maintenance release verification failed")
	default:
		logAPIFailure(h.log, apiFailureRegisterMaintenanceRelease)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func decodeMaintenanceRelease(w http.ResponseWriter, r *http.Request) (storage.MaintenanceRelease, bool) {
	if !validSingleJSONContentType(r) || !hasNoContentEncoding(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return storage.MaintenanceRelease{}, false
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxMaintenanceUpgradeBody))
	if err != nil || len(raw) == 0 || !utf8.Valid(raw) || !hasUniqueJSONObjectKeys(raw) {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return storage.MaintenanceRelease{}, false
	}
	var release *storage.MaintenanceRelease
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&release) != nil || release == nil || decoder.Decode(&struct{}{}) != io.EOF ||
		storage.ValidateMaintenanceRelease(*release) != nil || !release.CreatedAt.IsZero() {
		writeErr(w, http.StatusBadRequest, "invalid maintenance release manifest")
		return storage.MaintenanceRelease{}, false
	}
	return *release, true
}

type maintenanceUpgradeBody struct {
	AgentID   string `json:"agent_id"`
	ReleaseID string `json:"release_id"`
}

func (h *MaintenanceUpgradesHandler) enqueue(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.store == nil {
		writeErr(w, http.StatusServiceUnavailable, "maintenance upgrade service unavailable")
		return
	}
	if !validSingleJSONContentType(r) || !hasNoContentEncoding(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxMaintenanceUpgradeBody))
	if err != nil || len(raw) == 0 || !utf8.Valid(raw) || !hasUniqueJSONObjectKeys(raw) {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	var body *maintenanceUpgradeBody
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&body) != nil || body == nil || decoder.Decode(&struct{}{}) != io.EOF {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	body.AgentID = strings.ToLower(strings.TrimSpace(body.AgentID))
	body.ReleaseID = strings.TrimSpace(body.ReleaseID)
	if !validAPIUUID(body.AgentID) || body.ReleaseID == "" || len(body.ReleaseID) > 64 ||
		strings.ContainsAny(body.ReleaseID, "\x00\r\n") {
		writeErr(w, http.StatusBadRequest, "invalid maintenance upgrade request")
		return
	}
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok || claims.UserID == "" {
		writeErr(w, http.StatusUnauthorized, "authentication required")
		return
	}
	job, err := callAPIDependency(func() (storage.MaintenanceUpgradeJob, error) {
		return h.store.EnqueueMaintenanceUpgrade(r.Context(), storage.MaintenanceUpgradeRequest{
			OrgID: orgScope(r), AgentID: body.AgentID, ReleaseID: body.ReleaseID, ActorUserID: claims.UserID,
		})
	})
	switch {
	case err == nil:
		writeJSON(w, http.StatusCreated, maintenanceUpgradeProjection(job))
	case isAPIError(err, storage.ErrMaintenanceUpgradeConflict):
		writeErr(w, http.StatusConflict, "agent already has an active control job")
	case isAPIError(err, storage.ErrNotFound):
		writeErr(w, http.StatusNotFound, "agent or maintenance release not found")
	default:
		logAPIFailure(h.log, apiFailureEnqueueMaintenanceUpgrade)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}
