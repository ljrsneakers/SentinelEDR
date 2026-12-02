package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

const (
	refreshCookieName  = "sentineledr_refresh"
	refreshCSRFHeader  = "X-SentinelEDR-CSRF"
	refreshFamilyTTL   = 30 * 24 * time.Hour
	refreshReplayGrace = 30 * time.Second
)

var ErrRefreshHTTPConfiguration = errors.New("refresh http configuration invalid")

type RefreshHTTPConfig struct {
	PublicOrigin string
	CookieSecure bool
	FamilyTTL    time.Duration
	ReplayGrace  time.Duration
}

type RefreshHandler struct {
	store   storage.AccountRefreshSessionStore
	issuer  *auth.Issuer
	service *auth.RefreshService
	config  RefreshHTTPConfig
	origin  *url.URL
	log     *slog.Logger
}

func NewRefreshHandler(store storage.AccountRefreshSessionStore, issuer *auth.Issuer,
	service *auth.RefreshService, config RefreshHTTPConfig, log *slog.Logger) (*RefreshHandler, error) {
	if config.FamilyTTL == 0 {
		config.FamilyTTL = refreshFamilyTTL
	}
	if config.ReplayGrace == 0 {
		config.ReplayGrace = refreshReplayGrace
	}
	origin, ok := validRefreshOrigin(config.PublicOrigin, config.CookieSecure)
	if store == nil || issuer == nil || service == nil || !ok || config.FamilyTTL < time.Hour ||
		config.FamilyTTL > 90*24*time.Hour || config.ReplayGrace < time.Second ||
		config.ReplayGrace > time.Minute {
		return nil, ErrRefreshHTTPConfiguration
	}
	if log == nil {
		log = slog.Default()
	}
	return &RefreshHandler{store: store, issuer: issuer, service: service, config: config,
		origin: origin, log: log}, nil
}

func validRefreshOrigin(raw string, secure bool) (*url.URL, bool) {
	if raw == "" || len(raw) > 512 || raw != strings.TrimSpace(raw) {
		return nil, false
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.User != nil || parsed.Host == "" || parsed.Path != "" ||
		parsed.RawQuery != "" || parsed.Fragment != "" || parsed.RawPath != "" {
		return nil, false
	}
	if secure {
		if parsed.Scheme != "https" {
			return nil, false
		}
	} else {
		if parsed.Scheme != "http" || !isLoopbackHostname(parsed.Hostname()) {
			return nil, false
		}
	}
	return parsed, true
}

func isLoopbackHostname(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	address := net.ParseIP(host)
	return address != nil && address.IsLoopback()
}

func (h *RefreshHandler) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/auth/refresh", h.refresh)
	mux.HandleFunc("POST /api/v1/auth/logout", h.logout)
}

func (h *RefreshHandler) NewLoginFamily(sessionID string) (auth.RefreshIssue, error) {
	issue, err := h.service.NewFamily(sessionID)
	if err != nil {
		return auth.RefreshIssue{}, ErrRefreshHTTPConfiguration
	}
	return issue, nil
}

func (h *RefreshHandler) FamilyTTL() (time.Duration, bool) {
	if h == nil || h.config.FamilyTTL < time.Hour || h.config.FamilyTTL > 90*24*time.Hour {
		return 0, false
	}
	return h.config.FamilyTTL, true
}

func (h *RefreshHandler) SetLoginCookie(w http.ResponseWriter, token string, expiresAt time.Time) {
	h.setCookie(w, token, expiresAt, h.config.FamilyTTL)
}

func (h *RefreshHandler) refresh(w http.ResponseWriter, r *http.Request) {
	rawToken, csrfToken, ok := h.requestCredentials(w, r)
	if !ok {
		return
	}
	presented, ok := h.service.Parse(rawToken)
	if !ok {
		h.clearCookie(w)
		writeErr(w, http.StatusUnauthorized, "invalid refresh session")
		return
	}
	successor, err := h.service.Successor(presented)
	if err != nil {
		h.clearCookie(w)
		writeErr(w, http.StatusUnauthorized, "invalid refresh session")
		return
	}
	csrfHash := h.service.HashCSRFFor(presented, csrfToken)
	keyIdentity, identityOK := h.service.KeyIdentity(presented)
	if len(csrfHash) != 32 || !identityOK || len(keyIdentity) != 32 {
		h.clearCookie(w)
		writeErr(w, http.StatusForbidden, "invalid request proof")
		return
	}
	accessTTL, ok := h.issuer.SessionTTL()
	if !ok {
		logAPIFailure(h.log, apiFailureRefreshSession)
		writeErr(w, http.StatusServiceUnavailable, "authentication temporarily unavailable")
		return
	}
	result, err := callAPIDependency(func() (storage.RefreshRotationResult, error) {
		return h.store.RotateRefreshSession(r.Context(), storage.RefreshRotationInput{
			SessionID: presented.SessionID, PresentedGeneration: presented.Generation,
			PresentedHash: h.service.Digest(rawToken), SuccessorHash: successor.Digest,
			CSRFHash: csrfHash, KeyIdentity: keyIdentity, AccessTTL: accessTTL,
		}, h.config.ReplayGrace)
	})
	if err != nil {
		if isAPIError(err, storage.ErrInvalidRefreshSession) ||
			isAPIError(err, storage.ErrRefreshSessionReuse) {
			h.clearCookie(w)
			writeErr(w, http.StatusUnauthorized, "invalid refresh session")
			return
		}
		logAPIFailure(h.log, apiFailureRefreshSession)
		writeErr(w, http.StatusServiceUnavailable, "authentication temporarily unavailable")
		return
	}
	if !storage.ValidRefreshRotationResult(result) || result.SessionKind != storage.LoginSessionFull ||
		result.MustChangePassword || result.Generation != successor.Parsed.Generation {
		logAPIFailure(h.log, apiFailureRefreshSession)
		writeErr(w, http.StatusServiceUnavailable, "authentication temporarily unavailable")
		return
	}
	token, expiresAt, err := callAPIDependency2(func() (string, time.Time, error) {
		return h.issuer.IssueSessionUntil(result.UserID, result.OrgID, result.Role,
			result.AuthVersion, presented.SessionID, result.IssuedAt, result.AccessExpiresAt)
	})
	response := loginResponse{Token: token, ExpiresAt: expiresAt.UTC().Format(time.RFC3339),
		Role: result.Role, SessionID: presented.SessionID, CSRFToken: csrfToken}
	body, ok := encodeLoginResponseJSON(response, maxLoginResponseBytes)
	if err != nil || !ok || !validLoginResponse(response) {
		logAPIFailure(h.log, apiFailureRefreshSession)
		writeErr(w, http.StatusServiceUnavailable, "authentication temporarily unavailable")
		return
	}
	h.setCookie(w, successor.Token, result.RefreshExpiresAt,
		result.RefreshExpiresAt.Sub(result.IssuedAt))
	w.Header().Set("Cache-Control", "no-store")
	writeEncodedLoginResponse(w, body)
}

func (h *RefreshHandler) logout(w http.ResponseWriter, r *http.Request) {
	rawToken, csrfToken, ok := h.requestCredentials(w, r)
	if !ok {
		return
	}
	presented, valid := h.service.Parse(rawToken)
	csrfHash := h.service.HashCSRFFor(presented, csrfToken)
	if valid && len(csrfHash) == 32 {
		err := callAPIDependencyError(func() error {
			return h.store.RevokeRefreshSession(r.Context(), presented.SessionID, csrfHash)
		})
		if err != nil && !isAPIError(err, storage.ErrNotFound) &&
			!isAPIError(err, storage.ErrInvalidRefreshSession) {
			logAPIFailure(h.log, apiFailureRefreshSession)
			writeErr(w, http.StatusServiceUnavailable, "authentication temporarily unavailable")
			return
		}
	}
	h.clearCookie(w)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (h *RefreshHandler) requestCredentials(w http.ResponseWriter, r *http.Request) (string, string, bool) {
	if !hasNoContentEncoding(r) || !emptyRequestBody(w, r) {
		writeErr(w, http.StatusBadRequest, "request body is not allowed")
		return "", "", false
	}
	origins := r.Header.Values("Origin")
	if len(origins) != 1 || origins[0] != h.config.PublicOrigin || r.Host != h.origin.Host {
		writeErr(w, http.StatusForbidden, "invalid request origin")
		return "", "", false
	}
	proofs := r.Header.Values(refreshCSRFHeader)
	if len(proofs) != 1 {
		writeErr(w, http.StatusForbidden, "invalid request proof")
		return "", "", false
	}
	var token string
	count := 0
	for _, cookie := range r.Cookies() {
		if cookie.Name == refreshCookieName {
			count++
			token = cookie.Value
		}
	}
	if count != 1 {
		h.clearCookie(w)
		writeErr(w, http.StatusUnauthorized, "invalid refresh session")
		return "", "", false
	}
	return token, proofs[0], true
}

func emptyRequestBody(w http.ResponseWriter, r *http.Request) bool {
	if r.Body == nil {
		return true
	}
	value, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1))
	return err == nil && len(value) == 0
}

func (h *RefreshHandler) setCookie(w http.ResponseWriter, token string, expiresAt time.Time,
	lifetime time.Duration) {
	maxAge := int(lifetime / time.Second)
	if maxAge < 1 {
		maxAge = 1
	}
	http.SetCookie(w, &http.Cookie{Name: refreshCookieName, Value: token,
		Path: "/api/v1/auth/", HttpOnly: true, Secure: h.config.CookieSecure,
		SameSite: http.SameSiteStrictMode, Expires: expiresAt.UTC(), MaxAge: maxAge})
}

func (h *RefreshHandler) clearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: refreshCookieName, Value: "",
		Path: "/api/v1/auth/", HttpOnly: true, Secure: h.config.CookieSecure,
		SameSite: http.SameSiteStrictMode, Expires: time.Unix(1, 0).UTC(), MaxAge: -1})
}

func encodeLoginResponseJSON(response loginResponse, maxBytes int) ([]byte, bool) {
	body := loginJSONBuffer{max: maxBytes}
	if err := json.NewEncoder(&body).Encode(response); err != nil {
		return nil, false
	}
	return bytes.Clone(body.Bytes()), true
}
