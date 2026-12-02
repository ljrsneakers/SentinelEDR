// Package alertconfig 管理按组织加密的 Telegram/Webhook/Email 凭据，并为 Worker
// 提供租户感知的发送边界。任何公开视图都只包含状态，不包含凭据原文或密文。
package alertconfig

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	emailalert "github.com/sentineledr/center/internal/alerting/email"
	"github.com/sentineledr/center/internal/alerting/telegram"
	"github.com/sentineledr/center/internal/alerting/webhook"
	"github.com/sentineledr/center/internal/storage"
)

const (
	MaxTelegramTokenBytes   = 4096
	MaxTelegramChatIDBytes  = 256
	MaxWebhookURLBytes      = 2048
	MaxWebhookSecretBytes   = 4096
	MaxSMTPServerBytes      = 512
	MaxSMTPUsernameBytes    = 320
	MaxSMTPPasswordBytes    = 4096
	MaxEmailAddressBytes    = 320
	MaxEmailRecipientsBytes = 4096
)

var (
	ErrUnavailable       = errors.New("alert credential unavailable")
	ErrInvalid           = errors.New("alert credential invalid")
	ErrVersionConflict   = errors.New("alert credential version conflict")
	ErrActorUnauthorized = errors.New("alert credential actor unauthorized")
)

type Sender interface {
	Send(context.Context, string) error
}

type View struct {
	Kind                string    `json:"kind"`
	Mode                string    `json:"mode"`
	HasSavedCredentials bool      `json:"has_saved_credentials"`
	Version             int64     `json:"version"`
	UpdatedAt           time.Time `json:"updated_at,omitempty"`
}

// Update 必须原子替换该通道的整组凭据；Clear 显式禁用数据库管理的通道。
type Update struct {
	ExpectedVersion int64
	Clear           bool
	TelegramToken   string
	TelegramChatID  string
	WebhookURL      string
	WebhookSecret   string
	SMTPServer      string
	SMTPUsername    string
	SMTPPassword    string
	FromAddress     string
	Recipients      string
}

type credentialPayload struct {
	Version        int    `json:"version"`
	TelegramToken  string `json:"telegram_token,omitempty"`
	TelegramChatID string `json:"telegram_chat_id,omitempty"`
	WebhookURL     string `json:"webhook_url,omitempty"`
	WebhookSecret  string `json:"webhook_secret,omitempty"`
	SMTPServer     string `json:"smtp_server,omitempty"`
	SMTPUsername   string `json:"smtp_username,omitempty"`
	SMTPPassword   string `json:"smtp_password,omitempty"`
	FromAddress    string `json:"from_address,omitempty"`
	Recipients     string `json:"recipients,omitempty"`
}

type Service struct {
	store    storage.AlertChannelCredentialStore
	aead     cipher.AEAD
	fallback map[string]Sender
	random   io.Reader
}

func New(store storage.AlertChannelCredentialStore, encodedMasterKey string,
	fallback map[string]Sender,
) (*Service, error) {
	if store == nil {
		return nil, ErrUnavailable
	}
	var aead cipher.AEAD
	if strings.TrimSpace(encodedMasterKey) != "" {
		key, err := base64.RawURLEncoding.DecodeString(encodedMasterKey)
		if err != nil || len(key) != 32 {
			return nil, ErrInvalid
		}
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, ErrInvalid
		}
		aead, err = cipher.NewGCM(block)
		if err != nil {
			return nil, ErrInvalid
		}
	}
	copyFallback := make(map[string]Sender, 3)
	for kind, sender := range fallback {
		if (kind == storage.AlertChannelTelegram || kind == storage.AlertChannelWebhook ||
			kind == storage.AlertChannelEmail) && sender != nil {
			copyFallback[kind] = sender
		}
	}
	return &Service{store: store, aead: aead, fallback: copyFallback, random: rand.Reader}, nil
}

func (s *Service) Settings(ctx context.Context, orgID, kind string) (View, error) {
	value, err := s.store.GetAlertChannelCredential(ctx, orgID, kind, 0)
	if err != nil || storage.ValidateAlertChannelCredential(value) != nil {
		return View{}, ErrUnavailable
	}
	mode := "environment"
	if value.Managed {
		mode = "disabled"
		if len(value.Ciphertext) > 0 {
			mode = "database"
		}
	}
	return View{Kind: value.Kind, Mode: mode, HasSavedCredentials: len(value.Ciphertext) > 0,
		Version: value.Version, UpdatedAt: value.UpdatedAt}, nil
}

func (s *Service) Update(ctx context.Context, orgID, actorUserID, kind string, update Update) (View, error) {
	if !storage.ValidLoginUUID(orgID) || !storage.ValidLoginUUID(actorUserID) ||
		(kind != storage.AlertChannelTelegram && kind != storage.AlertChannelWebhook &&
			kind != storage.AlertChannelEmail) ||
		update.ExpectedVersion < 1 || update.ExpectedVersion >= storage.MaxAlertPolicyVersion {
		return View{}, ErrInvalid
	}
	var ciphertext, nonce []byte
	if update.Clear {
		if update.TelegramToken != "" || update.TelegramChatID != "" ||
			update.WebhookURL != "" || update.WebhookSecret != "" || hasEmailFields(update) {
			return View{}, ErrInvalid
		}
	} else {
		payload, err := validatePayload(kind, update)
		if err != nil {
			return View{}, ErrInvalid
		}
		plain, err := json.Marshal(payload)
		if err != nil || s.aead == nil {
			return View{}, ErrUnavailable
		}
		nonce = make([]byte, s.aead.NonceSize())
		if _, err := io.ReadFull(s.random, nonce); err != nil {
			return View{}, ErrUnavailable
		}
		ciphertext = s.aead.Seal(nil, nonce, plain, aad(orgID, kind))
	}
	result, err := s.store.UpdateAlertChannelCredential(ctx, storage.AlertChannelCredentialWrite{
		OrgID: orgID, Kind: kind, Ciphertext: ciphertext, Nonce: nonce,
		ActorUserID: actorUserID, ExpectedVersion: update.ExpectedVersion,
	})
	switch {
	case errors.Is(err, storage.ErrAlertChannelCredentialVersionConflict):
		return View{}, ErrVersionConflict
	case errors.Is(err, storage.ErrAlertChannelCredentialActorUnauthorized):
		return View{}, ErrActorUnauthorized
	case err != nil || storage.ValidateAlertChannelCredential(result) != nil:
		return View{}, ErrUnavailable
	}
	mode := "disabled"
	if len(result.Ciphertext) > 0 {
		mode = "database"
	}
	return View{Kind: result.Kind, Mode: mode, HasSavedCredentials: len(result.Ciphertext) > 0,
		Version: result.Version, UpdatedAt: result.UpdatedAt}, nil
}

// ChannelSender 把一个共享 Service 固定为单个通道，避免 Processor 的路由类型漂移。
type ChannelSender struct {
	service   *Service
	kindValue string
}

func (s *Service) Sender(kind string) *ChannelSender {
	return &ChannelSender{service: s, kindValue: kind}
}

func (s *ChannelSender) Send(ctx context.Context, text string) error { return ErrUnavailable }
func (s *ChannelSender) SendForOrg(ctx context.Context, orgID, text string) error {
	return s.service.send(ctx, orgID, s.kindValue, 0, text)
}
func (s *ChannelSender) SendForOrgVersion(ctx context.Context, orgID string, version int64, text string) error {
	return s.service.send(ctx, orgID, s.kindValue, version, text)
}

func (s *Service) send(ctx context.Context, orgID, kind string, version int64, text string) error {
	if ctx == nil || !storage.ValidLoginUUID(orgID) ||
		(kind != storage.AlertChannelTelegram && kind != storage.AlertChannelWebhook &&
			kind != storage.AlertChannelEmail) {
		return ErrUnavailable
	}
	value, err := s.store.GetAlertChannelCredential(ctx, orgID, kind, version)
	if errors.Is(err, storage.ErrNotFound) && version == 0 {
		sender := s.fallback[kind]
		if sender == nil {
			return ErrUnavailable
		}
		return sender.Send(ctx, text)
	}
	if err != nil || storage.ValidateAlertChannelCredential(value) != nil {
		return ErrUnavailable
	}
	var sender Sender
	if !value.Managed {
		sender = s.fallback[kind]
	} else if len(value.Ciphertext) > 0 {
		payload, decryptErr := s.decrypt(value)
		if decryptErr != nil {
			return ErrUnavailable
		}
		sender, decryptErr = senderFromPayload(kind, payload)
		if decryptErr != nil {
			return ErrUnavailable
		}
	}
	if sender == nil {
		return ErrUnavailable
	}
	return sender.Send(ctx, text)
}

func (s *Service) decrypt(value storage.AlertChannelCredential) (credentialPayload, error) {
	if s.aead == nil || len(value.Nonce) != s.aead.NonceSize() {
		return credentialPayload{}, ErrUnavailable
	}
	plain, err := s.aead.Open(nil, value.Nonce, value.Ciphertext, aad(value.OrgID, value.Kind))
	if err != nil || len(plain) == 0 || len(plain) > 12<<10 || !utf8.Valid(plain) {
		return credentialPayload{}, ErrUnavailable
	}
	var payload credentialPayload
	decoder := json.NewDecoder(strings.NewReader(string(plain)))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&payload) != nil || decoder.Decode(&struct{}{}) != io.EOF || payload.Version != 1 {
		return credentialPayload{}, ErrUnavailable
	}
	return payload, nil
}

func validatePayload(kind string, update Update) (credentialPayload, error) {
	payload := credentialPayload{Version: 1}
	switch kind {
	case storage.AlertChannelTelegram:
		if update.WebhookURL != "" || update.WebhookSecret != "" || hasEmailFields(update) ||
			!validSecretText(update.TelegramToken, MaxTelegramTokenBytes, false) ||
			!validSecretText(update.TelegramChatID, MaxTelegramChatIDBytes, false) {
			return credentialPayload{}, ErrInvalid
		}
		client := telegram.New(update.TelegramToken, update.TelegramChatID)
		if !client.Enabled() {
			return credentialPayload{}, ErrInvalid
		}
		payload.TelegramToken = update.TelegramToken
		payload.TelegramChatID = update.TelegramChatID
	case storage.AlertChannelWebhook:
		if update.TelegramToken != "" || update.TelegramChatID != "" || hasEmailFields(update) ||
			!validSecretText(update.WebhookURL, MaxWebhookURLBytes, false) ||
			!validSecretText(update.WebhookSecret, MaxWebhookSecretBytes, false) {
			return credentialPayload{}, ErrInvalid
		}
		client, err := webhook.New(update.WebhookURL, update.WebhookSecret, false)
		if err != nil || !client.Enabled() {
			return credentialPayload{}, ErrInvalid
		}
		payload.WebhookURL = update.WebhookURL
		payload.WebhookSecret = update.WebhookSecret
	case storage.AlertChannelEmail:
		if update.TelegramToken != "" || update.TelegramChatID != "" ||
			update.WebhookURL != "" || update.WebhookSecret != "" ||
			!validSecretText(update.SMTPServer, MaxSMTPServerBytes, false) ||
			!validSecretText(update.SMTPUsername, MaxSMTPUsernameBytes, false) ||
			!validSecretText(update.SMTPPassword, MaxSMTPPasswordBytes, false) ||
			!validSecretText(update.FromAddress, MaxEmailAddressBytes, false) ||
			!validSecretText(update.Recipients, MaxEmailRecipientsBytes, false) {
			return credentialPayload{}, ErrInvalid
		}
		client, err := emailalert.New(update.SMTPServer, update.SMTPUsername, update.SMTPPassword,
			update.FromAddress, update.Recipients)
		if err != nil || !client.Enabled() {
			return credentialPayload{}, ErrInvalid
		}
		payload.SMTPServer, payload.SMTPUsername, payload.SMTPPassword =
			update.SMTPServer, update.SMTPUsername, update.SMTPPassword
		payload.FromAddress, payload.Recipients = update.FromAddress, update.Recipients
	default:
		return credentialPayload{}, ErrInvalid
	}
	return payload, nil
}

func senderFromPayload(kind string, payload credentialPayload) (Sender, error) {
	switch kind {
	case storage.AlertChannelTelegram:
		update := Update{TelegramToken: payload.TelegramToken, TelegramChatID: payload.TelegramChatID}
		if _, err := validatePayload(kind, update); err != nil {
			return nil, err
		}
		return telegram.New(payload.TelegramToken, payload.TelegramChatID), nil
	case storage.AlertChannelWebhook:
		update := Update{WebhookURL: payload.WebhookURL, WebhookSecret: payload.WebhookSecret}
		if _, err := validatePayload(kind, update); err != nil {
			return nil, err
		}
		return webhook.New(payload.WebhookURL, payload.WebhookSecret, false)
	case storage.AlertChannelEmail:
		update := Update{SMTPServer: payload.SMTPServer, SMTPUsername: payload.SMTPUsername,
			SMTPPassword: payload.SMTPPassword, FromAddress: payload.FromAddress,
			Recipients: payload.Recipients}
		if _, err := validatePayload(kind, update); err != nil {
			return nil, err
		}
		return emailalert.New(payload.SMTPServer, payload.SMTPUsername, payload.SMTPPassword,
			payload.FromAddress, payload.Recipients)
	default:
		return nil, ErrInvalid
	}
}

func hasEmailFields(update Update) bool {
	return update.SMTPServer != "" || update.SMTPUsername != "" || update.SMTPPassword != "" ||
		update.FromAddress != "" || update.Recipients != ""
}

func validSecretText(value string, maxBytes int, allowEmpty bool) bool {
	if (!allowEmpty && value == "") || len(value) > maxBytes || !utf8.ValidString(value) ||
		strings.TrimSpace(value) != value {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func aad(orgID, kind string) []byte {
	return []byte("sentineledr.alert-credential.v1\x00" + orgID + "\x00" + kind)
}
