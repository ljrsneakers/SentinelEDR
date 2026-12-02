// Package outbox 保护只用于显式人工重试的短期告警正文。
// API 永远不会取得该服务或其主密钥。
package outbox

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"time"
	"unicode/utf8"

	"github.com/sentineledr/center/internal/storage"
)

const maxAlertPlaintextBytes = 4096

var (
	ErrUnavailable = errors.New("alert outbox unavailable")
	ErrInvalid     = errors.New("alert outbox invalid")
)

type Service struct {
	store  storage.AlertDeliveryOutboxWriter
	keys   []keyset
	random io.Reader
	now    func() time.Time
}

type keyset struct {
	aead     cipher.AEAD
	identity [sha256.Size]byte
}

func New(store storage.AlertDeliveryOutboxWriter, encodedMasterKey string, encodedPrevious ...string) (*Service, error) {
	if store == nil || len(encodedPrevious) > 1 {
		return nil, ErrUnavailable
	}
	active, err := newKeyset(encodedMasterKey)
	if err != nil {
		return nil, ErrInvalid
	}
	keys := []keyset{active}
	if len(encodedPrevious) == 1 && encodedPrevious[0] != "" {
		previous, previousErr := newKeyset(encodedPrevious[0])
		if previousErr != nil || hmac.Equal(active.identity[:], previous.identity[:]) {
			return nil, ErrInvalid
		}
		keys = append(keys, previous)
	}
	return &Service{store: store, keys: keys, random: rand.Reader, now: time.Now}, nil
}

func newKeyset(encoded string) (keyset, error) {
	key, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(key) != 32 || base64.RawURLEncoding.EncodeToString(key) != encoded {
		return keyset{}, ErrInvalid
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return keyset{}, ErrInvalid
	}
	aead, err := cipher.NewGCM(block)
	if err != nil || aead.NonceSize() != storage.AlertOutboxNonceBytes {
		return keyset{}, ErrInvalid
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("sentineledr-alert-outbox-key-identity-v1"))
	var identity [sha256.Size]byte
	copy(identity[:], mac.Sum(nil))
	return keyset{aead: aead, identity: identity}, nil
}

// ActiveKeyIdentity 和 PreviousKeyIdentity 只返回域分离的稳定身份，不能用于
// 解密。数据库轮换状态用它们区分 prepare、activate 与 finalize。
func (s *Service) ActiveKeyIdentity() ([]byte, error) {
	if s == nil || len(s.keys) == 0 || s.keys[0].aead == nil {
		return nil, ErrInvalid
	}
	return append([]byte(nil), s.keys[0].identity[:]...), nil
}

func (s *Service) PreviousKeyIdentity() ([]byte, error) {
	if s == nil || len(s.keys) == 0 || len(s.keys) > 2 || s.keys[0].aead == nil {
		return nil, ErrInvalid
	}
	if len(s.keys) == 1 {
		return nil, nil
	}
	return append([]byte(nil), s.keys[1].identity[:]...), nil
}

// Prepare 在第一次调用 sender 前加密已完成限界的通道正文。
func (s *Service) Prepare(ctx context.Context, attempt storage.AlertDeliveryAttempt, text string) error {
	payload, err := s.seal(attempt, text)
	if err != nil {
		return err
	}
	return s.store.PrepareAlertDeliveryPayload(ctx, payload)
}

func (s *Service) Complete(ctx context.Context, attemptID, status string) error {
	outboxStatus := storage.AlertOutboxUnknown
	if status == storage.AlertDeliveryAccepted {
		outboxStatus = storage.AlertOutboxAccepted
	} else if status != storage.AlertDeliveryUnknown {
		return ErrInvalid
	}
	return s.store.CompleteAlertDeliveryPayload(ctx, attemptID, outboxStatus)
}

func (s *Service) OpenClaim(claim storage.AlertDeliveryRetryClaim) (string, error) {
	if storage.ValidateAlertDeliveryRetryClaim(claim) != nil || s == nil || len(s.keys) == 0 ||
		!claim.ExpiresAt.After(s.now().UTC()) {
		return "", ErrUnavailable
	}
	key, ok := s.keyForIdentity(claim.KeyIdentity)
	if !ok {
		return "", ErrUnavailable
	}
	plain, err := key.aead.Open(nil, claim.Nonce, claim.Ciphertext,
		aad(claim.OrgID, claim.SourceAttemptID, claim.FindingID, claim.Kind))
	if err != nil || len(plain) == 0 || len(plain) > maxAlertPlaintextBytes || !utf8.Valid(plain) {
		return "", ErrUnavailable
	}
	return string(plain), nil
}

func (s *Service) SealRetry(claim storage.AlertDeliveryRetryClaim, text string) (storage.AlertDeliveryPayload, error) {
	attempt := storage.AlertDeliveryAttempt{ID: claim.AttemptID, OrgID: claim.OrgID,
		FindingID: claim.FindingID, Kind: claim.Kind}
	return s.seal(attempt, text)
}

func (s *Service) seal(attempt storage.AlertDeliveryAttempt, text string) (storage.AlertDeliveryPayload, error) {
	if s == nil || len(s.keys) == 0 || s.keys[0].aead == nil || storage.ValidateAlertDeliveryAttempt(attempt) != nil ||
		len(text) == 0 || len(text) > maxAlertPlaintextBytes || !utf8.ValidString(text) {
		return storage.AlertDeliveryPayload{}, ErrInvalid
	}
	active := &s.keys[0]
	nonce := make([]byte, active.aead.NonceSize())
	if _, err := io.ReadFull(s.random, nonce); err != nil {
		return storage.AlertDeliveryPayload{}, ErrUnavailable
	}
	ciphertext := active.aead.Seal(nil, nonce, []byte(text),
		aad(attempt.OrgID, attempt.ID, attempt.FindingID, attempt.Kind))
	payload := storage.AlertDeliveryPayload{AlertDeliveryAttempt: attempt,
		Ciphertext: ciphertext, Nonce: nonce, KeyIdentity: append([]byte(nil), active.identity[:]...),
		ExpiresAt: s.now().UTC().Add(storage.AlertOutboxPayloadTTL)}
	if storage.ValidateAlertDeliveryPayload(payload) != nil {
		return storage.AlertDeliveryPayload{}, ErrInvalid
	}
	return payload, nil
}

func (s *Service) keyForIdentity(identity []byte) (*keyset, bool) {
	if s == nil || len(identity) != sha256.Size || len(s.keys) == 0 || len(s.keys) > 2 {
		return nil, false
	}
	for index := range s.keys {
		if hmac.Equal(identity, s.keys[index].identity[:]) {
			return &s.keys[index], true
		}
	}
	return nil, false
}

func aad(orgID, attemptID, findingID, kind string) []byte {
	return []byte("sentineledr:alert-outbox:v1\x00" + orgID + "\x00" + attemptID + "\x00" + findingID + "\x00" + kind)
}
