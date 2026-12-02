package auth

// 本文件实现账户 TOTP 与一次性恢复码的纯密码学边界。数据库只保存 AES-GCM
// 密文与域分离 HMAC；明文 secret/恢复码只在生成或单次验证的当前 goroutine 存活。

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- RFC 6238 兼容 TOTP 固定使用 HMAC-SHA1，不用于签名或密码摘要。
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"
)

const (
	MFARecoveryCodeCount = 8
	mfaSecretBytes       = 20
	mfaRecoveryBytes     = 10
	mfaTOTPDigits        = 6
	mfaTOTPPeriod        = 30 * time.Second
)

var ErrMFAConfiguration = errors.New("mfa configuration invalid")

type MFAEnrollment struct {
	Secret      string
	URI         string
	Ciphertext  []byte
	Nonce       []byte
	KeyIdentity []byte
}

type MFARewrappedSecret struct {
	Ciphertext  []byte
	Nonce       []byte
	KeyIdentity []byte
}

type mfaKeyset struct {
	aead        cipher.AEAD
	recoveryKey [sha256.Size]byte
	identity    [sha256.Size]byte
}

type MFAService struct {
	keys   []mfaKeyset
	random io.Reader
}

func NewMFAService(encodedMasterKey string, encodedPrevious ...string) (*MFAService, error) {
	if len(encodedPrevious) > 1 {
		return nil, ErrMFAConfiguration
	}
	key, ok := decodeMFAMasterKey(encodedMasterKey)
	if !ok {
		return nil, ErrMFAConfiguration
	}
	defer clear(key)
	keys := []mfaKeyset{}
	active, err := newMFAKeyset(key)
	if err != nil {
		return nil, ErrMFAConfiguration
	}
	keys = append(keys, active)
	if len(encodedPrevious) == 1 && encodedPrevious[0] != "" {
		previousKey, previousOK := decodeMFAMasterKey(encodedPrevious[0])
		if !previousOK || hmac.Equal(key, previousKey) {
			clear(previousKey)
			return nil, ErrMFAConfiguration
		}
		defer clear(previousKey)
		previous, previousErr := newMFAKeyset(previousKey)
		if previousErr != nil {
			return nil, ErrMFAConfiguration
		}
		keys = append(keys, previous)
	}
	return &MFAService{keys: keys, random: rand.Reader}, nil
}

func decodeMFAMasterKey(encoded string) ([]byte, bool) {
	if encoded == "" || encoded != strings.TrimSpace(encoded) {
		return nil, false
	}
	key, err := base64.RawURLEncoding.DecodeString(encoded)
	return key, err == nil && len(key) == sha256.Size &&
		base64.RawURLEncoding.EncodeToString(key) == encoded
}

func newMFAKeyset(key []byte) (mfaKeyset, error) {
	encKey := deriveMFAKey(key, "sentineledr-mfa-encryption-v1")
	recoveryKey := deriveMFAKey(key, "sentineledr-mfa-recovery-v1")
	keyIdentity := deriveMFAKey(key, "sentineledr-mfa-key-identity-v1")
	block, err := aes.NewCipher(encKey[:])
	if err != nil {
		return mfaKeyset{}, ErrMFAConfiguration
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return mfaKeyset{}, ErrMFAConfiguration
	}
	return mfaKeyset{aead: aead, recoveryKey: recoveryKey, identity: keyIdentity}, nil
}

func deriveMFAKey(master []byte, domain string) [sha256.Size]byte {
	mac := hmac.New(sha256.New, master)
	_, _ = mac.Write([]byte(domain))
	var result [sha256.Size]byte
	copy(result[:], mac.Sum(nil))
	return result
}

// KeyIdentity 返回主密钥的域分离、非秘密身份。它只用于数据库启动预检，不能
// 用来加解密、验证恢复码，也不得写入日志或管理 API。每次返回独立副本，避免
// 调用方修改服务持有的冻结身份。
func (s *MFAService) KeyIdentity() ([]byte, error) {
	if s == nil || len(s.keys) == 0 || s.keys[0].aead == nil {
		return nil, ErrMFAConfiguration
	}
	identity := make([]byte, len(s.keys[0].identity))
	copy(identity, s.keys[0].identity[:])
	return identity, nil
}

// PreviousKeyIdentity返回可选第二把钥的稳定身份。配置换序不会改变身份本身，
// 数据库用它区分prepare/activate阶段并证明旧依赖是否已经归零。
func (s *MFAService) PreviousKeyIdentity() ([]byte, error) {
	if s == nil || len(s.keys) == 0 || len(s.keys) > 2 || s.keys[0].aead == nil {
		return nil, ErrMFAConfiguration
	}
	if len(s.keys) == 1 {
		return nil, nil
	}
	identity := make([]byte, len(s.keys[1].identity))
	copy(identity, s.keys[1].identity[:])
	return identity, nil
}

func (s *MFAService) GenerateEnrollment(orgID, userID, username string) (MFAEnrollment, error) {
	if s == nil || len(s.keys) == 0 || s.keys[0].aead == nil || s.random == nil ||
		orgID == "" || userID == "" || username == "" {
		return MFAEnrollment{}, ErrMFAConfiguration
	}
	active := &s.keys[0]
	secret := make([]byte, mfaSecretBytes)
	if _, err := io.ReadFull(s.random, secret); err != nil {
		return MFAEnrollment{}, ErrMFAConfiguration
	}
	nonce := make([]byte, active.aead.NonceSize())
	if _, err := io.ReadFull(s.random, nonce); err != nil {
		return MFAEnrollment{}, ErrMFAConfiguration
	}
	ciphertext := active.aead.Seal(nil, nonce, secret, mfaAAD(orgID, userID))
	encoded := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret)
	label := "SentinelEDR:" + username
	u := &url.URL{Scheme: "otpauth", Host: "totp", Path: "/" + label}
	q := u.Query()
	q.Set("secret", encoded)
	q.Set("issuer", "SentinelEDR")
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")
	u.RawQuery = q.Encode()
	identity := make([]byte, len(active.identity))
	copy(identity, active.identity[:])
	return MFAEnrollment{Secret: encoded, URI: u.String(), Ciphertext: ciphertext, Nonce: nonce,
		KeyIdentity: identity}, nil
}

func (s *MFAService) OpenSecret(orgID, userID string, ciphertext, nonce []byte) ([]byte, error) {
	if s == nil || len(s.keys) == 0 {
		return nil, ErrMFAConfiguration
	}
	return openMFASecret(s.keys[0], orgID, userID, ciphertext, nonce)
}

// OpenSecretForIdentity只使用持久化标记精确选择active或previous；不会通过
// 依次试解两把钥来掩盖错误标签或数据库状态漂移。
func (s *MFAService) OpenSecretForIdentity(orgID, userID string, ciphertext, nonce, identity []byte) ([]byte, error) {
	key, ok := s.keyForIdentity(identity)
	if !ok {
		return nil, ErrMFAConfiguration
	}
	return openMFASecret(*key, orgID, userID, ciphertext, nonce)
}

// RewrapSecretToActive只允许把第二把已配置密钥持有的TOTP密文换封到active。
// 调用方仍须以数据库previous状态与旧三元组CAS决定提交；本方法只完成密码学
// 转换，每次读取新nonce并沿用完全相同的org/user AAD。
func (s *MFAService) RewrapSecretToActive(
	orgID, userID string, ciphertext, nonce, sourceIdentity []byte,
) (MFARewrappedSecret, error) {
	if s == nil || len(s.keys) != 2 || s.random == nil || orgID == "" || userID == "" ||
		len(sourceIdentity) != sha256.Size || !hmac.Equal(sourceIdentity, s.keys[1].identity[:]) {
		return MFARewrappedSecret{}, ErrMFAConfiguration
	}
	plain, err := openMFASecret(s.keys[1], orgID, userID, ciphertext, nonce)
	if err != nil {
		return MFARewrappedSecret{}, ErrMFAConfiguration
	}
	defer clear(plain)
	active := &s.keys[0]
	nextNonce := make([]byte, active.aead.NonceSize())
	if _, err := io.ReadFull(s.random, nextNonce); err != nil {
		return MFARewrappedSecret{}, ErrMFAConfiguration
	}
	nextCiphertext := active.aead.Seal(nil, nextNonce, plain, mfaAAD(orgID, userID))
	nextIdentity := make([]byte, len(active.identity))
	copy(nextIdentity, active.identity[:])
	return MFARewrappedSecret{Ciphertext: nextCiphertext, Nonce: nextNonce, KeyIdentity: nextIdentity}, nil
}

func openMFASecret(key mfaKeyset, orgID, userID string, ciphertext, nonce []byte) ([]byte, error) {
	if key.aead == nil || len(nonce) != key.aead.NonceSize() || len(ciphertext) != mfaSecretBytes+key.aead.Overhead() {
		return nil, ErrMFAConfiguration
	}
	plain, err := key.aead.Open(nil, nonce, ciphertext, mfaAAD(orgID, userID))
	if err != nil || len(plain) != mfaSecretBytes {
		return nil, ErrMFAConfiguration
	}
	return plain, nil
}

func mfaAAD(orgID, userID string) []byte {
	return []byte(orgID + "\x00" + userID)
}

func (s *MFAService) VerifyTOTP(secret []byte, code string, now time.Time) (int64, bool) {
	if len(secret) != mfaSecretBytes || !validTOTPCode(code) || now.IsZero() || now.Unix() < 0 {
		return 0, false
	}
	current := now.Unix() / int64(mfaTOTPPeriod/time.Second)
	best := int64(-1)
	for _, candidate := range []int64{current - 1, current, current + 1} {
		if candidate < 0 {
			continue
		}
		expected := totpCode(secret, uint64(candidate))
		if subtle.ConstantTimeCompare([]byte(expected), []byte(code)) == 1 && candidate > best {
			best = candidate
		}
	}
	return best, best >= 0
}

func validTOTPCode(code string) bool {
	if len(code) != mfaTOTPDigits {
		return false
	}
	for i := range code {
		if code[i] < '0' || code[i] > '9' {
			return false
		}
	}
	return true
}

func totpCode(secret []byte, counter uint64) string {
	var message [8]byte
	binary.BigEndian.PutUint64(message[:], counter)
	mac := hmac.New(sha1.New, secret) // #nosec G505 -- RFC 6238 兼容要求。
	_, _ = mac.Write(message[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	value := (uint32(sum[offset])&0x7f)<<24 |
		uint32(sum[offset+1])<<16 |
		uint32(sum[offset+2])<<8 |
		uint32(sum[offset+3])
	return fmt.Sprintf("%06d", value%1_000_000)
}

func (s *MFAService) GenerateRecoveryCodes() ([]string, [][]byte, error) {
	if s == nil || s.random == nil {
		return nil, nil, ErrMFAConfiguration
	}
	codes := make([]string, 0, MFARecoveryCodeCount)
	hashes := make([][]byte, 0, MFARecoveryCodeCount)
	seen := make(map[string]struct{}, MFARecoveryCodeCount)
	for len(codes) < MFARecoveryCodeCount {
		raw := make([]byte, mfaRecoveryBytes)
		if _, err := io.ReadFull(s.random, raw); err != nil {
			return nil, nil, ErrMFAConfiguration
		}
		compact := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
		code := compact[0:4] + "-" + compact[4:8] + "-" + compact[8:12] + "-" + compact[12:16]
		if _, exists := seen[code]; exists {
			continue
		}
		seen[code] = struct{}{}
		hash, ok := s.HashRecoveryCode(code)
		if !ok {
			return nil, nil, ErrMFAConfiguration
		}
		codes = append(codes, code)
		hashes = append(hashes, hash)
	}
	return codes, hashes, nil
}

func (s *MFAService) HashRecoveryCode(code string) ([]byte, bool) {
	if s == nil || len(s.keys) == 0 {
		return nil, false
	}
	return hashMFARecoveryCode(s.keys[0], code)
}

// HashRecoveryCodeForIdentity按数据库保存的集合身份精确计算一个候选摘要。
// 恢复码明文不可回读，因此旧摘要只能保留previous验证，不能批量重哈希。
func (s *MFAService) HashRecoveryCodeForIdentity(code string, identity []byte) ([]byte, bool) {
	key, ok := s.keyForIdentity(identity)
	if !ok {
		return nil, false
	}
	return hashMFARecoveryCode(*key, code)
}

func hashMFARecoveryCode(key mfaKeyset, code string) ([]byte, bool) {
	compact, ok := normalizeRecoveryCode(code)
	if !ok {
		return nil, false
	}
	mac := hmac.New(sha256.New, key.recoveryKey[:])
	_, _ = mac.Write([]byte("sentineledr-mfa-recovery-code-v1\x00"))
	_, _ = mac.Write([]byte(compact))
	return mac.Sum(nil), true
}

func (s *MFAService) keyForIdentity(identity []byte) (*mfaKeyset, bool) {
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

func normalizeRecoveryCode(code string) (string, bool) {
	parts := strings.Split(strings.ToUpper(code), "-")
	if len(parts) != 4 {
		return "", false
	}
	compact := strings.Join(parts, "")
	if len(compact) != 16 {
		return "", false
	}
	for i := range compact {
		c := compact[i]
		if (c < 'A' || c > 'Z') && (c < '2' || c > '7') {
			return "", false
		}
	}
	return compact, true
}
