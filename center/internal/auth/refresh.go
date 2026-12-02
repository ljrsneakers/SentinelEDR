package auth

// 本文件实现浏览器 refresh family 的纯密码学边界。数据库只保存域分离
// HMAC 摘要；token 自身携带 sid/generation 与服务端 MAC，因此随机伪造值
// 不能借已知 sid 触发 family 撤销。后继随机量由当前完整 token 确定性派生，
// 使数据库提交成功但 HTTP/Set-Cookie 丢失后的旧 token 重试可重建同一个后继。
// 轮换期最多同时识别 active/previous 两把钥；token 匹配到的钥槽会继续
// 决定存储摘要、后继和 CSRF 域，禁止 family 在中途切换到新的 active。

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

const (
	RefreshTokenVersion  = "sr1"
	RefreshTokenBytes    = 32
	RefreshCSRFBytes     = 32
	MaxRefreshTokenBytes = 256
	MaxRefreshGeneration = int64(9007199254740991)
)

var ErrRefreshConfiguration = errors.New("refresh configuration invalid")

type RefreshToken struct {
	SessionID  string
	Generation int64
	Raw        string
	keyIndex   uint8
}

type RefreshIssue struct {
	Token       string
	Parsed      RefreshToken
	Digest      []byte
	CSRFToken   string
	CSRFDigest  []byte
	KeyIdentity []byte
}

type refreshKeyset struct {
	tokenKey     [sha256.Size]byte
	digestKey    [sha256.Size]byte
	successorKey [sha256.Size]byte
	csrfKey      [sha256.Size]byte
	identity     [sha256.Size]byte
}

type RefreshService struct {
	keys   []refreshKeyset
	random io.Reader
}

func NewRefreshService(encodedMasterKey string, encodedPrevious ...string) (*RefreshService, error) {
	if len(encodedPrevious) > 1 {
		return nil, ErrRefreshConfiguration
	}
	active, ok := decodeRefreshMasterKey(encodedMasterKey)
	if !ok {
		return nil, ErrRefreshConfiguration
	}
	keys := []refreshKeyset{newRefreshKeyset(active)}
	if len(encodedPrevious) == 1 && encodedPrevious[0] != "" {
		previous, previousOK := decodeRefreshMasterKey(encodedPrevious[0])
		if !previousOK || hmac.Equal(active, previous) {
			return nil, ErrRefreshConfiguration
		}
		keys = append(keys, newRefreshKeyset(previous))
	}
	return &RefreshService{keys: keys, random: rand.Reader}, nil
}

func decodeRefreshMasterKey(encoded string) ([]byte, bool) {
	if encoded == "" || encoded != strings.TrimSpace(encoded) {
		return nil, false
	}
	key, err := base64.RawURLEncoding.DecodeString(encoded)
	return key, err == nil && len(key) == sha256.Size &&
		base64.RawURLEncoding.EncodeToString(key) == encoded
}

func newRefreshKeyset(key []byte) refreshKeyset {
	return refreshKeyset{
		tokenKey:     deriveRefreshKey(key, "sentineledr-refresh-token-mac-v1"),
		digestKey:    deriveRefreshKey(key, "sentineledr-refresh-storage-digest-v1"),
		successorKey: deriveRefreshKey(key, "sentineledr-refresh-successor-v1"),
		csrfKey:      deriveRefreshKey(key, "sentineledr-refresh-csrf-v1"),
		identity:     deriveRefreshKey(key, "sentineledr-refresh-key-identity-v1"),
	}
}

func deriveRefreshKey(master []byte, domain string) [sha256.Size]byte {
	mac := hmac.New(sha256.New, master)
	_, _ = mac.Write([]byte(domain))
	var result [sha256.Size]byte
	copy(result[:], mac.Sum(nil))
	return result
}

func (s *RefreshService) NewFamily(sessionID string) (RefreshIssue, error) {
	if s == nil || len(s.keys) == 0 || s.random == nil || !validCanonicalClaimUUID(sessionID) {
		return RefreshIssue{}, ErrRefreshConfiguration
	}
	nonce := make([]byte, RefreshTokenBytes)
	csrf := make([]byte, RefreshCSRFBytes)
	if _, err := io.ReadFull(s.random, nonce); err != nil {
		return RefreshIssue{}, ErrRefreshConfiguration
	}
	if _, err := io.ReadFull(s.random, csrf); err != nil {
		return RefreshIssue{}, ErrRefreshConfiguration
	}
	token := s.encode(0, sessionID, 1, nonce)
	parsed, ok := s.Parse(token)
	if !ok || parsed.keyIndex != 0 {
		return RefreshIssue{}, ErrRefreshConfiguration
	}
	csrfToken := base64.RawURLEncoding.EncodeToString(csrf)
	return RefreshIssue{
		Token: token, Parsed: parsed, Digest: s.digestWithKey(0, token),
		CSRFToken: csrfToken, CSRFDigest: s.hashCSRFWithKey(0, csrfToken),
		KeyIdentity: append([]byte(nil), s.keys[0].identity[:]...),
	}, nil
}

func (s *RefreshService) Successor(current RefreshToken) (RefreshIssue, error) {
	if s == nil || current.Generation < 1 || current.Generation >= MaxRefreshGeneration {
		return RefreshIssue{}, ErrRefreshConfiguration
	}
	verified, ok := s.Parse(current.Raw)
	if !ok || verified.SessionID != current.SessionID || verified.Generation != current.Generation {
		return RefreshIssue{}, ErrRefreshConfiguration
	}
	keyIndex := int(verified.keyIndex)
	mac := hmac.New(sha256.New, s.keys[keyIndex].successorKey[:])
	_, _ = mac.Write([]byte("sentineledr-refresh-successor-nonce-v1\x00"))
	_, _ = mac.Write([]byte(current.Raw))
	nonce := mac.Sum(nil)
	token := s.encode(keyIndex, current.SessionID, current.Generation+1, nonce[:RefreshTokenBytes])
	parsed, ok := s.Parse(token)
	if !ok || int(parsed.keyIndex) != keyIndex {
		return RefreshIssue{}, ErrRefreshConfiguration
	}
	return RefreshIssue{Token: token, Parsed: parsed, Digest: s.digestWithKey(keyIndex, token),
		KeyIdentity: append([]byte(nil), s.keys[keyIndex].identity[:]...)}, nil
}

// ActiveKeyIdentity 与 PreviousKeyIdentity 只暴露域分离、不可用于签名或摘要的
// 稳定身份副本，供数据库轮换状态机使用。槽位交换不改变同一主密钥的身份。
func (s *RefreshService) ActiveKeyIdentity() ([]byte, error) {
	if s == nil || len(s.keys) == 0 {
		return nil, ErrRefreshConfiguration
	}
	return append([]byte(nil), s.keys[0].identity[:]...), nil
}

func (s *RefreshService) PreviousKeyIdentity() ([]byte, error) {
	if s == nil || len(s.keys) == 0 {
		return nil, ErrRefreshConfiguration
	}
	if len(s.keys) == 1 {
		return nil, nil
	}
	return append([]byte(nil), s.keys[1].identity[:]...), nil
}

// KeyIdentity 重新验证调用方携带的 RefreshToken，再返回其实际验签钥身份；
// 直接构造或篡改 keyIndex 不能选择数据库 family 身份。
func (s *RefreshService) KeyIdentity(current RefreshToken) ([]byte, bool) {
	if s == nil {
		return nil, false
	}
	verified, ok := s.Parse(current.Raw)
	if !ok || verified.SessionID != current.SessionID || verified.Generation != current.Generation {
		return nil, false
	}
	return append([]byte(nil), s.keys[int(verified.keyIndex)].identity[:]...), true
}

func (s *RefreshService) Parse(raw string) (RefreshToken, bool) {
	if s == nil || len(raw) == 0 || len(raw) > MaxRefreshTokenBytes {
		return RefreshToken{}, false
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 5 || parts[0] != RefreshTokenVersion || !validCanonicalClaimUUID(parts[1]) ||
		!validCanonicalPositiveInt(parts[2]) {
		return RefreshToken{}, false
	}
	generation, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil || generation < 1 || generation > MaxRefreshGeneration {
		return RefreshToken{}, false
	}
	nonce, err := base64.RawURLEncoding.DecodeString(parts[3])
	if err != nil || len(nonce) != RefreshTokenBytes ||
		base64.RawURLEncoding.EncodeToString(nonce) != parts[3] {
		return RefreshToken{}, false
	}
	tag, err := base64.RawURLEncoding.DecodeString(parts[4])
	if err != nil || len(tag) != sha256.Size || base64.RawURLEncoding.EncodeToString(tag) != parts[4] {
		return RefreshToken{}, false
	}
	matched := -1
	for keyIndex := range s.keys {
		expected := s.tokenMAC(keyIndex, parts[1], parts[2], parts[3])
		if subtle.ConstantTimeCompare(tag, expected) == 1 && matched < 0 {
			matched = keyIndex
		}
	}
	if matched < 0 {
		return RefreshToken{}, false
	}
	return RefreshToken{SessionID: parts[1], Generation: generation, Raw: raw,
		keyIndex: uint8(matched)}, true
}

func (s *RefreshService) encode(keyIndex int, sessionID string, generation int64, nonce []byte) string {
	generationText := strconv.FormatInt(generation, 10)
	nonceText := base64.RawURLEncoding.EncodeToString(nonce)
	tag := base64.RawURLEncoding.EncodeToString(s.tokenMAC(keyIndex, sessionID, generationText, nonceText))
	return fmt.Sprintf("%s.%s.%s.%s.%s", RefreshTokenVersion, sessionID, generationText, nonceText, tag)
}

func (s *RefreshService) tokenMAC(keyIndex int, sessionID, generation, nonce string) []byte {
	mac := hmac.New(sha256.New, s.keys[keyIndex].tokenKey[:])
	_, _ = mac.Write([]byte("sentineledr-refresh-token-v1\x00"))
	_, _ = mac.Write([]byte(sessionID))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(generation))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(nonce))
	return mac.Sum(nil)
}

func (s *RefreshService) Digest(raw string) []byte {
	parsed, ok := s.Parse(raw)
	if !ok {
		return nil
	}
	return s.digestWithKey(int(parsed.keyIndex), raw)
}

func (s *RefreshService) digestWithKey(keyIndex int, raw string) []byte {
	mac := hmac.New(sha256.New, s.keys[keyIndex].digestKey[:])
	_, _ = mac.Write([]byte("sentineledr-refresh-token-storage-v1\x00"))
	_, _ = mac.Write([]byte(raw))
	return mac.Sum(nil)
}

func (s *RefreshService) HashCSRF(value string) []byte {
	if s == nil || len(s.keys) == 0 {
		return nil
	}
	return s.hashCSRFWithKey(0, value)
}

func (s *RefreshService) HashCSRFFor(current RefreshToken, value string) []byte {
	if s == nil {
		return nil
	}
	verified, ok := s.Parse(current.Raw)
	if !ok || verified.SessionID != current.SessionID || verified.Generation != current.Generation {
		return nil
	}
	return s.hashCSRFWithKey(int(verified.keyIndex), value)
}

func (s *RefreshService) hashCSRFWithKey(keyIndex int, value string) []byte {
	if len(value) != base64.RawURLEncoding.EncodedLen(RefreshCSRFBytes) {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(raw) != RefreshCSRFBytes || base64.RawURLEncoding.EncodeToString(raw) != value {
		return nil
	}
	mac := hmac.New(sha256.New, s.keys[keyIndex].csrfKey[:])
	_, _ = mac.Write([]byte("sentineledr-refresh-csrf-token-v1\x00"))
	_, _ = mac.Write([]byte(value))
	return mac.Sum(nil)
}

func validCanonicalPositiveInt(value string) bool {
	if value == "" || value[0] == '0' {
		return false
	}
	for i := range value {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	return true
}
