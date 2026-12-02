package pipeline

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"hash"
	"strings"
)

const (
	envelopeVersion       = "1"
	envelopeMACBytes      = sha256.Size
	envelopeMACTextBytes  = 43
	maxEnvelopeKeyIDBytes = 32
	minEnvelopeKeyBytes   = 32
	maxEnvelopeKeyBytes   = 64
	maxEnvelopeKeys       = 2
	maxEnvelopeKeysText   = 512
)

var errInvalidEnvelopeAuth = errors.New("pipeline: invalid envelope authentication configuration")

// EnvelopeAuth 保存 ingest→worker 队列信封的独立 HMAC 密钥环。
// 字段不导出，调用方无法在构造后替换密钥；Producer 只使用 active key，
// Consumer 最多接受 active+previous 两把 key 以支持有界轮换。
type EnvelopeAuth struct {
	activeID string
	keys     map[string][]byte
}

// processEnvelopeAuth 只供已注入 Redis 客户端的同进程构造器使用（主要是测试）。
// URL 构造器始终要求显式持久密钥，跨进程/重启绝不依赖此临时值。
var processEnvelopeAuth = newProcessEnvelopeAuth()

func newProcessEnvelopeAuth() *EnvelopeAuth {
	key := make([]byte, minEnvelopeKeyBytes)
	if _, err := rand.Read(key); err != nil {
		return nil
	}
	return &EnvelopeAuth{activeID: "process", keys: map[string][]byte{"process": key}}
}

// NewEnvelopeAuth 解析 "kid:base64,key2:base64" 密钥环。密钥必须独立于
// Redis/JWT/CA/Webhook 凭据；空值、重复 kid、非规范 base64 与超量配置均失败关闭。
func NewEnvelopeAuth(activeID, encodedKeys string) (*EnvelopeAuth, error) {
	if !validEnvelopeKeyID(activeID) || encodedKeys == "" || len(encodedKeys) > maxEnvelopeKeysText ||
		strings.TrimSpace(encodedKeys) != encodedKeys {
		return nil, errInvalidEnvelopeAuth
	}
	parts := strings.Split(encodedKeys, ",")
	if len(parts) < 1 || len(parts) > maxEnvelopeKeys {
		return nil, errInvalidEnvelopeAuth
	}
	keys := make(map[string][]byte, len(parts))
	for _, part := range parts {
		id, text, ok := strings.Cut(part, ":")
		if !ok || !validEnvelopeKeyID(id) || text == "" {
			return nil, errInvalidEnvelopeAuth
		}
		if _, exists := keys[id]; exists {
			return nil, errInvalidEnvelopeAuth
		}
		key, err := base64.StdEncoding.Strict().DecodeString(text)
		if err != nil || len(key) < minEnvelopeKeyBytes || len(key) > maxEnvelopeKeyBytes ||
			base64.StdEncoding.EncodeToString(key) != text {
			return nil, errInvalidEnvelopeAuth
		}
		keys[id] = append([]byte(nil), key...)
	}
	if _, ok := keys[activeID]; !ok {
		return nil, errInvalidEnvelopeAuth
	}
	return &EnvelopeAuth{activeID: activeID, keys: keys}, nil
}

func validEnvelopeKeyID(id string) bool {
	if id == "" || len(id) > maxEnvelopeKeyIDBytes {
		return false
	}
	for i := range len(id) {
		if !isEnvelopeKeyIDChar(id[i]) {
			return false
		}
	}
	return true
}

func isEnvelopeKeyIDChar(char byte) bool {
	return 'a' <= char && char <= 'z' || 'A' <= char && char <= 'Z' ||
		'0' <= char && char <= '9' || char == '.' || char == '_' || char == '-'
}

func (a *EnvelopeAuth) valid() bool {
	if a == nil || !validEnvelopeKeyID(a.activeID) || len(a.keys) < 1 || len(a.keys) > maxEnvelopeKeys {
		return false
	}
	for id, key := range a.keys {
		if !validEnvelopeKeyID(id) || len(key) < minEnvelopeKeyBytes || len(key) > maxEnvelopeKeyBytes {
			return false
		}
	}
	_, ok := a.keys[a.activeID]
	return ok
}

func (a *EnvelopeAuth) sign(stream, agentID, eventJSON, timestamp string) (kid, macText string, ok bool) {
	if !a.valid() {
		return "", "", false
	}
	key := a.keys[a.activeID]
	mac := hmac.New(sha256.New, key)
	writeEnvelopeMAC(mac, stream, a.activeID, agentID, eventJSON, timestamp)
	return a.activeID, base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), true
}

func (a *EnvelopeAuth) verify(stream, kid, macText, agentID, eventJSON, timestamp string) bool {
	if !a.valid() || !validEnvelopeKeyID(kid) || len(macText) != envelopeMACTextBytes {
		return false
	}
	key, ok := a.keys[kid]
	if !ok {
		return false
	}
	provided, err := base64.RawURLEncoding.Strict().DecodeString(macText)
	if err != nil || len(provided) != envelopeMACBytes {
		return false
	}
	mac := hmac.New(sha256.New, key)
	writeEnvelopeMAC(mac, stream, kid, agentID, eventJSON, timestamp)
	return hmac.Equal(mac.Sum(nil), provided)
}

func writeEnvelopeMAC(mac hash.Hash, fields ...string) {
	_, _ = mac.Write([]byte("SentinelEDR.RedisEnvelope.HMAC-SHA256"))
	var size [8]byte
	for _, field := range append([]string{envelopeVersion}, fields...) {
		binary.BigEndian.PutUint64(size[:], uint64(len(field)))
		_, _ = mac.Write(size[:])
		_, _ = mac.Write([]byte(field))
	}
}
