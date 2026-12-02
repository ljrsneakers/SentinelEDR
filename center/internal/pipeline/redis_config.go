package pipeline

import (
	"crypto/tls"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/redis/go-redis/v9"
)

const (
	maxRedisURLBytes           = 2_048
	maxRedisHostBytes          = 253
	maxRedisUsernameBytes      = 128
	maxRedisPasswordBytes      = 1_024
	maxRedisClientNameBytes    = 128
	maxRedisDB                 = 1_024
	defaultRedisPoolSize       = 64
	maxRedisPoolSize           = 128
	maxRedisMinIdleConns       = 32
	maxRedisActiveConns        = 128
	defaultRedisConcurrentDial = 8
	maxRedisConcurrentDials    = 32
	maxRedisRetries            = 5
)

// RedisDialConfig 冻结 Redis 连接的传输策略。明文只允许由部署者显式开启，
// 以免把任意 redis:// 配置误当成受保护的凭据通道。
type RedisDialConfig struct {
	AllowPlaintext bool
}

// normalizeRedisOptions 在 go-redis 创建连接池前完成 URL、TLS 与资源预算校验。
// 查询参数使用显式白名单，避免依赖升级后新增选项绕过本层边界。
func normalizeRedisOptions(raw string, cfg RedisDialConfig) (*redis.Options, error) {
	if !validRedisText(raw, maxRedisURLBytes, false) || strings.TrimSpace(raw) != raw {
		return nil, errInvalidRedisURL
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.Host == "" || u.Hostname() == "" ||
		u.RawPath != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" {
		return nil, errInvalidRedisURL
	}
	if u.Scheme != "redis" && u.Scheme != "rediss" {
		return nil, errInvalidRedisURL
	}
	if !strings.HasPrefix(raw, u.Scheme+"://") {
		return nil, errInvalidRedisURL
	}
	if u.Scheme == "redis" && !cfg.AllowPlaintext {
		return nil, errInvalidRedisURL
	}
	if !validRedisHost(u.Hostname()) || strings.HasSuffix(u.Host, ":") {
		return nil, errInvalidRedisURL
	}
	if port := u.Port(); port != "" {
		value, parseErr := strconv.ParseUint(port, 10, 16)
		if parseErr != nil || value == 0 {
			return nil, errInvalidRedisURL
		}
	}
	pathDB, hasPathDB := redisPathDB(u.Path)
	if pathDB < 0 {
		return nil, errInvalidRedisURL
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil || !validRedisQuery(query, hasPathDB) {
		return nil, errInvalidRedisURL
	}
	if u.User != nil {
		username := u.User.Username()
		password, hasPassword := u.User.Password()
		if !validRedisText(username, maxRedisUsernameBytes, true) ||
			!validRedisText(password, maxRedisPasswordBytes, true) ||
			(username == "" && !hasPassword) {
			return nil, errInvalidRedisURL
		}
	}

	opt, err := redis.ParseURL(raw)
	if err != nil || !validRedisParsedOptions(opt) {
		return nil, errInvalidRedisURL
	}
	if hasPathDB && opt.DB != pathDB || opt.DB < 0 || opt.DB > maxRedisDB {
		return nil, errInvalidRedisURL
	}
	if u.Scheme == "rediss" {
		if opt.TLSConfig == nil || opt.TLSConfig.InsecureSkipVerify ||
			opt.TLSConfig.MinVersion < tls.VersionTLS12 || opt.TLSConfig.ServerName != u.Hostname() {
			return nil, errInvalidRedisURL
		}
	} else if opt.TLSConfig != nil {
		return nil, errInvalidRedisURL
	}

	// go-redis 的零值连接池会随 GOMAXPROCS 放大，MaxActiveConns=0 又表示无限。
	// 在 NewClient 前冻结固定默认值，保证高核数主机和误配都不能突破预算。
	if opt.PoolSize == 0 {
		opt.PoolSize = defaultRedisPoolSize
	}
	if opt.MaxActiveConns == 0 {
		opt.MaxActiveConns = max(opt.PoolSize, defaultRedisPoolSize)
	}
	if opt.MaxConcurrentDials == 0 {
		opt.MaxConcurrentDials = min(opt.PoolSize, defaultRedisConcurrentDial)
	}
	if opt.PoolSize < 1 || opt.PoolSize > maxRedisPoolSize ||
		opt.MinIdleConns < 0 || opt.MinIdleConns > maxRedisMinIdleConns ||
		opt.MinIdleConns > opt.PoolSize ||
		opt.MaxIdleConns < 0 || opt.MaxIdleConns > maxRedisPoolSize ||
		opt.MaxIdleConns > 0 && opt.MaxIdleConns < opt.MinIdleConns ||
		opt.MaxActiveConns < opt.PoolSize || opt.MaxActiveConns > maxRedisActiveConns ||
		opt.MaxIdleConns > opt.MaxActiveConns ||
		opt.MaxConcurrentDials < 1 || opt.MaxConcurrentDials > maxRedisConcurrentDials ||
		opt.MaxConcurrentDials > opt.PoolSize {
		return nil, errInvalidRedisURL
	}
	opt.ContextTimeoutEnabled = true
	return opt, nil
}

func validRedisQuery(query url.Values, hasPathDB bool) bool {
	for key, values := range query {
		if !allowedRedisQueryKey(key) || len(values) != 1 ||
			!validRedisText(key, 64, false) || !validRedisText(values[0], 128, true) {
			return false
		}
	}
	if hasPathDB && query.Has("db") || query.Has("conn_max_idle_time") && query.Has("idle_timeout") ||
		query.Has("conn_max_lifetime") && query.Has("max_conn_age") {
		return false
	}
	return true
}

func allowedRedisQueryKey(key string) bool {
	switch key {
	case "client_name", "conn_max_idle_time", "conn_max_lifetime", "conn_max_lifetime_jitter",
		"db", "dial_timeout", "idle_timeout", "max_active_conns", "max_concurrent_dials",
		"max_conn_age", "max_idle_conns", "max_retries", "max_retry_backoff", "min_idle_conns",
		"min_retry_backoff", "pool_fifo", "pool_size", "pool_timeout", "protocol", "read_timeout",
		"write_timeout":
		return true
	default:
		return false
	}
}

func validRedisParsedOptions(opt *redis.Options) bool {
	if opt == nil || opt.Network != "tcp" || !validRedisText(opt.Addr, maxRedisHostBytes+8, false) ||
		!validRedisText(opt.Username, maxRedisUsernameBytes, true) ||
		!validRedisText(opt.Password, maxRedisPasswordBytes, true) ||
		!validRedisText(opt.ClientName, maxRedisClientNameBytes, true) ||
		opt.Protocol != 0 && opt.Protocol != 2 && opt.Protocol != 3 ||
		opt.MaxRetries < -1 || opt.MaxRetries > maxRedisRetries {
		return false
	}
	if !validOptionalDuration(opt.MinRetryBackoff, time.Millisecond, 5*time.Second) ||
		!validOptionalDuration(opt.MaxRetryBackoff, time.Millisecond, 5*time.Second) ||
		!validOptionalDuration(opt.DialTimeout, 100*time.Millisecond, 30*time.Second) ||
		!validOptionalDuration(opt.ReadTimeout, 100*time.Millisecond, 60*time.Second) ||
		!validOptionalDuration(opt.WriteTimeout, 100*time.Millisecond, 30*time.Second) ||
		!validOptionalDuration(opt.PoolTimeout, 100*time.Millisecond, 60*time.Second) ||
		!validOptionalDuration(opt.ConnMaxIdleTime, time.Second, 24*time.Hour) ||
		!validOptionalDuration(opt.ConnMaxLifetime, time.Second, 7*24*time.Hour) ||
		!validOptionalDuration(opt.ConnMaxLifetimeJitter, time.Millisecond, 24*time.Hour) {
		return false
	}
	if opt.MinRetryBackoff > 0 && opt.MaxRetryBackoff > 0 && opt.MinRetryBackoff > opt.MaxRetryBackoff {
		return false
	}
	return opt.ConnMaxLifetime == 0 || opt.ConnMaxLifetimeJitter <= opt.ConnMaxLifetime
}

func redisPathDB(path string) (int, bool) {
	if path == "" || path == "/" {
		return 0, false
	}
	if len(path) < 2 || path[0] != '/' || !canonicalUint(path[1:]) {
		return -1, false
	}
	value, err := strconv.ParseUint(path[1:], 10, 16)
	if err != nil || value > maxRedisDB {
		return -1, false
	}
	return int(value), true
}

func validRedisHost(host string) bool {
	if !validRedisText(host, maxRedisHostBytes, false) {
		return false
	}
	if net.ParseIP(host) != nil {
		return true
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.' {
			continue
		}
		return false
	}
	return !strings.HasPrefix(host, ".") && !strings.HasSuffix(host, ".") && !strings.Contains(host, "..")
}

func validOptionalDuration(value, minimum, maximum time.Duration) bool {
	return value == 0 || value >= minimum && value <= maximum
}

func validRedisText(value string, maxBytes int, allowEmpty bool) bool {
	if len(value) > maxBytes || !utf8.ValidString(value) || !allowEmpty && value == "" {
		return false
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}
