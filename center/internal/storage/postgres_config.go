package storage

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	maxPostgresURLBytes            = 2_048
	maxPostgresHostBytes           = 253
	maxPostgresIdentifierLen       = 63
	maxPostgresPasswordBytes       = 1_024
	postgresConnectTimeout         = 5 * time.Second
	postgresMaxConns         int32 = 16
	postgresMinConns         int32 = 0
	postgresMinIdle          int32 = 0
)

var (
	errInvalidPostgresConfig = errors.New("storage: invalid postgres configuration")
	errPostgresUnavailable   = errors.New("storage: postgres unavailable")
)

// PostgresDialConfig 冻结 PostgreSQL 连接的传输策略。明文只允许部署者对受控
// 单机/容器网络显式确认；其它场景默认要求校验主机名的 TLS。
type PostgresDialConfig struct {
	AllowPlaintext bool
}

// pgxConnectionEnvironment 是 pgx/libpq 会隐式合并进显式 URL 的连接环境变量。
// 本项目只接受 DATABASE_URL 这一份可审计真相，避免 service/passfile、Unix socket、
// TLS 降级或任意 runtime 参数从进程环境旁路本层校验。
var pgxConnectionEnvironment = [...]string{
	"PGHOST", "PGPORT", "PGDATABASE", "PGUSER", "PGPASSWORD", "PGPASSFILE",
	"PGSERVICE", "PGSERVICEFILE", "PGSSLMODE", "PGSSLKEY", "PGSSLCERT",
	"PGSSLROOTCERT", "PGSSLPASSWORD", "PGSSLSNI", "PGSSLNEGOTIATION", "PGCONNECT_TIMEOUT",
	"PGTARGETSESSIONATTRS", "PGAPPNAME", "PGOPTIONS", "PGTZ", "PGMINPROTOCOLVERSION",
	"PGMAXPROTOCOLVERSION",
}

type postgresPoolFactory func(context.Context, *pgxpool.Config) (PgxPool, error)
type postgresConfigParser func(string) (*pgxpool.Config, error)
type postgresPinger interface {
	Ping(context.Context) error
}
type postgresCloser interface {
	Close()
}

// OpenPool 为迁移器等确实需要 *pgxpool.Pool 的入口复用同一配置和初始化边界。
func OpenPool(ctx context.Context, raw string, cfg PostgresDialConfig) (*pgxpool.Pool, error) {
	pool, err := openPostgresPool(ctx, raw, cfg, defaultPostgresPoolFactory)
	if err != nil {
		return nil, err
	}
	concrete, ok := pool.(*pgxpool.Pool)
	if !ok || concrete == nil {
		safeClosePostgresPool(pool)
		return nil, errPostgresUnavailable
	}
	return concrete, nil
}

// ClosePool 为只使用底层池的迁移器提供与 Postgres.Close 相同的 panic 隔离。
func ClosePool(pool PgxPool) {
	safeClosePostgresPool(pool)
}

func defaultPostgresPoolFactory(ctx context.Context, cfg *pgxpool.Config) (PgxPool, error) {
	return pgxpool.NewWithConfig(ctx, cfg)
}

func openPostgresPool(ctx context.Context, raw string, dialCfg PostgresDialConfig,
	factory postgresPoolFactory,
) (PgxPool, error) {
	if ctx == nil || ctx.Err() != nil || factory == nil {
		return nil, errPostgresUnavailable
	}
	poolCfg, err := normalizePostgresConfig(raw, dialCfg)
	if err != nil {
		return nil, errInvalidPostgresConfig
	}
	pool, ok := callPostgresPoolFactory(ctx, factory, poolCfg)
	if !ok || pool == nil {
		safeClosePostgresPool(pool)
		return nil, errPostgresUnavailable
	}
	pingCtx, cancel := context.WithTimeout(ctx, postgresConnectTimeout)
	defer cancel()
	if !callPostgresPing(pingCtx, pool) {
		safeClosePostgresPool(pool)
		return nil, errPostgresUnavailable
	}
	return pool, nil
}

func normalizePostgresConfig(raw string, dialCfg PostgresDialConfig) (*pgxpool.Config, error) {
	return normalizePostgresConfigWithLookup(raw, dialCfg, os.LookupEnv)
}

func normalizePostgresConfigWithLookup(raw string, dialCfg PostgresDialConfig,
	lookupEnv func(string) (string, bool),
) (*pgxpool.Config, error) {
	if !validPostgresText(raw, maxPostgresURLBytes, false) || strings.TrimSpace(raw) != raw ||
		strings.Contains(raw, "#") || lookupEnv == nil {
		return nil, errInvalidPostgresConfig
	}
	for _, name := range pgxConnectionEnvironment {
		if _, present := lookupEnv(name); present {
			return nil, errInvalidPostgresConfig
		}
	}

	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.Host == "" || u.Hostname() == "" ||
		u.RawPath != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" {
		return nil, errInvalidPostgresConfig
	}
	if u.Scheme != "postgres" && u.Scheme != "postgresql" || !strings.HasPrefix(raw, u.Scheme+"://") {
		return nil, errInvalidPostgresConfig
	}
	host := u.Hostname()
	if !validPostgresHost(host) || strings.HasSuffix(u.Host, ":") || strings.Contains(u.Host, ",") {
		return nil, errInvalidPostgresConfig
	}
	portText := u.Port()
	portValue, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || portValue == 0 || len(portText) > 1 && portText[0] == '0' {
		return nil, errInvalidPostgresConfig
	}
	if u.User == nil {
		return nil, errInvalidPostgresConfig
	}
	username := u.User.Username()
	password, hasPassword := u.User.Password()
	if !validPostgresIdentifier(username) || !hasPassword ||
		!validPostgresText(password, maxPostgresPasswordBytes, false) {
		return nil, errInvalidPostgresConfig
	}
	if len(u.Path) < 2 || u.Path[0] != '/' || strings.Contains(u.Path[1:], "/") ||
		!validPostgresIdentifier(u.Path[1:]) {
		return nil, errInvalidPostgresConfig
	}
	database := u.Path[1:]

	query, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(query) > 1 {
		return nil, errInvalidPostgresConfig
	}
	sslMode := "verify-full"
	if values, present := query["sslmode"]; present {
		if len(values) != 1 {
			return nil, errInvalidPostgresConfig
		}
		sslMode = values[0]
	}
	if u.RawQuery != "" && u.RawQuery != "sslmode="+sslMode {
		return nil, errInvalidPostgresConfig
	}
	if sslMode != "verify-full" && (sslMode != "disable" || !dialCfg.AllowPlaintext) {
		return nil, errInvalidPostgresConfig
	}
	for key := range query {
		if key != "sslmode" {
			return nil, errInvalidPostgresConfig
		}
	}

	// 交给 pgx 的只是一份由本层重建的规范 URL；所有能触发文件读取、fallback、
	// runtime 参数或资源扩张的输入均已被排除，解析后仍再次覆盖安全关键字段。
	canonical := *u
	canonical.RawQuery = url.Values{"sslmode": {sslMode}}.Encode()
	parsed, ok := callPostgresConfigParser(canonical.String(), pgxpool.ParseConfig)
	if !ok || parsed == nil || parsed.ConnConfig == nil {
		return nil, errInvalidPostgresConfig
	}
	parsed.ConnConfig.Host = host
	parsed.ConnConfig.Port = uint16(portValue)
	parsed.ConnConfig.Database = database
	parsed.ConnConfig.User = username
	parsed.ConnConfig.Password = password
	parsed.ConnConfig.ConnectTimeout = postgresConnectTimeout
	parsed.ConnConfig.Fallbacks = nil
	parsed.ConnConfig.ValidateConnect = nil
	parsed.ConnConfig.RuntimeParams = map[string]string{"application_name": "sentineledr-center"}
	if sslMode == "verify-full" {
		parsed.ConnConfig.TLSConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: host,
		}
	} else {
		parsed.ConnConfig.TLSConfig = nil
	}
	parsed.MaxConns = postgresMaxConns
	parsed.MinConns = postgresMinConns
	parsed.MinIdleConns = postgresMinIdle
	parsed.MaxConnLifetime = time.Hour
	parsed.MaxConnLifetimeJitter = 5 * time.Minute
	parsed.MaxConnIdleTime = 30 * time.Minute
	parsed.HealthCheckPeriod = time.Minute
	return parsed, nil
}

func callPostgresConfigParser(raw string, parser postgresConfigParser) (cfg *pgxpool.Config, completed bool) {
	defer func() {
		if recover() != nil {
			cfg = nil
			completed = false
		}
	}()
	if parser == nil {
		return nil, false
	}
	cfg, err := parser(raw)
	return cfg, err == nil
}

func validPostgresHost(host string) bool {
	if !validPostgresText(host, maxPostgresHostBytes, false) {
		return false
	}
	if net.ParseIP(host) != nil {
		return true
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || !postgresHostAlphaNumeric(label[0]) ||
			!postgresHostAlphaNumeric(label[len(label)-1]) {
			return false
		}
		for i := range len(label) {
			if postgresHostAlphaNumeric(label[i]) || label[i] == '-' {
				continue
			}
			return false
		}
	}
	return true
}

func postgresHostAlphaNumeric(value byte) bool {
	return value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z' || value >= '0' && value <= '9'
}

func validPostgresIdentifier(value string) bool {
	if !validPostgresText(value, maxPostgresIdentifierLen, false) {
		return false
	}
	for i := range len(value) {
		c := value[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '_' || c == '-' || c == '.' {
			continue
		}
		return false
	}
	return true
}

func validPostgresText(value string, maxBytes int, allowEmpty bool) bool {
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

func callPostgresPoolFactory(ctx context.Context, factory postgresPoolFactory,
	cfg *pgxpool.Config,
) (pool PgxPool, completed bool) {
	defer func() {
		if recover() != nil {
			pool = nil
			completed = false
		}
	}()
	pool, err := factory(ctx, cfg)
	return pool, err == nil
}

func callPostgresPing(ctx context.Context, pool postgresPinger) (completed bool) {
	defer func() {
		if recover() != nil {
			completed = false
		}
	}()
	return ctx != nil && ctx.Err() == nil && pool != nil && pool.Ping(ctx) == nil
}

func safeClosePostgresPool(pool postgresCloser) {
	defer func() { _ = recover() }()
	if pool != nil {
		pool.Close()
	}
}
