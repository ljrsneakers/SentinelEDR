package storage

import (
	"context"
	"crypto/tls"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const validPlainPostgresURL = "postgres://sentinel:password@postgres:5432/sentineledr?sslmode=disable"

func noPostgresEnv(string) (string, bool) { return "", false }

func TestPostgresConfigUsesVerifiedBoundedDefaults(t *testing.T) {
	cfg, err := normalizePostgresConfigWithLookup(
		"postgresql://sentinel:p%40ss@db.example:5433/sentineledr",
		PostgresDialConfig{}, noPostgresEnv,
	)
	if err != nil {
		t.Fatalf("normalizePostgresConfigWithLookup: %v", err)
	}
	conn := cfg.ConnConfig
	if conn.Host != "db.example" || conn.Port != 5433 || conn.Database != "sentineledr" ||
		conn.User != "sentinel" || conn.Password != "p@ss" || conn.ConnectTimeout != postgresConnectTimeout {
		t.Fatalf("unexpected connection config: %+v", conn.Config)
	}
	if conn.TLSConfig == nil || conn.TLSConfig.InsecureSkipVerify ||
		conn.TLSConfig.MinVersion != tls.VersionTLS12 || conn.TLSConfig.ServerName != "db.example" {
		t.Fatalf("unsafe TLS config: %+v", conn.TLSConfig)
	}
	if len(conn.Fallbacks) != 0 || conn.ValidateConnect != nil {
		t.Fatalf("unexpected fallback/callback config: %+v", conn.Config)
	}
	if len(conn.RuntimeParams) != 1 || conn.RuntimeParams["application_name"] != "sentineledr-center" {
		t.Fatalf("unexpected runtime params: %+v", conn.RuntimeParams)
	}
	if cfg.MaxConns != postgresMaxConns || cfg.MinConns != postgresMinConns ||
		cfg.MinIdleConns != postgresMinIdle || cfg.MaxConnLifetime != time.Hour ||
		cfg.MaxConnLifetimeJitter != 5*time.Minute || cfg.MaxConnIdleTime != 30*time.Minute ||
		cfg.HealthCheckPeriod != time.Minute {
		t.Fatalf("unbounded pool config: %+v", cfg)
	}
}

func TestPostgresPlaintextRequiresExplicitOptIn(t *testing.T) {
	if cfg, err := normalizePostgresConfigWithLookup(validPlainPostgresURL,
		PostgresDialConfig{}, noPostgresEnv); cfg != nil || !errors.Is(err, errInvalidPostgresConfig) {
		t.Fatalf("plaintext without opt-in = (%+v,%v)", cfg, err)
	}
	cfg, err := normalizePostgresConfigWithLookup(validPlainPostgresURL,
		PostgresDialConfig{AllowPlaintext: true}, noPostgresEnv)
	if err != nil {
		t.Fatalf("explicit plaintext rejected: %v", err)
	}
	if cfg.ConnConfig.TLSConfig != nil {
		t.Fatalf("plaintext unexpectedly configured TLS: %+v", cfg.ConnConfig.TLSConfig)
	}
}

func TestPostgresConfigRejectsUnsafeURLAndEnvironment(t *testing.T) {
	invalidUTF8 := "postgres://sentinel:pass@db.example:5432/db?sslmode=" + string([]byte{0xff})
	tests := []struct {
		name string
		raw  string
		cfg  PostgresDialConfig
	}{
		{name: "keyword form", raw: "host=db.example user=sentinel password=secret dbname=db"},
		{name: "uppercase scheme", raw: "POSTGRES://sentinel:pass@db.example:5432/db"},
		{name: "missing host", raw: "postgres://sentinel:pass@:5432/db"},
		{name: "leading host hyphen", raw: "postgres://sentinel:pass@-db.example:5432/db"},
		{name: "trailing host hyphen", raw: "postgres://sentinel:pass@db-.example:5432/db"},
		{name: "oversized host label", raw: "postgres://sentinel:pass@" + strings.Repeat("a", 64) + ".example:5432/db"},
		{name: "unix socket", raw: "postgres://sentinel:pass@/db"},
		{name: "multiple hosts", raw: "postgres://sentinel:pass@db1:5432,db2:5432/db"},
		{name: "missing port", raw: "postgres://sentinel:pass@db.example/db"},
		{name: "noncanonical port", raw: "postgres://sentinel:pass@db.example:05432/db"},
		{name: "zero port", raw: "postgres://sentinel:pass@db.example:0/db"},
		{name: "large port", raw: "postgres://sentinel:pass@db.example:65536/db"},
		{name: "empty port", raw: "postgres://sentinel:pass@db.example:/db"},
		{name: "missing user", raw: "postgres://:pass@db.example:5432/db"},
		{name: "missing password", raw: "postgres://sentinel@db.example:5432/db"},
		{name: "empty password", raw: "postgres://sentinel:@db.example:5432/db"},
		{name: "missing database", raw: "postgres://sentinel:pass@db.example:5432/"},
		{name: "nested path", raw: "postgres://sentinel:pass@db.example:5432/db/schema"},
		{name: "encoded path", raw: "postgres://sentinel:pass@db.example:5432/%64b"},
		{name: "fragment", raw: "postgres://sentinel:pass@db.example:5432/db#secret-sentinel"},
		{name: "force query", raw: "postgres://sentinel:pass@db.example:5432/db?"},
		{name: "unknown query", raw: "postgres://sentinel:pass@db.example:5432/db?pool_max_conns=999999"},
		{name: "runtime params", raw: "postgres://sentinel:pass@db.example:5432/db?search_path=secret"},
		{name: "duplicate sslmode", raw: "postgres://sentinel:pass@db.example:5432/db?sslmode=verify-full&sslmode=disable"},
		{name: "encoded query", raw: "postgres://sentinel:pass@db.example:5432/db?sslmode=verify%2Dfull"},
		{name: "trailing query separator", raw: "postgres://sentinel:pass@db.example:5432/db?sslmode=verify-full&"},
		{name: "prefer fallback", raw: "postgres://sentinel:pass@db.example:5432/db?sslmode=prefer"},
		{name: "allow fallback", raw: "postgres://sentinel:pass@db.example:5432/db?sslmode=allow"},
		{name: "tls without hostname verification", raw: "postgres://sentinel:pass@db.example:5432/db?sslmode=require"},
		{name: "ca without hostname verification", raw: "postgres://sentinel:pass@db.example:5432/db?sslmode=verify-ca"},
		{name: "plaintext still needs opt in", raw: validPlainPostgresURL},
		{name: "invalid utf8", raw: invalidUTF8},
		{name: "raw control", raw: "postgres://sentinel:pass@db.example:5432/db\nsecret"},
		{name: "decoded password control", raw: "postgres://sentinel:pass%0Aword@db.example:5432/db"},
		{name: "leading whitespace", raw: " " + validPlainPostgresURL, cfg: PostgresDialConfig{AllowPlaintext: true}},
		{name: "oversized", raw: "postgres://sentinel:" + strings.Repeat("a", maxPostgresURLBytes) + "@db.example:5432/db"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg, err := normalizePostgresConfigWithLookup(test.raw, test.cfg, noPostgresEnv)
			if cfg != nil || !errors.Is(err, errInvalidPostgresConfig) {
				t.Fatalf("normalizePostgresConfigWithLookup = (%+v,%v)", cfg, err)
			}
			if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "pass") {
				t.Fatalf("configuration error leaked input: %v", err)
			}
		})
	}

	for _, variable := range pgxConnectionEnvironment {
		t.Run(variable, func(t *testing.T) {
			lookup := func(name string) (string, bool) { return "secret-environment-sentinel", name == variable }
			cfg, err := normalizePostgresConfigWithLookup(
				"postgres://sentinel:pass@db.example:5432/db", PostgresDialConfig{}, lookup)
			if cfg != nil || !errors.Is(err, errInvalidPostgresConfig) ||
				strings.Contains(err.Error(), "secret-environment-sentinel") {
				t.Fatalf("environment override %s was not safely rejected: (%+v,%v)", variable, cfg, err)
			}
		})
	}
}

type postgresLifecyclePool struct {
	pingErr    error
	pingPanic  bool
	closePanic bool
	closed     bool
}

func (p *postgresLifecyclePool) Exec(context.Context, string, ...any) (pgconn.CommandTag, error) {
	panic("unexpected Exec")
}

func (p *postgresLifecyclePool) Query(context.Context, string, ...any) (pgx.Rows, error) {
	panic("unexpected Query")
}

func (p *postgresLifecyclePool) QueryRow(context.Context, string, ...any) pgx.Row {
	panic("unexpected QueryRow")
}

func (p *postgresLifecyclePool) Begin(context.Context) (pgx.Tx, error) {
	panic("unexpected Begin")
}

func (p *postgresLifecyclePool) Ping(context.Context) error {
	if p.pingPanic {
		panic("postgres-ping-secret-sentinel")
	}
	return p.pingErr
}

func (p *postgresLifecyclePool) Close() {
	p.closed = true
	if p.closePanic {
		panic("postgres-close-secret-sentinel")
	}
}

func TestPostgresDialRejectsBeforePoolCreation(t *testing.T) {
	calls := 0
	pool, err := openPostgresPool(context.Background(), validPlainPostgresURL, PostgresDialConfig{},
		func(context.Context, *pgxpool.Config) (PgxPool, error) {
			calls++
			return &postgresLifecyclePool{}, nil
		})
	if pool != nil || !errors.Is(err, errInvalidPostgresConfig) || calls != 0 {
		t.Fatalf("openPostgresPool = (%v,%v), calls=%d; want pre-pool rejection", pool, err, calls)
	}
}

func TestPostgresParserFailuresAreSynthetic(t *testing.T) {
	const secret = "postgres-parser-secret-sentinel"
	tests := []struct {
		name   string
		parser postgresConfigParser
	}{
		{name: "nil parser"},
		{name: "error", parser: func(string) (*pgxpool.Config, error) { return nil, errors.New(secret) }},
		{name: "panic", parser: func(string) (*pgxpool.Config, error) { panic(secret) }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg, ok := callPostgresConfigParser("postgres://redacted", test.parser)
			if cfg != nil || ok {
				t.Fatalf("parser failure escaped: (%+v,%v)", cfg, ok)
			}
		})
	}
}

func TestPostgresDialLifecycleFailuresAreSynthetic(t *testing.T) {
	const secret = "postgres-lifecycle-secret-sentinel"
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	tests := []struct {
		name    string
		ctx     context.Context
		factory postgresPoolFactory
	}{
		{name: "nil context", factory: func(context.Context, *pgxpool.Config) (PgxPool, error) {
			return &postgresLifecyclePool{}, nil
		}},
		{name: "cancelled context", ctx: cancelled, factory: func(context.Context, *pgxpool.Config) (PgxPool, error) {
			return &postgresLifecyclePool{}, nil
		}},
		{name: "factory error", ctx: context.Background(), factory: func(context.Context, *pgxpool.Config) (PgxPool, error) {
			return nil, errors.New(secret)
		}},
		{name: "factory panic", ctx: context.Background(), factory: func(context.Context, *pgxpool.Config) (PgxPool, error) {
			panic(secret)
		}},
		{name: "nil pool", ctx: context.Background(), factory: func(context.Context, *pgxpool.Config) (PgxPool, error) {
			return nil, nil
		}},
		{name: "ping error", ctx: context.Background(), factory: func(context.Context, *pgxpool.Config) (PgxPool, error) {
			return &postgresLifecyclePool{pingErr: errors.New(secret)}, nil
		}},
		{name: "ping panic", ctx: context.Background(), factory: func(context.Context, *pgxpool.Config) (PgxPool, error) {
			return &postgresLifecyclePool{pingPanic: true}, nil
		}},
		{name: "close panic after ping error", ctx: context.Background(), factory: func(context.Context, *pgxpool.Config) (PgxPool, error) {
			return &postgresLifecyclePool{pingErr: errors.New(secret), closePanic: true}, nil
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			pool, err := openPostgresPool(test.ctx, validPlainPostgresURL,
				PostgresDialConfig{AllowPlaintext: true}, test.factory)
			if pool != nil || !errors.Is(err, errPostgresUnavailable) || strings.Contains(err.Error(), secret) {
				t.Fatalf("unsafe dial result = (%v,%v)", pool, err)
			}
		})
	}
}

func TestPostgresPingAndCloseFailuresAreContained(t *testing.T) {
	pool := &postgresLifecyclePool{pingErr: errors.New("postgres-runtime-secret-sentinel"), closePanic: true}
	store := NewWithPool(pool, nil)
	if err := store.Ping(context.Background()); !errors.Is(err, errPostgresUnavailable) ||
		strings.Contains(err.Error(), "secret") {
		t.Fatalf("unsafe Ping error: %v", err)
	}
	store.Close()
	if !pool.closed {
		t.Fatal("Close was not attempted")
	}
}
