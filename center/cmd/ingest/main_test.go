package main

import (
	"testing"
	"time"
)

func TestValidRuntimeDependencies(t *testing.T) {
	tests := []struct {
		name        string
		redisURL    string
		databaseURL string
		want        bool
	}{
		{name: "bring-up 无外部依赖", want: true},
		{name: "仅数据库", databaseURL: "postgres://configured", want: true},
		{name: "生产依赖齐全", redisURL: "redis://configured", databaseURL: "postgres://configured", want: true},
		{name: "Redis 不得绕过授权库", redisURL: "redis://secret", want: false},
		{name: "空白数据库仍视为缺失", redisURL: "redis://secret", databaseURL: " \t", want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := validRuntimeDependencies(test.redisURL, test.databaseURL); got != test.want {
				t.Fatalf("validRuntimeDependencies()=%v want=%v", got, test.want)
			}
		})
	}
}

func TestParseEnrollmentTargetsEnv(t *testing.T) {
	raw := `[{"token":"0123456789abcdefghijklmnopqrstuvwxyzABCDE_f","org_id":"10000000-0000-4000-8000-000000000001","hostname":"web-01","architecture":"amd64","expires_at":"2026-08-26T00:00:00Z"}]`
	targets, ok := parseEnrollmentTargetsEnv(raw)
	if !ok || len(targets) != 1 || targets[0].Hostname != "web-01" ||
		!targets[0].ExpiresAt.Equal(time.Date(2026, 8, 26, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("parseEnrollmentTargetsEnv=(%+v,%v)", targets, ok)
	}
	for _, bad := range []string{"null", `[{"token":"x","extra":true}]`, raw + `{}`} {
		if _, ok := parseEnrollmentTargetsEnv(bad); ok {
			t.Fatalf("parseEnrollmentTargetsEnv accepted %q", bad)
		}
	}
}
