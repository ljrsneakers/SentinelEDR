package ai

import (
	"strings"
	"testing"
)

func TestRedactMasksSecretsKeepsPayload(t *testing.T) {
	in := `<?php
$conn = mysqli_connect("db", "wp", "S3cr3tP@ss!");
define('DB_PASSWORD', 'hunter2value');
$key = "AKIAIOSFODNN7EXAMPLE";
// attacker payload we MUST keep for the model:
eval(base64_decode("ZWNobyAncHduZWQnOw=="));
`
	r := NewRedactor()
	out, n := r.Redact(in)

	if n == 0 {
		t.Fatal("expected at least one redaction")
	}
	for _, secret := range []string{"S3cr3tP@ss!", "hunter2value", "AKIAIOSFODNN7EXAMPLE"} {
		if strings.Contains(out, secret) {
			t.Fatalf("secret %q leaked into output:\n%s", secret, out)
		}
	}
	// The attacker payload must survive so the model can inspect it.
	if !strings.Contains(out, "base64_decode") || !strings.Contains(out, "ZWNobyAncHduZWQnOw==") {
		t.Fatalf("payload was over-redacted:\n%s", out)
	}
	if !strings.Contains(out, "[REDACTED") {
		t.Fatalf("expected redaction markers:\n%s", out)
	}
}

func TestRedactPrivateKeyAndEmailAndBearer(t *testing.T) {
	in := "contact admin@victim.com\n" +
		"Authorization: Bearer abcDEF123456789tokentoken\n" +
		"-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\nsecretlines\n-----END RSA PRIVATE KEY-----\n"
	r := NewRedactor()
	out, n := r.Redact(in)

	if n < 3 {
		t.Fatalf("expected >=3 redactions, got %d\n%s", n, out)
	}
	for _, secret := range []string{"admin@victim.com", "abcDEF123456789tokentoken", "MIIEpAIBAAKCAQEA"} {
		if strings.Contains(out, secret) {
			t.Fatalf("secret %q leaked:\n%s", secret, out)
		}
	}
}

func TestRedactMasksCommonOutboundCredentialShapes(t *testing.T) {
	in := "Authorization: Basic dXNlcjpCYXNpY1NlY3JldDEyMw==\n" +
		`Cookie: session="CookieSecret123"; csrf=CSRFSecret456` + "\n" +
		`Set-Cookie: admin='SetCookieSecret789'; HttpOnly; Secure` + "\n" +
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJKV1RTZWNyZXQxMjMifQ.c2lnbmF0dXJlMTIzNDU2\n" +
		"requirepass RedisSecret123\n" +
		"from=\"45.9.148.99\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEF1dGhvcml6ZWRLZXlTZWNyZXQxMjM admin@host\n"

	out, n := NewRedactor().Redact(in)
	if n < 6 {
		t.Fatalf("expected at least 6 redactions, got %d\n%s", n, out)
	}
	for _, secret := range []string{
		"dXNlcjpCYXNpY1NlY3JldDEyMw==",
		"CookieSecret123",
		"CSRFSecret456",
		"SetCookieSecret789",
		"eyJzdWIiOiJKV1RTZWNyZXQxMjMifQ",
		"RedisSecret123",
		"AAAAC3NzaC1lZDI1NTE5AAAAIEF1dGhvcml6ZWRLZXlTZWNyZXQxMjM",
	} {
		if strings.Contains(out, secret) {
			t.Fatalf("secret %q leaked:\n%s", secret, out)
		}
	}
	if !strings.Contains(out, "requirepass ****") {
		t.Fatalf("Redis evidence must preserve only the masked directive:\n%s", out)
	}
}

func TestRedactNoSecretsIsZero(t *testing.T) {
	in := "echo 'hello world'; $x = 1 + 2;"
	_, n := NewRedactor().Redact(in)
	if n != 0 {
		t.Fatalf("expected 0 redactions, got %d", n)
	}
}

// TestRedactMasksShadowPasswordHash pins the /etc/shadow crypt-hash rule: the
// offline-crackable hash body of every real crypt format ($6$ sha512crypt,
// $2b$ bcrypt, $y$ yescrypt) is masked while the username prefix and the aging
// tail survive, and locked/no-hash fields (*, !) are left untouched. All hash
// bodies below are obviously-fake fixtures, not real secrets.
func TestRedactMasksShadowPasswordHash(t *testing.T) {
	in := "root:$6$rounds5000$abcdefghijkl$FAKEsha512HASHbody0123456789abcdefABCDEFxyz:19876:0:99999:7:::\n" +
		"admin:$2b$12$abcdefghijklmnopqrstuvFAKEbcryptHASHbody0123456789ABC:19876:0:99999:7:::\n" +
		"svc:$y$j9T$abcdEFGH$FAKEyescryptHASHbody0123456789abcdefXYZ:19876:0:99999:7:::\n" +
		"daemon:*:19000:0:99999:7:::\n" +
		"locked:!:19000:0:99999:7:::\n"

	out, n := NewRedactor().Redact(in)
	if n < 3 {
		t.Fatalf("expected >=3 shadow-hash redactions, got %d\n%s", n, out)
	}
	for _, hash := range []string{
		"FAKEsha512HASHbody0123456789abcdefABCDEFxyz",
		"FAKEbcryptHASHbody0123456789ABC",
		"FAKEyescryptHASHbody0123456789abcdefXYZ",
	} {
		if strings.Contains(out, hash) {
			t.Fatalf("password hash %q leaked into output:\n%s", hash, out)
		}
	}
	// Username prefix + aging tail must survive so the record stays legible.
	for _, keep := range []string{"root:[REDACTED:password_hash]", "admin:[REDACTED:password_hash]", "svc:[REDACTED:password_hash]", ":19876:0:99999:7:::"} {
		if !strings.Contains(out, keep) {
			t.Fatalf("expected to preserve %q:\n%s", keep, out)
		}
	}
	// Locked / no-hash fields carry nothing crackable and must not be rewritten.
	for _, untouched := range []string{"daemon:*:19000:0:99999:7:::", "locked:!:19000:0:99999:7:::"} {
		if !strings.Contains(out, untouched) {
			t.Fatalf("locked/no-hash line must be left intact, missing %q:\n%s", untouched, out)
		}
	}
}
