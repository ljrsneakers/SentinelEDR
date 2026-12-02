package auth

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// testSecret 返回一枚满足最小长度要求的测试密钥。
func testSecret() []byte {
	return []byte("0123456789abcdef0123456789abcdef") // 32 字节
}

const testIssuer = "sentineledr-test"

const (
	testUserID = "abcdefab-cdef-4abc-8def-abcdefabcdef"
	testOrgID  = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
)

func TestNewIssuerRejectsShortSecret(t *testing.T) {
	if _, err := NewIssuer([]byte("too-short"), time.Minute, testIssuer); err == nil {
		t.Fatal("短密钥应被拒绝")
	}
}

func TestNewIssuerRejectsInvalidPreviousKeyring(t *testing.T) {
	active := []byte(strings.Repeat("a", minSecretLen))
	for name, previous := range map[string][][]byte{
		"weak":      {[]byte("too-short")},
		"duplicate": {append([]byte(nil), active...)},
		"too_many":  {[]byte(strings.Repeat("b", minSecretLen)), []byte(strings.Repeat("c", minSecretLen))},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewIssuer(active, time.Minute, testIssuer, previous...); err == nil {
				t.Fatal("非法 previous keyring 应被拒绝")
			}
		})
	}
}

func TestJWTKeyringRollingRotationAndLegacyCompatibility(t *testing.T) {
	oldSecret := []byte(strings.Repeat("o", minSecretLen))
	newSecret := []byte(strings.Repeat("n", minSecretLen))

	oldOnly, err := NewIssuer(oldSecret, time.Hour, testIssuer)
	if err != nil {
		t.Fatal(err)
	}
	oldToken, _, err := oldOnly.Issue(testUserID, testOrgID, string(RoleAdmin), 7)
	if err != nil {
		t.Fatal(err)
	}
	if got := testTokenKeyID(t, oldToken); got != newJWTSigningKey(oldSecret).id {
		t.Fatalf("old token kid=%q", got)
	}
	if strings.Contains(oldToken, string(oldSecret)) {
		t.Fatal("token 不得包含原始签名密钥")
	}

	// 准备阶段先在旧 active 后加入新 previous；旧实例签发的 token 继续有效，
	// 新 token 仍只能由 active(旧密钥)签发。
	prepare, err := NewIssuer(oldSecret, time.Hour, testIssuer, newSecret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := prepare.Verify(oldToken); err != nil {
		t.Fatalf("prepare verifier rejected old token: %v", err)
	}
	preparedToken, _, err := prepare.Issue(testUserID, testOrgID, string(RoleViewer), 7)
	if err != nil {
		t.Fatal(err)
	}
	if got := testTokenKeyID(t, preparedToken); got != newJWTSigningKey(oldSecret).id {
		t.Fatalf("prepare signer used non-active kid=%q", got)
	}

	// 激活阶段交换 active/previous；新旧实例签发的 token 在重叠窗口均有效，
	// 但新签发只使用新 active。
	activate, err := NewIssuer(newSecret, time.Hour, testIssuer, oldSecret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := activate.Verify(oldToken); err != nil {
		t.Fatalf("activate verifier rejected old token: %v", err)
	}
	newToken, _, err := activate.Issue(testUserID, testOrgID, string(RoleViewer), 7)
	if err != nil {
		t.Fatal(err)
	}
	if got := testTokenKeyID(t, newToken); got != newJWTSigningKey(newSecret).id || len(got) != 43 {
		t.Fatalf("new token kid=%q len=%d", got, len(got))
	}
	if _, err := oldOnly.Verify(newToken); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("old-only verifier accepted new token: %v", err)
	}

	// 历史无 kid JWT 只在 active/previous 两把有界密钥内兼容；清退 previous 后
	// 旧签名立即失效。
	legacyOld := signTestClaims(t, oldSecret, "")
	if _, err := activate.Verify(legacyOld); err != nil {
		t.Fatalf("legacy previous token rejected during overlap: %v", err)
	}
	newOnly, err := NewIssuer(newSecret, time.Hour, testIssuer)
	if err != nil {
		t.Fatal(err)
	}
	for name, token := range map[string]string{"keyed_old": oldToken, "legacy_old": legacyOld} {
		t.Run(name, func(t *testing.T) {
			if _, err := newOnly.Verify(token); !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("retired old token accepted: %v", err)
			}
		})
	}

	if _, err := activate.Verify(signTestClaims(t, newSecret, "unknown-key")); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("unknown kid accepted: %v", err)
	}
	if _, err := activate.Verify(signTestClaims(t, newSecret, newJWTSigningKey(oldSecret).id)); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("kid/signature mismatch accepted: %v", err)
	}
}

func TestJWTKeyringFreezesPreviousSecret(t *testing.T) {
	active := []byte(strings.Repeat("a", minSecretLen))
	previous := []byte(strings.Repeat("p", minSecretLen))
	legacyPrevious := signTestClaims(t, previous, "")
	issuer, err := NewIssuer(active, time.Hour, testIssuer, previous)
	if err != nil {
		t.Fatal(err)
	}
	for index := range previous {
		previous[index] = 'x'
	}
	if _, err := issuer.Verify(legacyPrevious); err != nil {
		t.Fatalf("caller mutation changed frozen previous key: %v", err)
	}
}

func signTestClaims(t *testing.T, secret []byte, keyID string) string {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	claims := Claims{
		UserID:      testUserID,
		OrgID:       testOrgID,
		Role:        string(RoleAdmin),
		AuthVersion: 7,
		Purpose:     SessionPurpose,
		SessionID:   "11111111-1111-4111-8111-111111111111",
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    testIssuer,
			Subject:   testUserID,
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	if keyID != "" {
		token.Header["kid"] = keyID
	}
	signed, err := token.SignedString(secret)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func testTokenKeyID(t *testing.T, raw string) string {
	t.Helper()
	token, _, err := jwt.NewParser().ParseUnverified(raw, &Claims{})
	if err != nil {
		t.Fatal(err)
	}
	keyID, ok := token.Header["kid"].(string)
	if !ok {
		t.Fatalf("token kid type=%T", token.Header["kid"])
	}
	return keyID
}

func TestNewIssuerBoundsIdentity(t *testing.T) {
	for _, issuer := range []string{"", " leading", "trailing ", "line\nbreak", strings.Repeat("i", maxIssuerLen+1), string([]byte{0xff})} {
		if _, err := NewIssuer(testSecret(), time.Minute, issuer); err == nil {
			t.Fatalf("issuer %q should be rejected", issuer)
		}
	}
	if _, err := NewIssuer(testSecret(), time.Minute, strings.Repeat("i", maxIssuerLen)); err != nil {
		t.Fatalf("max issuer rejected: %v", err)
	}
}

func TestNewIssuerDefaultsTTL(t *testing.T) {
	// ttl<=0 应回退默认 15 分钟:签发后过期时间应落在 (now, now+16m) 内。
	iss, err := NewIssuer(testSecret(), 0, testIssuer)
	if err != nil {
		t.Fatalf("NewIssuer: %v", err)
	}
	_, exp, err := iss.Issue(testUserID, testOrgID, string(RoleAdmin), 1)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	d := time.Until(exp)
	if d <= 14*time.Minute || d > 16*time.Minute {
		t.Fatalf("默认 TTL 应约为 15 分钟,实际剩余 %v", d)
	}
}

func TestSessionTTLReturnsValidatedLifetime(t *testing.T) {
	issuer, err := NewIssuer(testSecret(), 37*time.Minute, testIssuer)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := issuer.SessionTTL(); !ok || got != 37*time.Minute {
		t.Fatalf("ttl=%v ok=%v", got, ok)
	}
	if got, ok := issuer.PasswordChangeSessionTTL(); !ok || got != 15*time.Minute {
		t.Fatalf("password-change ttl=%v ok=%v", got, ok)
	}
	var nilIssuer *Issuer
	if got, ok := nilIssuer.SessionTTL(); ok || got != 0 {
		t.Fatalf("nil ttl=%v ok=%v", got, ok)
	}
	if got, ok := nilIssuer.PasswordChangeSessionTTL(); ok || got != 0 {
		t.Fatalf("nil password-change ttl=%v ok=%v", got, ok)
	}
}

func TestIssueVerifyRoundTrip(t *testing.T) {
	iss, err := NewIssuer(testSecret(), time.Hour, testIssuer)
	if err != nil {
		t.Fatalf("NewIssuer: %v", err)
	}
	tok, exp, err := iss.Issue(testUserID, testOrgID, string(RoleAnalyst), 1)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if !exp.After(time.Now()) {
		t.Fatal("过期时间应在将来")
	}
	if exp.Nanosecond() != 0 {
		t.Fatalf("initial access expiry must use JWT second precision: %v", exp)
	}

	claims, err := iss.Verify(tok)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if claims.UserID != testUserID || claims.OrgID != testOrgID || claims.Role != "analyst" {
		t.Fatalf("claims 不符: %+v", claims)
	}
	if claims.Subject != testUserID {
		t.Fatalf("Subject 应等于 userID,得到 %q", claims.Subject)
	}
	if claims.Issuer != testIssuer {
		t.Fatalf("Issuer 不符: %q", claims.Issuer)
	}
}

func TestIssuePasswordChangeIsPurposeIsolatedAndShortLived(t *testing.T) {
	iss, err := NewIssuer(testSecret(), 24*time.Hour, testIssuer)
	if err != nil {
		t.Fatal(err)
	}
	token, expires, err := iss.IssuePasswordChange(testUserID, testOrgID, string(RoleOwner), 9)
	if err != nil {
		t.Fatal(err)
	}
	if remaining := time.Until(expires); remaining <= 14*time.Minute || remaining > 16*time.Minute {
		t.Fatalf("temporary token ttl=%v", remaining)
	}
	if expires.Nanosecond() != 0 {
		t.Fatalf("temporary access expiry must use JWT second precision: %v", expires)
	}
	claims, err := iss.Verify(token)
	if err != nil {
		t.Fatal(err)
	}
	if !claims.MustChangePassword || claims.Purpose != PasswordChangePurpose || claims.AuthVersion != 9 {
		t.Fatalf("claims=%#v", claims)
	}
}

func TestIssuePasswordChangeUntilUsesCommittedAuthority(t *testing.T) {
	iss, err := NewIssuer(testSecret(), 24*time.Hour, testIssuer)
	if err != nil {
		t.Fatal(err)
	}
	issuedAt := time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
	expiresAt := issuedAt.Add(15 * time.Minute)
	token, gotExpires, err := iss.IssuePasswordChangeSessionUntil(testUserID, testOrgID,
		string(RoleOwner), 9, "33333333-3333-4333-8333-333333333333", issuedAt, expiresAt)
	if err != nil || !gotExpires.Equal(expiresAt) {
		t.Fatalf("expires=%v error=%v", gotExpires, err)
	}
	claims, err := iss.Verify(token)
	if err != nil {
		t.Fatal(err)
	}
	if claims.IssuedAt == nil || !claims.IssuedAt.Equal(issuedAt) ||
		claims.ExpiresAt == nil || !claims.ExpiresAt.Equal(expiresAt) ||
		claims.Purpose != PasswordChangePurpose || !claims.MustChangePassword {
		t.Fatalf("claims=%#v", claims)
	}
	if _, _, err := iss.IssuePasswordChangeSessionUntil(testUserID, testOrgID, string(RoleOwner),
		9, "33333333-3333-4333-8333-333333333333", issuedAt, expiresAt.Add(time.Second)); err == nil {
		t.Fatal("expiry beyond committed password-change ttl accepted")
	}
}

func TestVerifyRejectsExpired(t *testing.T) {
	secret := testSecret()
	iss, err := NewIssuer(secret, time.Hour, testIssuer)
	if err != nil {
		t.Fatalf("NewIssuer: %v", err)
	}
	// 直接构造一枚过期 token(用同一密钥正确签名,仅 exp 在过去),以避免依赖
	// sleep 造成的计时抖动。
	now := time.Now()
	claims := Claims{
		UserID: testUserID, OrgID: testOrgID, Role: string(RoleAdmin), AuthVersion: 1,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    testIssuer,
			Subject:   testUserID,
			IssuedAt:  jwt.NewNumericDate(now.Add(-2 * time.Hour)),
			NotBefore: jwt.NewNumericDate(now.Add(-2 * time.Hour)),
			ExpiresAt: jwt.NewNumericDate(now.Add(-time.Hour)),
		},
	}
	expired, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(secret)
	if err != nil {
		t.Fatalf("构造过期 token: %v", err)
	}
	if _, err := iss.Verify(expired); err == nil {
		t.Fatal("过期 token 必须被拒绝")
	} else if !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("过期错误应归一化为 ErrInvalidToken,得到 %v", err)
	}
}

func TestVerifyForSessionDefersOnlyCurrentTemporalWindow(t *testing.T) {
	iss, err := NewIssuer(testSecret(), time.Hour, testIssuer)
	if err != nil {
		t.Fatal(err)
	}
	issuedAt := time.Now().UTC().Truncate(time.Second).Add(-2 * time.Hour)
	token, expiresAt, err := iss.IssueSessionAt(testUserID, testOrgID, string(RoleViewer), 1,
		"33333333-3333-4333-8333-333333333333", issuedAt)
	if err != nil {
		t.Fatal(err)
	}
	if !expiresAt.Before(time.Now()) {
		t.Fatal("fixture must be expired by the process clock")
	}
	claims, err := iss.verifyForSession(token)
	if err != nil || claims.ExpiresAt == nil || !claims.ExpiresAt.Equal(expiresAt) {
		t.Fatalf("verifyForSession claims=%#v error=%v", claims, err)
	}
	if claims.IssuedAt.Location() != time.UTC || claims.NotBefore.Location() != time.UTC ||
		claims.ExpiresAt.Location() != time.UTC {
		t.Fatalf("deferred temporal claims were not normalized to UTC: %#v", claims.RegisteredClaims)
	}
	if _, err := iss.Verify(token); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("ordinary Verify error=%v, want ErrInvalidToken", err)
	}
}

func TestVerifyForSessionRequiresBoundedStaticTemporalClaims(t *testing.T) {
	iss, err := NewIssuer(testSecret(), time.Hour, testIssuer)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	valid := func() Claims {
		return Claims{
			UserID: testUserID, OrgID: testOrgID, Role: string(RoleViewer), AuthVersion: 1,
			SessionID: "33333333-3333-4333-8333-333333333333",
			RegisteredClaims: jwt.RegisteredClaims{
				Issuer: testIssuer, Subject: testUserID, IssuedAt: jwt.NewNumericDate(now),
				NotBefore: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
			},
		}
	}
	tests := []struct {
		name string
		edit func(*Claims)
	}{
		{name: "missing issued at", edit: func(c *Claims) { c.IssuedAt = nil }},
		{name: "missing not before", edit: func(c *Claims) { c.NotBefore = nil }},
		{name: "missing expiry", edit: func(c *Claims) { c.ExpiresAt = nil }},
		{name: "issued and not-before differ", edit: func(c *Claims) { c.NotBefore = jwt.NewNumericDate(now.Add(time.Second)) }},
		{name: "empty window", edit: func(c *Claims) { c.ExpiresAt = jwt.NewNumericDate(now) }},
		{name: "before epoch", edit: func(c *Claims) {
			before := time.Unix(-2, 0).UTC()
			c.IssuedAt, c.NotBefore, c.ExpiresAt = jwt.NewNumericDate(before), jwt.NewNumericDate(before), jwt.NewNumericDate(before.Add(time.Second))
		}},
		{name: "ordinary ttl expansion", edit: func(c *Claims) { c.ExpiresAt = jwt.NewNumericDate(now.Add(time.Hour + time.Second)) }},
		{name: "password-change ttl expansion", edit: func(c *Claims) {
			c.Purpose, c.MustChangePassword = PasswordChangePurpose, true
			c.ExpiresAt = jwt.NewNumericDate(now.Add(passwordChangeTTL + time.Second))
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			claims := valid()
			tc.edit(&claims)
			token, signErr := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(testSecret())
			if signErr != nil {
				t.Fatal(signErr)
			}
			if _, verifyErr := iss.verifyForSession(token); !errors.Is(verifyErr, ErrInvalidToken) {
				t.Fatalf("error=%v, want ErrInvalidToken", verifyErr)
			}
		})
	}
}

func TestVerifyRejectsWrongSecret(t *testing.T) {
	signer, _ := NewIssuer(testSecret(), time.Hour, testIssuer)
	tok, _, err := signer.Issue(testUserID, testOrgID, string(RoleViewer), 1)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	// 换一枚不同密钥的校验器:签名验证应失败。
	other := []byte("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF") // 32 字节,不同内容
	verifier, _ := NewIssuer(other, time.Hour, testIssuer)
	if _, err := verifier.Verify(tok); err == nil {
		t.Fatal("异密钥应校验失败")
	}
}

func TestVerifyRejectsIssuerMismatch(t *testing.T) {
	signer, _ := NewIssuer(testSecret(), time.Hour, "issuer-A")
	tok, _, _ := signer.Issue(testUserID, testOrgID, string(RoleViewer), 1)
	verifier, _ := NewIssuer(testSecret(), time.Hour, "issuer-B")
	if _, err := verifier.Verify(tok); err == nil {
		t.Fatal("issuer 不符应校验失败")
	}
}

// TestVerifyRejectsAlgConfusion 覆盖 alg 混淆攻击:攻击者把 token 的 alg 改成
// none(声称无需签名)。keyfunc 断言必须是 HMAC,故应被拒。
func TestVerifyRejectsAlgConfusionNone(t *testing.T) {
	iss, _ := NewIssuer(testSecret(), time.Hour, testIssuer)
	now := time.Now()
	claims := Claims{
		UserID: testUserID, OrgID: testOrgID, Role: string(RoleOwner), AuthVersion: 1,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    testIssuer,
			Subject:   testUserID,
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
		},
	}
	// alg=none 需使用库提供的哨兵密钥占位。
	noneToken, err := jwt.NewWithClaims(jwt.SigningMethodNone, claims).
		SignedString(jwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		t.Fatalf("构造 none token: %v", err)
	}
	if _, err := iss.Verify(noneToken); err == nil {
		t.Fatal("alg=none 的 token 必须被拒绝")
	}
}

func TestIssueRejectsInvalidPrincipalClaims(t *testing.T) {
	iss, err := NewIssuer(testSecret(), time.Hour, testIssuer)
	if err != nil {
		t.Fatalf("NewIssuer: %v", err)
	}
	tests := []struct {
		name        string
		userID      string
		orgID       string
		role        string
		authVersion int64
	}{
		{name: "empty user", userID: "", orgID: testOrgID, role: string(RoleViewer), authVersion: 1},
		{name: "uppercase user", userID: strings.ToUpper(testUserID), orgID: testOrgID, role: string(RoleViewer), authVersion: 1},
		{name: "compact user", userID: strings.ReplaceAll(testUserID, "-", ""), orgID: testOrgID, role: string(RoleViewer), authVersion: 1},
		{name: "empty org", userID: testUserID, orgID: "", role: string(RoleViewer), authVersion: 1},
		{name: "uppercase org", userID: testUserID, orgID: strings.ToUpper(testOrgID), role: string(RoleViewer), authVersion: 1},
		{name: "unknown role", userID: testUserID, orgID: testOrgID, role: "root", authVersion: 1},
		{name: "missing auth version", userID: testUserID, orgID: testOrgID, role: string(RoleViewer)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			token, expires, issueErr := iss.Issue(tt.userID, tt.orgID, tt.role, tt.authVersion)
			if issueErr == nil || token != "" || !expires.IsZero() {
				t.Fatalf("Issue() = token_len=%d expires=%v err=%v, want fixed failure", len(token), expires, issueErr)
			}
			if issueErr != errInvalidClaims {
				t.Fatalf("Issue error = %v, want fixed errInvalidClaims", issueErr)
			}
		})
	}
}

func TestVerifyRejectsMalformedSignedPrincipalClaims(t *testing.T) {
	iss, err := NewIssuer(testSecret(), time.Hour, testIssuer)
	if err != nil {
		t.Fatalf("NewIssuer: %v", err)
	}
	now := time.Now()
	valid := func() Claims {
		return Claims{
			UserID: testUserID, OrgID: testOrgID, Role: string(RoleViewer), AuthVersion: 1,
			RegisteredClaims: jwt.RegisteredClaims{
				Issuer: testIssuer, Subject: testUserID,
				IssuedAt: jwt.NewNumericDate(now), NotBefore: jwt.NewNumericDate(now),
				ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
			},
		}
	}
	tests := []struct {
		name string
		edit func(*Claims)
	}{
		{name: "empty user", edit: func(c *Claims) { c.UserID = "" }},
		{name: "bad user", edit: func(c *Claims) { c.UserID = "user-1" }},
		{name: "uppercase user", edit: func(c *Claims) { c.UserID = strings.ToUpper(testUserID); c.Subject = c.UserID }},
		{name: "empty org", edit: func(c *Claims) { c.OrgID = "" }},
		{name: "bad org", edit: func(c *Claims) { c.OrgID = "org-1" }},
		{name: "uppercase org", edit: func(c *Claims) { c.OrgID = strings.ToUpper(testOrgID) }},
		{name: "empty role", edit: func(c *Claims) { c.Role = "" }},
		{name: "unknown role", edit: func(c *Claims) { c.Role = "root" }},
		{name: "empty subject", edit: func(c *Claims) { c.Subject = "" }},
		{name: "mismatched subject", edit: func(c *Claims) { c.Subject = "22222222-2222-4222-8222-222222222222" }},
		{name: "missing auth version", edit: func(c *Claims) { c.AuthVersion = 0 }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			claims := valid()
			tt.edit(&claims)
			token, signErr := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(testSecret())
			if signErr != nil {
				t.Fatalf("sign token: %v", signErr)
			}
			if _, verifyErr := iss.Verify(token); verifyErr != ErrInvalidToken {
				t.Fatalf("Verify error = %v, want fixed ErrInvalidToken", verifyErr)
			}
		})
	}
}

func TestVerifyRejectsOversizedTokenBeforeParsing(t *testing.T) {
	iss, err := NewIssuer(testSecret(), time.Hour, testIssuer)
	if err != nil {
		t.Fatalf("NewIssuer: %v", err)
	}
	if _, err = iss.Verify(strings.Repeat("s", MaxJWTTokenBytes+1)); err != ErrInvalidToken {
		t.Fatalf("Verify oversized error = %v, want fixed ErrInvalidToken", err)
	}
}
