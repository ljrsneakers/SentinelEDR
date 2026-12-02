package ai

import "regexp"

// Redactor masks sensitive values in a snippet before it is sent to any model.
// It deliberately targets *secrets* (credentials, keys, tokens, PII) and leaves
// attacker payloads intact — e.g. base64/eval blobs are exactly what we want the
// model to inspect, so they are never masked.
type Redactor struct {
	rules []redactRule
}

type redactRule struct {
	name string
	re   *regexp.Regexp
	// tmpl is a regexp replacement template ($1 keeps a captured prefix).
	tmpl string
}

// NewRedactor returns a Redactor with the default secret-masking rule set.
func NewRedactor() *Redactor {
	return &Redactor{rules: []redactRule{
		{
			name: "private_key",
			re:   regexp.MustCompile(`(?s)-----BEGIN[A-Z ]*PRIVATE KEY-----.*?-----END[A-Z ]*PRIVATE KEY-----`),
			tmpl: "[REDACTED:private_key]",
		},
		{
			name: "aws_key",
			re:   regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
			tmpl: "[REDACTED:aws_key]",
		},
		{
			// WordPress / PHP: define('DB_PASSWORD', 'value'), AUTH_KEY, salts...
			// The single most common secret shape on BaoTa/WordPress servers.
			name: "php_define_secret",
			re:   regexp.MustCompile(`(?i)(define\s*\(\s*['"][A-Z0-9_]*(?:pass(?:word)?|secret|salt|nonce|api[_-]?key|auth[_-]?key|token)[A-Z0-9_]*['"]\s*,\s*['"])([^'"]*)(['"])`),
			tmpl: "${1}[REDACTED]${3}",
		},
		{
			// Positional DB credentials: mysqli_connect(host, user, PASS), new mysqli(...)
			name: "db_connect_password",
			re:   regexp.MustCompile(`(?i)((?:mysqli_connect|new\s+mysqli)\s*\(\s*["'][^"']*["']\s*,\s*["'][^"']*["']\s*,\s*["'])([^"']*)(["'])`),
			tmpl: "${1}[REDACTED]${3}",
		},
		{
			// user:password@ inside a connection string / URL
			name: "conn_password",
			re:   regexp.MustCompile(`(?i)([a-z0-9+.\-]+://[^:/@\s]+:)([^@\s/]+)(@)`),
			tmpl: "${1}[REDACTED]${3}",
		},
		{
			// secret-ish assignment: keep "key =" prefix, drop the value
			name: "assignment_secret",
			re:   regexp.MustCompile(`(?i)((?:pass(?:word|wd)?|pwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token|token|db[_-]?password)\s*[:=>]{1,2}\s*["'` + "`" + `]?)([^"'` + "`" + `\r\n;,)]{3,})`),
			tmpl: "${1}[REDACTED]",
		},
		{
			// Basic 认证值不是 bearer token,需要独立覆盖。
			name: "authorization_basic",
			re:   regexp.MustCompile(`(?i)(authorization\s*:\s*basic\s+)[A-Za-z0-9+/=]{8,}`),
			tmpl: "${1}[REDACTED]",
		},
		{
			// Cookie/Set-Cookie 整段均可能包含会话凭证;保留头名但删除所有值。
			name: "cookie_header",
			re:   regexp.MustCompile(`(?i)((?:set-cookie|cookie)\s*:\s*)[^\r\n]+`),
			tmpl: "${1}[REDACTED]",
		},
		{
			// Redis 配置证据只允许保留 requirepass ****,绝不外发其值。
			name: "redis_requirepass",
			re:   regexp.MustCompile(`(?im)(\brequirepass[ \t]+)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s#\r\n]+)`),
			tmpl: "${1}****",
		},
		{
			// authorized_keys 原始 base64 不得进入模型;算法、选项和注释仍可供判断。
			name: "openssh_public_key",
			re:   regexp.MustCompile(`(?m)((?:^|[ \t])(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-[^ \t\r\n]+|sk-(?:ssh-ed25519|ecdsa-sha2-[^ \t\r\n]+)(?:@openssh\.com)?)[ \t]+)[A-Za-z0-9+/=]{20,}`),
			tmpl: "${1}[REDACTED:public_key]",
		},
		{
			// /etc/shadow 口令哈希字段($1$/$5$/$6$/$2b$/$y$/$argon2id$ 等 crypt 格式)
			// 可被离线爆破,绝不外发给模型。只保留用户名前缀与后续账龄字段的分隔冒号,
			// 仅抹除哈希本体;锁定(*、!、!!)与空口令字段本就无哈希,不匹配也无需脱敏。
			// 属纵深冗余:当前无采集器把 shadow 内容写入 snippet/content 等提示词键(读取
			// /etc/shadow 的 persist 采集器只发合成证据),此规则为未来新增此类采集器兜底,
			// 与 requirepass/私钥/authorized_keys 同级补齐"可离线破解的机密"这一类。
			name: "password_hash",
			re:   regexp.MustCompile(`(?m)^([^:\s]+:)\$(?:1|2[abxy]?|5|6|7|y|gy|md5|sha256|sha512|argon2(?:id|i|d)?)\$[^:\r\n]*`),
			tmpl: "${1}[REDACTED:password_hash]",
		},
		{
			// 三段式 JWT 即使没有 Authorization 前缀也属于凭证。
			name: "jwt",
			re:   regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{8,}\b`),
			tmpl: "[REDACTED:jwt]",
		},
		{
			name: "bearer",
			re:   regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9._\-]{8,}`),
			tmpl: "Bearer [REDACTED]",
		},
		{
			name: "email",
			re:   regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`),
			tmpl: "[REDACTED:email]",
		},
	}}
}

// Redact returns the masked text and the number of masked occurrences.
func (r *Redactor) Redact(s string) (string, int) {
	total := 0
	for _, ru := range r.rules {
		matches := ru.re.FindAllStringIndex(s, -1)
		if len(matches) == 0 {
			continue
		}
		total += len(matches)
		s = ru.re.ReplaceAllString(s, ru.tmpl)
	}
	return s, total
}
