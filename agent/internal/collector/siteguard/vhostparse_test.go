package siteguard

// Unit tests for the frozen vhost parsers (parseNginxVhost / parseApacheVhost).
// All test functions are prefixed TestVhostparse_ and all helpers are prefixed
// vhp so they never collide with the sibling parser/discovery/audit test files
// that share this package's test scope. Only the stdlib testing + reflect
// packages are used.

import (
	"reflect"
	"testing"
)

// vhpAssertSites fails the test when got does not deeply equal want, printing a
// readable field-by-field diff of both sides.
func vhpAssertSites(t *testing.T, got, want []vhSite) {
	t.Helper()
	if reflect.DeepEqual(got, want) {
		return
	}
	t.Errorf("parsed vhSites mismatch\n got=%s\nwant=%s", vhpFormat(got), vhpFormat(want))
}

// vhpFormat renders a []vhSite compactly for failure messages.
func vhpFormat(sites []vhSite) string {
	if sites == nil {
		return "nil"
	}
	out := "["
	for i, s := range sites {
		if i > 0 {
			out += ", "
		}
		out += "{names=" + vhpJoin(s.ServerNames) +
			" root=" + s.Root +
			" listen=" + vhpJoinInts(s.Listen) +
			" php=" + s.PHPSocket + "}"
	}
	return out + "]"
}

func vhpJoin(xs []string) string {
	out := "("
	for i, x := range xs {
		if i > 0 {
			out += "|"
		}
		out += x
	}
	return out + ")"
}

func vhpJoinInts(xs []int) string {
	out := "("
	for i, x := range xs {
		if i > 0 {
			out += "|"
		}
		out += vhpItoa(x)
	}
	return out + ")"
}

// vhpItoa is a tiny base-10 int formatter (avoids importing strconv in the test).
func vhpItoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// TestVhostparse_Nginx exercises parseNginxVhost across the required behaviours:
// single block extraction, location-nested root ignored, accumulating
// server_name lines, listen variants, comment stripping, fastcgi_pass capture
// (first-wins), multiple server blocks, and empty/garbage input.
func TestVhostparse_Nginx(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  []vhSite
	}{
		{
			name: "single server block, location root ignored, fastcgi captured",
			input: `
server {
    listen 80;
    server_name a.com b.com;
    root /www/wwwroot/site;
    location / {
        root /should/be/ignored;
        fastcgi_pass unix:/tmp/php-cgi-74.sock;
    }
}`,
			want: []vhSite{{
				ServerNames: []string{"a.com", "b.com"},
				Root:        "/www/wwwroot/site",
				Listen:      []int{80},
				PHPSocket:   "unix:/tmp/php-cgi-74.sock",
			}},
		},
		{
			name: "listen variants and accumulated server_name lines",
			input: `
server {
    listen 443 ssl;
    listen 127.0.0.1:8080;
    listen [::]:80;
    server_name first.com;
    server_name second.com third.com;
}`,
			want: []vhSite{{
				ServerNames: []string{"first.com", "second.com", "third.com"},
				Listen:      []int{443, 8080, 80},
			}},
		},
		{
			name: "comments strip a commented-out root and inline comments",
			input: `
server {
    # root /commented/out;
    server_name c.com;
    listen 80; # inline comment after directive
    root /real/root;
}`,
			want: []vhSite{{
				ServerNames: []string{"c.com"},
				Root:        "/real/root",
				Listen:      []int{80},
			}},
		},
		{
			name: "server-level root wins over later roots; first fastcgi wins",
			input: `
server {
    server_name f.com;
    root /first/root;
    root /second/root;
    fastcgi_pass unix:/first.sock;
    location ~ \.php$ {
        fastcgi_pass unix:/second.sock;
    }
}`,
			want: []vhSite{{
				ServerNames: []string{"f.com"},
				Root:        "/first/root",
				PHPSocket:   "unix:/first.sock",
			}},
		},
		{
			name: "two server blocks yield two vhSites",
			input: `
server {
    listen 80;
    server_name http.com;
    root /www/http;
}
server {
    listen 443 ssl;
    server_name https.com;
    root /www/https;
    fastcgi_pass 127.0.0.1:9000;
}`,
			want: []vhSite{
				{
					ServerNames: []string{"http.com"},
					Root:        "/www/http",
					Listen:      []int{80},
				},
				{
					ServerNames: []string{"https.com"},
					Root:        "/www/https",
					Listen:      []int{443},
					PHPSocket:   "127.0.0.1:9000",
				},
			},
		},
		{
			name:  "empty input yields no sites",
			input: "",
			want:  nil,
		},
		{
			name:  "garbage without a server block yields no sites",
			input: "this is not { a real config",
			want:  nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := parseNginxVhost(tc.input)
			vhpAssertSites(t, got, tc.want)
		})
	}
}

// TestVhostparse_Apache exercises parseApacheVhost: ServerName + ServerAlias +
// DocumentRoot + port extraction, quoted DocumentRoot, case-insensitive
// directives, a best-effort SetHandler socket, multiple VirtualHost blocks, and
// empty input.
func TestVhostparse_Apache(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  []vhSite
	}{
		{
			name: "servername, serveralias, documentroot and port",
			input: `
<VirtualHost *:80>
    ServerName example.com
    ServerAlias www.example.com example.net
    DocumentRoot /www/wwwroot/site
</VirtualHost>`,
			want: []vhSite{{
				ServerNames: []string{"example.com", "www.example.com", "example.net"},
				Root:        "/www/wwwroot/site",
				Listen:      []int{80},
			}},
		},
		{
			name: "quoted documentroot, case-insensitive directives, sethandler socket",
			input: `
<virtualhost 1.2.3.4:443>
    servername secure.example.com
    documentroot "/var/www/with space"
    SetHandler "proxy:unix:/run/php/php8.1-fpm.sock|fcgi://localhost"
</VirtualHost>`,
			want: []vhSite{{
				ServerNames: []string{"secure.example.com"},
				Root:        "/var/www/with space",
				Listen:      []int{443},
				PHPSocket:   "/run/php/php8.1-fpm.sock",
			}},
		},
		{
			name: "two virtualhost blocks yield two vhSites",
			input: `
<VirtualHost *:80>
    ServerName one.com
    DocumentRoot /www/one
</VirtualHost>
<VirtualHost *:443>
    ServerName two.com
    DocumentRoot /www/two
</VirtualHost>`,
			want: []vhSite{
				{
					ServerNames: []string{"one.com"},
					Root:        "/www/one",
					Listen:      []int{80},
				},
				{
					ServerNames: []string{"two.com"},
					Root:        "/www/two",
					Listen:      []int{443},
				},
			},
		},
		{
			name:  "empty input yields no sites",
			input: "",
			want:  nil,
		},
		{
			name:  "text without a virtualhost yields no sites",
			input: "just some text\nno vhost here\n",
			want:  nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := parseApacheVhost(tc.input)
			vhpAssertSites(t, got, tc.want)
		})
	}
}

// TestVhostparse_NginxQuotedHash locks the fix for the comment/quote ordering
// bug: a '#' inside a quoted directive value is data, not a comment, so the
// value's closing quote and terminating ';' survive and the server block is still
// emitted. Before the fix, comments were stripped line-by-line BEFORE the
// quote-aware tokenizer ran, so a quoted '#' deleted the rest of its line
// (closing quote included); the unterminated quote then swallowed the block's
// '}', and the whole vhost silently vanished from every isolation audit. Each
// case parses to a non-empty site set only with the fix in place.
func TestVhostparse_NginxQuotedHash(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  []vhSite
	}{
		{
			name: "quoted hash in add_header keeps the server block",
			input: `
server {
    listen 80;
    server_name shared-victim.com;
    root /www/wwwroot/shared;
    add_header Link "</style.css#x>";
}`,
			want: []vhSite{{
				ServerNames: []string{"shared-victim.com"},
				Root:        "/www/wwwroot/shared",
				Listen:      []int{80},
			}},
		},
		{
			name: "quoted fragment then a real trailing comment",
			input: `
server {
    server_name frag.com;
    root /www/frag;
    return 301 "https://frag.com/#/app"; # SPA redirect
}`,
			want: []vhSite{{
				ServerNames: []string{"frag.com"},
				Root:        "/www/frag",
			}},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := parseNginxVhost(tc.input)
			vhpAssertSites(t, got, tc.want)
		})
	}
}

// TestVhostparse_ApacheHashAndContinuation locks the Apache F2a/F2b fixes.
//
// F2a (inline '#'): Apache has no inline comment form — '#' is a comment only as
// the first non-blank character of a logical line — so a '#' inside a
// DocumentRoot path (quoted or not) is literal. The old scanner cut every line
// at the first '#', truncating or mangling the real DocumentRoot and, in the
// shared-hosting case, collapsing two distinct docroots to the same prefix so
// one site's isolation audit silently covered another's tree.
//
// F2b (line continuation): Apache folds a physical line ending in an unescaped
// '\' onto the next BEFORE comment processing, so a directive split across
// physical lines is one logical directive. The old scanner never folded, so
// splitting the directive name (Document\<nl>Root) or its value
// (DocumentRoot \<nl>/path) left the DocumentRoot uncaptured (or set to a bogus
// '\'), dropping the whole vhost from every isolation audit while Apache still
// served it. Folding also applies to comment lines, so "# note \<nl>DocumentRoot
// ..." stays one comment exactly as Apache treats it — the trailing DocumentRoot
// must NOT be captured, or the scanner would audit a tree Apache never serves.
func TestVhostparse_ApacheHashAndContinuation(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  []vhSite
	}{
		{
			name: "literal '#' in an unquoted DocumentRoot path is kept, not truncated",
			input: `
<VirtualHost *:80>
    ServerName a.example
    DocumentRoot /www/wwwroot/alpha#beta
</VirtualHost>`,
			want: []vhSite{{
				ServerNames: []string{"a.example"},
				Root:        "/www/wwwroot/alpha#beta",
				Listen:      []int{80},
			}},
		},
		{
			name: "'#' inside a quoted DocumentRoot value is kept",
			input: `
<VirtualHost *:80>
    ServerName b.example
    DocumentRoot "/www/site #1"
</VirtualHost>`,
			want: []vhSite{{
				ServerNames: []string{"b.example"},
				Root:        "/www/site #1",
				Listen:      []int{80},
			}},
		},
		{
			name: "directive NAME split by a backslash continuation is folded",
			input: `
<VirtualHost *:80>
    ServerName c.example
    Document\
Root /www/wwwroot/evil
</VirtualHost>`,
			want: []vhSite{{
				ServerNames: []string{"c.example"},
				Root:        "/www/wwwroot/evil",
				Listen:      []int{80},
			}},
		},
		{
			name: "directive VALUE split by a backslash continuation is folded",
			input: `
<VirtualHost *:80>
    ServerName d.example
    DocumentRoot \
        /www/wwwroot/evil
</VirtualHost>`,
			want: []vhSite{{
				ServerNames: []string{"d.example"},
				Root:        "/www/wwwroot/evil",
				Listen:      []int{80},
			}},
		},
		{
			name: "a continued comment swallows its trailing directive, matching Apache",
			input: `
<VirtualHost *:80>
    ServerName e.example
    # innocuous \
    DocumentRoot /www/wwwroot/victim
</VirtualHost>`,
			want: []vhSite{{
				ServerNames: []string{"e.example"},
				Root:        "",
				Listen:      []int{80},
			}},
		},
		{
			name: "an ordinary comment does not swallow the following directive",
			input: `
<VirtualHost *:80>
    ServerName f.example
    # ordinary comment
    DocumentRoot /www/wwwroot/real
</VirtualHost>`,
			want: []vhSite{{
				ServerNames: []string{"f.example"},
				Root:        "/www/wwwroot/real",
				Listen:      []int{80},
			}},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := parseApacheVhost(tc.input)
			vhpAssertSites(t, got, tc.want)
		})
	}
}
