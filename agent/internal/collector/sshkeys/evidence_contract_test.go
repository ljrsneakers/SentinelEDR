package sshkeys

import (
	"encoding/base64"
	"fmt"
	"regexp"
	"strings"
	"testing"
)

// centerSystemAccountEvidence mirrors the ssh_authkeys_system_account evidence
// shape enforced by the center ssh-residency evidence view (migration 0060).
var centerSystemAccountEvidence = regexp.MustCompile(`^([A-Za-z0-9._@-]{1,64} SHA256:[A-Za-z0-9+/]{43})(; [A-Za-z0-9._@-]{1,64} SHA256:[A-Za-z0-9+/]{43}){0,2}(; …)?$`)

func evidenceKeyLine(keyType string, n int) string {
	blob := base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf("m4503-evidence-key-%03d-%s", n, strings.Repeat("x", 32))))
	return keyType + " " + blob + " comment" + fmt.Sprint(n)
}

func TestSystemAccountEvidenceFitsCenterContract(t *testing.T) {
	cases := map[string]struct {
		keyTypes []string
		listed   int
		more     bool
	}{
		"one ed25519":             {[]string{"ssh-ed25519"}, 1, false},
		"three ecdsa":             {[]string{"ecdsa-sha2-nistp256", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp256"}, 2, true},
		"four ed25519":            {[]string{"ssh-ed25519", "ssh-ed25519", "ssh-ed25519", "ssh-ed25519"}, 3, true},
		"mixed long types":        {[]string{"ssh-ed25519", "ecdsa-sha2-nistp384", "sk-ecdsa-sha2-nistp256@openssh.com", "ssh-rsa"}, 2, true},
		"three security keys":     {[]string{"sk-ecdsa-sha2-nistp256@openssh.com", "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com"}, 2, true},
		"three rsa fit unchanged": {[]string{"ssh-rsa", "ssh-rsa", "ssh-rsa"}, 3, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			akWrite(t, root, "etc/passwd", "svc:x:901:901::/srv/svc:/usr/sbin/nologin\n")
			lines := make([]string, 0, len(tc.keyTypes))
			for i, kt := range tc.keyTypes {
				lines = append(lines, evidenceKeyLine(kt, i))
			}
			akWrite(t, root, "srv/svc/.ssh/authorized_keys", strings.Join(lines, "\n")+"\n")

			f, ok := akFind(checkAuthorizedKeys(root), "ssh_authkeys_system_account")
			if !ok {
				t.Fatal("expected ssh_authkeys_system_account")
			}
			// The evidence the center stores is the event-shaped (rune-capped) value.
			stored, _ := New(Config{Root: root}, nil).event(f).Data["evidence"].(string)
			if stored != f.Evidence {
				t.Fatalf("evidence was rune-capped by event(): %q -> %q", f.Evidence, stored)
			}
			if !centerSystemAccountEvidence.MatchString(stored) {
				t.Fatalf("evidence %q does not match the center view shape", stored)
			}
			if got := strings.Count(stored, "SHA256:"); got != tc.listed {
				t.Errorf("listed %d keys, want %d (%q)", got, tc.listed, stored)
			}
			if got := strings.HasSuffix(stored, "; …"); got != tc.more {
				t.Errorf("omission marker = %t, want %t (%q)", got, tc.more, stored)
			}
			// The finding itself still reports the full key count.
			want := fmt.Sprintf("carries %d SSH key(s)", len(tc.keyTypes))
			if !strings.Contains(f.Detail, want) {
				t.Errorf("detail %q lost the key count %q", f.Detail, want)
			}
		})
	}
}
