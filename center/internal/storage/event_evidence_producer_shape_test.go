package storage

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pashagolub/pgxmock/v4"
)

// M4.509a：Go 读侧与 0107 后各专项证据 View 对 Agent 当前合法 producer 形态的同口径单测。
// 每组都同时锁定新接受的真实形态与仍须拒绝的近邻伪造形态；真实 View 判定由
// event_evidence_producer_shape_integration_test.go 经 API LOGIN 槽证明。

func TestM4509aSSHKeyboardInteractiveMethods(t *testing.T) {
	for _, method := range []string{
		"password", "publickey", "keyboard-interactive", "keyboard-interactive/pam",
		"keyboard-interactive/bsdauth", "keyboard-interactive/a", "keyboard-interactive/" + "p" + strings.Repeat("a", 31),
		"keyboard-interactive/x_y-9",
	} {
		item := sampleAcceptedSSHEvidence()
		item.Method = method
		if err := ValidateSSHEventEvidence(item); err != nil {
			t.Fatalf("method %q rejected: %v", method, err)
		}
	}
	for _, method := range []string{
		"", "hostbased", "none", "gssapi-with-mic", "keyboard-interactive/", "keyboard-interactive/PAM",
		"keyboard-interactive/9pam", "keyboard-interactive/_pam", "keyboard-interactive/pam/x",
		"keyboard-interactive/pam ", "keyboard-interactive/" + "p" + strings.Repeat("a", 32),
		"Keyboard-interactive", "keyboard-interactivex", "keyboard-interactive/pa.m",
	} {
		item := sampleAcceptedSSHEvidence()
		item.Method = method
		if !errors.Is(ValidateSSHEventEvidence(item), ErrInvalidSSHEventEvidence) {
			t.Fatalf("method %q accepted", method)
		}
	}
	created := time.Date(2026, 10, 13, 9, 0, 0, 0, time.UTC)
	mock, pg := newMock(t)
	mock.ExpectQuery(`(?s)FROM api_event_ssh_evidence`).WithArgs(eventAssetTestOrg, "42", created).
		WillReturnRows(pgxmock.NewRows(sshEventEvidenceRowCols).AddRow("42", created,
			SSHEventKindAcceptedLogin, "45.9.148.99", "keyboard-interactive/pam", "22", "", "", "", "", true))
	item, err := pg.GetSSHEventEvidence(context.Background(), eventAssetTestOrg, "42", created)
	if err != nil || item.Method != "keyboard-interactive/pam" || item.SourcePort != 22 {
		t.Fatalf("GetSSHEventEvidence = %+v, %v", item, err)
	}
}

func TestM4509aFIMAttributesOperation(t *testing.T) {
	attributes := sampleFIMChangeEvidence()
	attributes.Operation = FIMOperationAttributes
	attributes.PreviousHash = nil
	if err := ValidateFIMEventEvidence(attributes); err != nil {
		t.Fatalf("attributes change rejected: %v", err)
	}
	withPrevious := attributes
	withPrevious.PreviousHash = fimPtr(strings.Repeat("a", 64))
	unknown := attributes
	unknown.Operation = "renamed"
	for name, item := range map[string]FIMEventEvidence{"previous hash": withPrevious, "unknown op": unknown} {
		if !errors.Is(ValidateFIMEventEvidence(item), ErrInvalidFIMEventEvidence) {
			t.Fatalf("%s accepted: %+v", name, item)
		}
	}
	created := time.Date(2026, 10, 13, 9, 0, 0, 0, time.UTC)
	mock, pg := newMock(t)
	mock.ExpectQuery(`(?s)FROM api_event_fim_evidence`).WithArgs(eventAssetTestOrg, "44", created).
		WillReturnRows(pgxmock.NewRows(fimEventEvidenceRowCols).AddRow("44", created,
			FIMEventKindChange, "", FIMOperationAttributes, "/usr/local/bin/helper", strings.Repeat("c", 64), "",
			false, false, "16", "8389101", "0", "0", "77", "1775000000", true))
	item, err := pg.GetFIMEventEvidence(context.Background(), eventAssetTestOrg, "44", created)
	if err != nil || item.Operation != FIMOperationAttributes || item.PreviousHash != nil ||
		item.Mode == nil || *item.Mode != 8389101 {
		t.Fatalf("GetFIMEventEvidence = %+v, %v", item, err)
	}
}

func sampleHoneypotCapacityEvidence() HoneypotEventEvidence {
	entries, decoys := 4096, 256
	return HoneypotEventEvidence{EventID: "42", CreatedAt: time.Date(2026, 10, 13, 9, 0, 0, 0, time.UTC),
		Kind: HoneypotEventKindCapacityExceeded, MaxEntries: &entries, MaxDecoys: &decoys}
}

func TestM4509aHoneypotCapacityExceeded(t *testing.T) {
	if err := ValidateHoneypotEventEvidence(sampleHoneypotCapacityEvidence()); err != nil {
		t.Fatalf("capacity evidence rejected: %v", err)
	}
	one := 1
	minimal := sampleHoneypotCapacityEvidence()
	minimal.MaxEntries, minimal.MaxDecoys = &one, &one
	if err := ValidateHoneypotEventEvidence(minimal); err != nil {
		t.Fatalf("minimal capacity evidence rejected: %v", err)
	}
	ptr := func(v int) *int { return &v }
	for name, mutate := range map[string]func(*HoneypotEventEvidence){
		"missing entries": func(v *HoneypotEventEvidence) { v.MaxEntries = nil },
		"missing decoys":  func(v *HoneypotEventEvidence) { v.MaxDecoys = nil },
		"zero entries":    func(v *HoneypotEventEvidence) { v.MaxEntries = ptr(0) },
		"entries cap":     func(v *HoneypotEventEvidence) { v.MaxEntries = ptr(4097) },
		"zero decoys":     func(v *HoneypotEventEvidence) { v.MaxDecoys = ptr(0) },
		"decoys cap":      func(v *HoneypotEventEvidence) { v.MaxDecoys = ptr(257) },
		"decoy count":     func(v *HoneypotEventEvidence) { v.DecoyCount = ptr(3) },
		"carried":         func(v *HoneypotEventEvidence) { v.CarriedForward = ptr(0) },
		"rule":            func(v *HoneypotEventEvidence) { v.Rule = "hp_capacity_exceeded" },
		"path":            func(v *HoneypotEventEvidence) { v.FilePath = "/srv/decoys/.env" },
	} {
		item := sampleHoneypotCapacityEvidence()
		mutate(&item)
		if !errors.Is(ValidateHoneypotEventEvidence(item), ErrInvalidHoneypotEventEvidence) {
			t.Fatalf("%s accepted: %+v", name, item)
		}
	}
	// 上限字段只属于 capacity_exceeded，其它 kind 携带即失败关闭。
	baseline := HoneypotEventEvidence{EventID: "42", CreatedAt: time.Date(2026, 10, 13, 9, 0, 0, 0, time.UTC),
		Kind: HoneypotEventKindBaseline, DecoyCount: ptr(2), MaxDecoys: ptr(256)}
	modified := sampleHoneypotModifiedEvidence()
	modified.MaxEntries = ptr(4096)
	for name, item := range map[string]HoneypotEventEvidence{"baseline": baseline, "modified": modified} {
		if !errors.Is(ValidateHoneypotEventEvidence(item), ErrInvalidHoneypotEventEvidence) {
			t.Fatalf("%s with capacity fields accepted", name)
		}
	}

	created := time.Date(2026, 10, 13, 9, 0, 0, 0, time.UTC)
	mock, pg := newMock(t)
	mock.ExpectQuery(`(?s)SELECT .*fields_ok,\s*max_entries,max_decoys FROM api_event_honeypot_evidence`).
		WithArgs(eventAssetTestOrg, "45", created).
		WillReturnRows(pgxmock.NewRows(honeypotEventEvidenceRowCols).AddRow("45", created,
			HoneypotEventKindCapacityExceeded, "", "", "", "", "", "", "", "", "",
			"", "", "", "", "", "", "", "", false, "", "", true, "4096", "256"))
	item, err := pg.GetHoneypotEventEvidence(context.Background(), eventAssetTestOrg, "45", created)
	if err != nil || item.MaxEntries == nil || *item.MaxEntries != 4096 || item.MaxDecoys == nil ||
		*item.MaxDecoys != 256 || item.Rule != "" || item.DecoyCount != nil {
		t.Fatalf("GetHoneypotEventEvidence = %+v, %v", item, err)
	}
}

func TestM4509aWebShellASTRuleIDs(t *testing.T) {
	ast := []string{"ast_tainted_eval", "ast_tainted_command", "ast_tainted_include", "ast_user_callable"}
	item := sampleWebShellEventEvidence()
	item.RuleIDs, item.MatchCount = ast, len(ast)
	if err := ValidateWebShellEventEvidence(item); err != nil {
		t.Fatalf("AST-only signature rejected: %v", err)
	}
	all := make([]string, 0, MaxWebShellRuleIDs)
	for rule := range validWebShellRuleIDs {
		all = append(all, rule)
	}
	if len(all) != 24 || MaxWebShellRuleIDs != 24 {
		t.Fatalf("rule catalog=%d max=%d, want 24", len(all), MaxWebShellRuleIDs)
	}
	item.RuleIDs, item.MatchCount = all, len(all)
	if err := ValidateWebShellEventEvidence(item); err != nil {
		t.Fatalf("full 24-rule catalog rejected: %v", err)
	}
	for name, rules := range map[string][]string{
		"unknown ast": {"ast_tainted_eval", "ast_future_sink"},
		"duplicate":   {"ast_tainted_eval", "ast_tainted_eval"},
		"prefix only": {"ast_"},
		"case":        {"AST_TAINTED_EVAL"},
	} {
		forged := sampleWebShellEventEvidence()
		forged.RuleIDs, forged.MatchCount = rules, len(rules)
		if !errors.Is(ValidateWebShellEventEvidence(forged), ErrInvalidWebShellEventEvidence) {
			t.Fatalf("%s accepted", name)
		}
	}
	over := sampleWebShellEventEvidence()
	over.RuleIDs = append(append([]string(nil), all...), "eval_call")
	over.MatchCount = len(over.RuleIDs)
	if !errors.Is(ValidateWebShellEventEvidence(over), ErrInvalidWebShellEventEvidence) {
		t.Fatal("25-rule verdict accepted")
	}
}

func TestM4509aPersistenceAccountDomain(t *testing.T) {
	account := func(name string) PersistenceEventEvidence {
		return PersistenceEventEvidence{EventID: "42", CreatedAt: time.Date(2026, 10, 13, 9, 0, 0, 0, time.UTC),
			Category: PersistenceCategoryAccount, Rule: "rogue_uid0", AttackType: "rogue_account",
			FilePath: "/etc/passwd", Account: name}
	}
	for _, name := range []string{
		"Root", "1backdoor", "_svc", "A", "svc$", "Admin.Ops-1", "x" + strings.Repeat("y", 126),
		"x" + strings.Repeat("y", 126) + "$",
	} {
		if err := ValidatePersistenceEventEvidence(account(name)); err != nil {
			t.Fatalf("account %q rejected: %v", name, err)
		}
	}
	for _, name := range []string{
		"", "-x", ".x", "$", "a$b", "a$$", "root!", "ro ot", "Ünïcode", "x" + strings.Repeat("y", 127),
	} {
		if !errors.Is(ValidatePersistenceEventEvidence(account(name)), ErrInvalidPersistenceEventEvidence) {
			t.Fatalf("account %q accepted", name)
		}
	}
}

func TestM4509aPAMServiceTilde(t *testing.T) {
	pam := func(service string) SSHResidencyEventEvidence {
		return SSHResidencyEventEvidence{EventID: "42", CreatedAt: time.Date(2026, 10, 13, 9, 0, 0, 0, time.UTC),
			Category: SSHResidencyCategoryPAM, Rule: "pam_exec_module", AttackType: "pam_module_backdoor",
			Technique: "T1556.003", FilePath: "/etc/pam.d/" + service, Service: service,
			DirectiveFingerprint: strings.Repeat("ab", 32)}
	}
	for _, service := range []string{"sshd~", "common-auth.dpkg-old~", "su@x"} {
		if err := ValidateSSHResidencyEventEvidence(pam(service)); err != nil {
			t.Fatalf("service %q rejected: %v", service, err)
		}
	}
	for _, service := range []string{"ssh d", "a/b", "..", "sshd#", "sshd%"} {
		if !errors.Is(ValidateSSHResidencyEventEvidence(pam(service)), ErrInvalidSSHResidencyEventEvidence) {
			t.Fatalf("service %q accepted", service)
		}
	}
}

func TestM4509aSecurityBaselineSegments(t *testing.T) {
	perms := func(rule, target, mode string) SecurityBaselineEventEvidence {
		return SecurityBaselineEventEvidence{EventID: "42", CreatedAt: time.Date(2026, 10, 13, 9, 0, 0, 0, time.UTC),
			Category: SecurityBaselineCategoryPerms, Rule: rule, AttackType: "misconfig",
			Service: "filesystem", TargetPath: target, Mode: mode}
	}
	for _, item := range []SecurityBaselineEventEvidence{
		perms("ssh_host_key_exposed", "/etc/ssh/ssh_host_key", "0644"),
		perms("ssh_host_key_exposed", "/etc/ssh/ssh_host_rsa@2024_key", "0644"),
		perms("sudoers_world_accessible", "/etc/sudoers.d/ops~", "0644"),
		perms("crontab_world_writable", "/etc/cron.d/backup@nightly", "0666"),
		perms("authorized_keys_world_writable", "/home/alice@corp.example/.ssh/authorized_keys", "0666"),
		perms("authorized_keys_world_writable", "/home/~ops/.ssh/authorized_keys", "0666"),
	} {
		if err := ValidateSecurityBaselineEventEvidence(item); err != nil {
			t.Fatalf("%s %s rejected: %v", item.Rule, item.TargetPath, err)
		}
	}
	for _, item := range []SecurityBaselineEventEvidence{
		perms("sudoers_world_accessible", "/etc/sudoers.d/ops file", "0644"),
		perms("crontab_world_writable", "/etc/cron.d/a#b", "0666"),
		perms("authorized_keys_world_writable", "/home/a:b/.ssh/authorized_keys", "0666"),
		perms("ssh_host_key_exposed", "/etc/ssh/host_key", "0644"),
	} {
		if !errors.Is(ValidateSecurityBaselineEventEvidence(item), ErrInvalidSecurityBaselineEventEvidence) {
			t.Fatalf("%s %s accepted", item.Rule, item.TargetPath)
		}
	}
}

func TestM4509aWebLogNonIPSourceIsBlanked(t *testing.T) {
	created := time.Date(2026, 10, 13, 9, 0, 0, 0, time.UTC)
	for _, source := range []string{"unix:", "web01.internal", "45.9.148.99, 10.0.0.1", "::FFFF:45.9.148.99"} {
		mock, pg := newMock(t)
		mock.ExpectQuery(`(?s)FROM api_event_weblog_evidence`).WithArgs(eventAssetTestOrg, "46", created).
			WillReturnRows(pgxmock.NewRows(webLogEventEvidenceRowCols).AddRow("46", created, "rce",
				`["rce"]`, source, "GET", "200", "512", "", true))
		item, err := pg.GetWebLogEventEvidence(context.Background(), eventAssetTestOrg, "46", created)
		if err != nil || item.SourceIP != "" || item.AttackType != "rce" {
			t.Fatalf("source %q => item=%+v err=%v, want blanked source", source, item, err)
		}
	}
	mock, pg := newMock(t)
	mock.ExpectQuery(`(?s)FROM api_event_weblog_evidence`).WithArgs(eventAssetTestOrg, "47", created).
		WillReturnRows(pgxmock.NewRows(webLogEventEvidenceRowCols).AddRow("47", created, "rce",
			`["rce"]`, "2001:db8::1", "GET", "200", "512", "", true))
	if item, err := pg.GetWebLogEventEvidence(context.Background(), eventAssetTestOrg, "47", created); err != nil ||
		item.SourceIP != "2001:db8::1" {
		t.Fatalf("canonical IP item=%+v err=%v", item, err)
	}
	blank := sampleWebLogEventEvidence()
	blank.SourceIP = ""
	if err := ValidateWebLogEventEvidence(blank); err != nil {
		t.Fatalf("blank source rejected: %v", err)
	}
	forged := sampleWebLogEventEvidence()
	forged.SourceIP = "unix:"
	if !errors.Is(ValidateWebLogEventEvidence(forged), ErrInvalidWebLogEventEvidence) {
		t.Fatal("non-IP source accepted as source_ip")
	}
}

func TestM4509aCrossSiteSymlinkTargetPath(t *testing.T) {
	symlink := func(target string) SiteIsolationEventEvidence {
		return SiteIsolationEventEvidence{EventID: "42", CreatedAt: time.Date(2026, 10, 13, 9, 0, 0, 0, time.UTC),
			Category: SiteIsolationCategoryIsolation, Rule: "cross_site_symlink", AttackType: "cross_site_symlink",
			TargetPath: target, SiteDomain: "a.example.com", PeerSite: "b.example.com"}
	}
	for _, target := range []string{"/srv/www/a/link ", "/srv/www/a/ link", "/srv/www/a/link\u00a0", "/srv/www/a/链接"} {
		if err := ValidateSiteIsolationEventEvidence(symlink(target)); err != nil {
			t.Fatalf("symlink target %q rejected: %v", target, err)
		}
	}
	for _, target := range []string{"srv/link", "/srv//link", "/srv/../link", "/srv/link/", "/srv/li\x01nk", "/srv/li\u0085nk"} {
		if !errors.Is(ValidateSiteIsolationEventEvidence(symlink(target)), ErrInvalidSiteIsolationEventEvidence) {
			t.Fatalf("symlink target %q accepted", target)
		}
	}
	// 其它规则的目标仍是清册 docroot，首尾空白继续拒绝。
	nested := sampleSiteIsolationEventEvidence()
	nested.TargetPath = "/srv/www/a/public "
	if !errors.Is(ValidateSiteIsolationEventEvidence(nested), ErrInvalidSiteIsolationEventEvidence) {
		t.Fatal("nested docroot with trailing space accepted")
	}
}

func TestM4509aWordPressDisguisedTokens(t *testing.T) {
	disguised := func(name string) WordPressIntegrityEventEvidence {
		return WordPressIntegrityEventEvidence{EventID: "42", CreatedAt: time.Date(2026, 10, 13, 9, 0, 0, 0, time.UTC),
			Category: WordPressIntegrityCategoryContent, Rule: "uploads_disguised", AttackType: "webshell",
			SiteRoot: "/srv/wp", ArtifactPath: "/srv/wp/wp-content/uploads/2026/10/" + name}
	}
	for _, name := range []string{"avatar.php.jpg", "avatar.php3.jpg", "a.PHP4.png", "a.php5.gif", "a.php7.jpeg",
		"a.phtml.jpg", "a.phar.jpg", "a.pht.jpg", "a.phps.jpg"} {
		if err := ValidateWordPressIntegrityEventEvidence(disguised(name)); err != nil {
			t.Fatalf("disguised %q rejected: %v", name, err)
		}
	}
	for _, name := range []string{"a.phpx.jpg", "a.php6.jpg", "photo.jpg", "a.jpg.php5"} {
		if !errors.Is(ValidateWordPressIntegrityEventEvidence(disguised(name)), ErrInvalidWordPressIntegrityEventEvidence) {
			t.Fatalf("disguised %q accepted", name)
		}
	}
}

func TestM4509aEyouCMSTrailingDotSpacePHP(t *testing.T) {
	artifact := func(rule, rel string) EyouCMSIntegrityEventEvidence {
		item := sampleEyouCMSIntegrityEventEvidence()
		item.Rule, item.ArtifactPath = rule, "/srv/eyou/"+rel
		switch rule {
		case "ey_uploads_php", "ey_uploads_disguised":
			item.Category, item.AttackType = EyouCMSIntegrityCategoryContent, "webshell"
		case "ey_root_php":
			item.Category, item.AttackType = EyouCMSIntegrityCategoryCore, "webshell"
		}
		return item
	}
	for _, item := range []EyouCMSIntegrityEventEvidence{
		artifact("ey_uploads_php", "uploads/trail.php."),
		artifact("ey_uploads_php", "uploads/c.php "),
		artifact("ey_uploads_php", "uploads/b.php..."),
		artifact("ey_uploads_php", "public/upload/x.PHTML. ."),
		artifact("ey_core_injection", "core/library/x.php."),
		artifact("ey_root_php", "loader.php "),
		artifact("ey_uploads_disguised", "uploads/x.php.jpg"),
	} {
		if err := ValidateEyouCMSIntegrityEventEvidence(item); err != nil {
			t.Fatalf("%s %s rejected: %v", item.Rule, item.ArtifactPath, err)
		}
	}
	for _, item := range []EyouCMSIntegrityEventEvidence{
		artifact("ey_uploads_php", "uploads/x.php.jpg"),
		artifact("ey_uploads_php", "uploads/photo.jpg."),
		artifact("ey_uploads_php", "uploads/a.phpx"),
		artifact("ey_uploads_php", "uploads/a.php.x"),
		// 末尾裁剪后已是 PHP 终扩展名的文件属于 ey_uploads_php，不得冒充伪装双扩展名。
		artifact("ey_uploads_disguised", "uploads/a.php5.php "),
		artifact("ey_uploads_disguised", "uploads/photo.jpg."),
	} {
		if !errors.Is(ValidateEyouCMSIntegrityEventEvidence(item), ErrInvalidEyouCMSIntegrityEventEvidence) {
			t.Fatalf("%s %q accepted", item.Rule, item.ArtifactPath)
		}
	}
}
